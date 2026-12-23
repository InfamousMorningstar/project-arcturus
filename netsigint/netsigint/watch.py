"""Host link monitor with kernel-backed readiness and event fences."""

from __future__ import annotations

import logging
import os
import re
import socket
import struct
import subprocess
import sys
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from threading import Lock, Thread
from time import monotonic, sleep
from uuid import uuid4

from ._linux_io import read_text, stop_child
from .adapter_parse import parse_monitor_line

LOG = logging.getLogger(__name__)
_NLMSG = struct.Struct("=IHHII")
_IFINFO = struct.Struct("=BBHiII")
_EVENT = struct.Struct("=ii")
_LINK_GROUP = 1
_NEWLINK, _DELLINK, _GETLINK = 16, 17, 18
_ERROR = 2
_REQUEST_ACK = 1 | 4
_MAX_EVENTS = 8192
_FENCE_TIMEOUT = 0.75


@dataclass(frozen=True)
class WatchCut:
    watch_id: str
    cursor: int
    ready: bool


@dataclass(frozen=True)
class LinkEvent:
    kind: str
    ifindex: int


def _subscribed(pid: int) -> bool:
    """Identify the child's subscribed route socket by its actual fd inode."""
    root = Path(f"/proc/{pid}")
    sockets = set()
    with os.scandir(root / "fd") as entries:
        for count, fd in enumerate(entries, 1):
            if count > 65536:
                raise OSError("ip monitor has too many file descriptors")
            try:
                target = os.readlink(fd.path)
            except FileNotFoundError:
                continue
            match = re.fullmatch(r"socket:\[([0-9]+)\]", target)
            if match:
                sockets.add(match[1])
    lines = read_text(root / "net/netlink", encoding="ascii").splitlines()
    if not lines or lines[0].split() != [
        "sk", "Eth", "Pid", "Groups", "Rmem", "Wmem", "Dump", "Locks", "Drops", "Inode",
    ]:
        raise OSError("unrecognized /proc netlink table")
    for line in lines[1:]:
        row = line.split()
        if len(row) != 10:
            raise OSError("malformed /proc netlink row")
        if row[9] in sockets and row[1] == "0" and int(row[3], 16) & _LINK_GROUP:
            if int(row[8]) != 0:
                raise OSError("ip monitor netlink drop counter is nonzero")
            return True
    return False


class _KernelFence:
    """Receive link notifications ahead of an acknowledged local RTM_GETLINK."""

    def __init__(self) -> None:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
            sock.bind((0, _LINK_GROUP))
            self.index = socket.if_nametoindex("lo")
        except BaseException:
            sock.close()
            raise
        self.sock = sock
        self.sequence = 0

    def read(self, append: Callable[[LinkEvent], None]) -> None:
        # Linux 6.18 serializes this single-link lookup against RTNL mutations.
        self.sequence = self.sequence % 0xFFFFFFFF + 1
        sequence = self.sequence
        body = _IFINFO.pack(0, 0, 0, self.index, 0, 0)
        request = _NLMSG.pack(
            _NLMSG.size + len(body), _GETLINK, _REQUEST_ACK, sequence, 0
        ) + body
        deadline = monotonic() + 0.35
        self.sock.settimeout(0.35)
        self.sock.sendto(request, (0, 0))
        replied = acknowledged = False

        while not acknowledged:
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError("route-netlink fence timed out")
            self.sock.settimeout(remaining)
            data, _, flags, (sender, group) = self.sock.recvmsg(256 * 1024)
            if sender != 0 or flags & socket.MSG_TRUNC or not data:
                raise OSError("invalid or truncated route-netlink datagram")

            offset = 0
            while offset < len(data):
                if len(data) - offset < _NLMSG.size:
                    raise OSError("truncated route-netlink header")
                length, kind, _, seq, _ = _NLMSG.unpack_from(data, offset)
                if length < _NLMSG.size or offset + length > len(data):
                    raise OSError("invalid route-netlink message length")
                payload = offset + _NLMSG.size

                if kind in (_NEWLINK, _DELLINK):
                    if length < _NLMSG.size + _IFINFO.size:
                        raise OSError("truncated route-netlink link message")
                    index = _IFINFO.unpack_from(data, payload)[3]
                    if index <= 0:
                        raise OSError("invalid route-netlink interface index")
                    if group == _LINK_GROUP:
                        append(LinkEvent("new" if kind == _NEWLINK else "del", index))
                    elif group == 0 and seq == sequence and kind == _NEWLINK:
                        if index != self.index or replied:
                            raise OSError("unexpected route-netlink fence reply")
                        replied = True
                    else:
                        raise OSError("unexpected route-netlink link message")
                elif kind == _ERROR and group == 0 and seq == sequence:
                    if length < _NLMSG.size + 4:
                        raise OSError("truncated route-netlink acknowledgement")
                    error = struct.unpack_from("=i", data, payload)[0]
                    if error or not replied or acknowledged:
                        raise OSError(f"route-netlink fence failed ({error})")
                    acknowledged = True
                else:
                    raise OSError(f"unexpected route-netlink message type {kind}")
                offset += (length + 3) & ~3

        error = self.sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        if error:
            raise OSError(error, os.strerror(error))


def _fence_worker(fd: int) -> None:
    with socket.socket(fileno=fd) as channel:
        try:
            fence = _KernelFence()
            with fence.sock:
                while request := channel.recv(2):
                    if request != b"F":
                        raise OSError("invalid fence request")
                    reply = bytearray(b"\0")

                    def append(event: LinkEvent) -> None:
                        if len(reply) >= 1 + _MAX_EVENTS * _EVENT.size:
                            raise OSError("route-netlink fence event overflow")
                        kind = _NEWLINK if event.kind == "new" else _DELLINK
                        reply.extend(_EVENT.pack(kind, event.ifindex))

                    fence.read(append)
                    channel.send(reply)
        except (OSError, ValueError) as exc:
            try:
                channel.send(b"\1" + str(exc).encode("utf-8")[:1024])
            except OSError:
                pass


class _RouteFence:
    """Supervise netlink work that may block in the kernel's RTNL path."""

    def __init__(self) -> None:
        parent, worker = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            with worker:
                self.proc = subprocess.Popen(
                    [sys.executable, "-B", "-m", "netsigint.watch",
                     "--route-fence", str(worker.fileno())],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL, pass_fds=(worker.fileno(),),
                )
        except BaseException:
            parent.close()
            raise
        self.channel = parent

    def read(self, append: Callable[[LinkEvent], None]) -> None:
        deadline = monotonic() + _FENCE_TIMEOUT
        self.channel.settimeout(_FENCE_TIMEOUT)
        if self.channel.send(b"F") != 1:
            raise OSError("could not send route-netlink fence request")

        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("route-netlink fence worker timed out")
        self.channel.settimeout(remaining)
        reply, _, flags, _ = self.channel.recvmsg(1 + _MAX_EVENTS * _EVENT.size)
        if not reply or flags & socket.MSG_TRUNC:
            raise OSError("missing or truncated route-netlink fence reply")
        if reply[0] == 1:
            raise OSError(reply[1:].decode("utf-8", errors="replace"))
        if reply[0] != 0 or (len(reply) - 1) % _EVENT.size:
            raise OSError("invalid route-netlink fence reply")
        for kind, index in _EVENT.iter_unpack(memoryview(reply)[1:]):
            if kind not in (_NEWLINK, _DELLINK) or index <= 0:
                raise OSError("invalid route-netlink fence event")
            append(LinkEvent("new" if kind == _NEWLINK else "del", index))

    def close(self) -> subprocess.Popen[bytes] | None:
        self.channel.close()
        return None if stop_child(self.proc, "route-netlink fence worker") else self.proc


class LinkWatch:
    """Manage one ip monitor process and a bounded, generation-scoped journal.

    Call prepare(), checkpoint(), events_since(), and close() from one thread.
    Pipe readers can invalidate the generation and wake the runtime.
    """

    def __init__(
        self, wake: Callable[[], None] | None = None, *, ready_timeout: float = 0.75
    ) -> None:
        self._wake = wake
        self._ready_timeout = ready_timeout
        self._lock = Lock()
        self._proc: subprocess.Popen[bytes] | None = None
        self._guard: _RouteFence | None = None
        self._threads: list[Thread] = []
        self._retired: list[subprocess.Popen[bytes]] = []
        self._watch_id = str(uuid4())
        self._broken = True
        self._break_reason: str | None = None
        self._cursor = 0
        self._events: deque[tuple[int, LinkEvent]] = deque(maxlen=_MAX_EVENTS)

    @property
    def watch_id(self) -> str:
        with self._lock:
            return self._watch_id

    def _break(self, proc: subprocess.Popen[bytes], reason: str) -> None:
        with self._lock:
            if proc is not self._proc or self._broken:
                return
            self._broken = True
            self._watch_id = str(uuid4())
            self._break_reason = reason

    def _log_break(self) -> None:
        with self._lock:
            reason, self._break_reason = self._break_reason, None
        if reason is not None:
            LOG.warning("link watch broken: %s", reason)

    def _read_pipe(self, proc: subprocess.Popen[bytes], stderr: bool) -> None:
        pipe = proc.stderr if stderr else proc.stdout
        assert pipe is not None
        try:
            while raw := pipe.readline(65537):
                if not raw.endswith(b"\n") or len(raw) > 65536:
                    self._break(proc, "incomplete or oversized monitor line")
                    return
                line = raw.decode("utf-8")
                if stderr:
                    if not line.strip():
                        continue
                    self._break(proc, line.strip())
                    return
                if parse_monitor_line(line) is None:
                    self._break(proc, "unrecognized monitor output")
                    return
                if self._wake is not None:
                    self._wake()
        except (OSError, UnicodeError, ValueError) as exc:
            self._break(proc, str(exc))
        finally:
            self._break(proc, "monitor pipe ended")
            pipe.close()

    def prepare(self) -> None:
        with self._lock:
            proc = self._proc
            usable = proc is not None and not self._broken and proc.poll() is None
        if usable:
            return

        self.close()
        if self._retired or self._threads:
            return
        try:
            self._guard = _RouteFence()
            proc = subprocess.Popen(
                ["ip", "-o", "monitor", "link"],
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                env={**os.environ, "LC_ALL": "C"},
            )
        except OSError as exc:
            LOG.warning("could not start link monitor: %s", exc)
            self.close()
            return

        with self._lock:
            self._proc = proc
            self._watch_id = str(uuid4())
            self._broken = False
        self._events.clear()
        self._cursor = 0
        self._threads = [
            Thread(target=self._read_pipe, args=(proc, stderr), daemon=True)
            for stderr in (False, True)
        ]
        for thread in self._threads:
            thread.start()

        deadline = monotonic() + self._ready_timeout
        try:
            while proc.poll() is None:
                if _subscribed(proc.pid):
                    return
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                sleep(min(0.01, remaining))
        except (OSError, ValueError) as exc:
            self._break(proc, str(exc))
        self._break(proc, "monitor subscription readiness was not confirmed")
        self._log_break()

    def _append(self, event: LinkEvent) -> None:
        self._cursor += 1
        self._events.append((self._cursor, event))

    def checkpoint(self) -> WatchCut:
        with self._lock:
            proc = self._proc
            generation = self._watch_id
            broken = self._broken
        if proc is not None and not broken:
            try:
                if proc.poll() is not None or self._guard is None:
                    raise OSError("monitor exited")
                self._guard.read(self._append)
                if not _subscribed(proc.pid) or proc.poll() is not None:
                    raise OSError("monitor subscription lost")
            except (OSError, ValueError) as exc:
                self._break(proc, str(exc))
        self._log_break()
        with self._lock:
            ready = not self._broken and self._watch_id == generation
            return WatchCut(self._watch_id, self._cursor, ready)

    def events_since(
        self, cursor: WatchCut | None, through: WatchCut
    ) -> tuple[LinkEvent, ...] | None:
        if (
            cursor is None or not cursor.ready or not through.ready
            or cursor.watch_id != through.watch_id
            or through.watch_id != self.watch_id
            or not 0 <= cursor.cursor <= through.cursor <= self._cursor
        ):
            return None
        if self._events and cursor.cursor < self._events[0][0] - 1:
            return None
        return tuple(
            event for position, event in self._events
            if cursor.cursor < position <= through.cursor
        )

    def close(self) -> None:
        with self._lock:
            proc, self._proc = self._proc, None
            if not self._broken:
                self._watch_id = str(uuid4())
            self._broken = True
        self._retired = [child for child in self._retired if child.poll() is None]
        if self._guard is not None:
            child = self._guard.close()
            if child is not None:
                self._retired.append(child)
            self._guard = None
        if proc is not None and not stop_child(proc, "ip monitor"):
            self._retired.append(proc)

        deadline = monotonic() + 0.5
        for thread in self._threads:
            thread.join(timeout=max(0, deadline - monotonic()))
        self._threads = [thread for thread in self._threads if thread.is_alive()]
        if self._threads:
            LOG.warning("ip monitor pipe readers did not exit before the deadline")
        self._log_break()


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "--route-fence":
        raise SystemExit("expected the route-netlink worker invocation")
    _fence_worker(int(sys.argv[2]))
