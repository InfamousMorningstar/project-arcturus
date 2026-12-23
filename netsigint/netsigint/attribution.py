"""Docker namespace attribution for host veth counters."""

from __future__ import annotations

import os
import re
import select
import socket
import struct
import subprocess
import sys
import time
from collections import defaultdict
from collections.abc import Callable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from time import monotonic

from ._linux_io import read_text, run_text
from .adapter_parse import Link, ParseError, load_json, parse_veth_eth0

_CONTAINER_ID = re.compile(r"[0-9a-f]{64}")
_TARGET_ID = re.compile(r"[0-9a-f]{12,64}")
_CONTAINER_NAME = re.compile(r"/[A-Za-z0-9][A-Za-z0-9_.-]*")
_UTC_TIMESTAMP = re.compile(
    r"([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2})"
    r"(?:\.([0-9]{1,9}))?Z"
)
_INSPECT_FORMAT = (
    '{"id":{{json .Id}},"name":{{json .Name}},"pid":{{json .State.Pid}},'
    '"started":{{json .State.StartedAt}},"mode":{{json .HostConfig.NetworkMode}}}'
)
DEFAULT_RUNC_ROOT = Path("/run/docker/runtime-runc/moby")
_PROBE_ERRORS = (OSError, subprocess.SubprocessError, ParseError, UnicodeError)
_NLMSG = struct.Struct("=IHHII")
_NLA = struct.Struct("=HH")
_RTGEN = b"\0" * 4
_RTM_NEWNSID, _RTM_GETNSID = 88, 90
_NETNSA_NSID, _NETNSA_FD, _NETNSA_TARGET_NSID, _NETNSA_CURRENT_NSID = 1, 3, 4, 5


@dataclass(frozen=True)
class Container:
    container_id: str
    name: str
    pid: int
    started: str
    network_mode: str


@dataclass(frozen=True)
class Endpoint:
    inode: int
    ifindex: int | None = None
    peer_ifindex: int | None = None
    host_nsid: int | None = None
    process_inode: int = 0


@dataclass(frozen=True)
class Owner:
    container_id: str
    name: str
    netns_inode: int
    overlap_group: str
    primary: bool
    incarnation: str


@dataclass(frozen=True)
class MappingIssue:
    container_id: str | None
    ifindex: int | None
    reason: str


@dataclass(frozen=True)
class OwnerMapping:
    by_index: dict[int, tuple[Owner, ...]]
    issues: tuple[MappingIssue, ...] = ()
    observed_ns: int | None = None


def is_veth(link: Link) -> bool:
    return (
        link.ifname.startswith("veth") and link.link_type == "ether"
        and (link.kind == "veth" or (link.kind is None and link.peer_ifindex is not None))
    )


def parse_docker_inspect(text: str) -> dict[str, Container]:
    """Parse the projected, newline-delimited Docker inspect output."""
    result = {}
    for line in text.splitlines():
        row = load_json(line)
        if not isinstance(row, dict):
            raise ParseError("expected Docker inspect object")
        cid, name, pid = row.get("id"), row.get("name"), row.get("pid")
        started, mode = row.get("started"), row.get("mode")
        if (
            not isinstance(cid, str) or not _CONTAINER_ID.fullmatch(cid)
            or not isinstance(name, str) or not _CONTAINER_NAME.fullmatch(name)
            or type(pid) is not int or not 0 < pid < (1 << 31)
            or not isinstance(started, str) or not started.strip()
            or not isinstance(mode, str) or not mode.strip()
            or cid in result
        ):
            raise ParseError("invalid or duplicate running Docker container")
        result[cid] = Container(cid, name[1:], pid, started, mode)
    return result


def _primary(container: Container, inventory: Mapping[str, Container]) -> Container:
    seen = set()
    while container.network_mode.startswith("container:"):
        if container.container_id in seen:
            raise ParseError("namespace sharing cycle")
        seen.add(container.container_id)
        target = container.network_mode.partition(":")[2]
        if not _TARGET_ID.fullmatch(target):
            raise ParseError("namespace target is not a Docker container ID")
        candidates = [cid for cid in inventory if cid.startswith(target)]
        if len(candidates) != 1:
            raise ParseError("namespace target is missing or ambiguous")
        container = inventory[candidates[0]]
    return container


def discover_owners(
    links: Mapping[int, Link],
    host_inode: int,
    inventory: Callable[[], dict[str, Container]],
    endpoint: Callable[[Container, bool], Endpoint],
) -> OwnerMapping:
    """Discover owners from two matching Docker inventories around the probes."""
    first = inventory()
    issues = []
    primaries = {}
    for cid, container in first.items():
        try:
            primaries[cid] = _primary(container, first)
        except ParseError as exc:
            issues.append(MappingIssue(cid, None, str(exc)))

    measured: dict[str, Endpoint] = {}
    candidates: dict[int, list[Owner]] = defaultdict(list)
    claims: dict[int, set[str]] = defaultdict(set)
    for cid, primary in sorted(primaries.items()):
        if cid != primary.container_id or primary.network_mode in ("host", "none"):
            continue
        peer_index = None
        try:
            observation = endpoint(primary, True)
            peer_index = observation.peer_ifindex
            host_peer = links.get(peer_index)
            if (
                observation.inode <= 0 or observation.inode == host_inode
                or observation.process_inode <= 0
                or host_peer is None or not is_veth(host_peer) or not host_peer.up
                or host_peer.kind != "veth" or observation.ifindex is None
                or host_peer.peer_ifindex != observation.ifindex
            ):
                raise ParseError("eth0 did not identify a reciprocal live host veth")
            if observation.host_nsid is None or host_peer.peer_nsid != observation.host_nsid:
                raise ParseError("host veth peer namespace does not match the pinned container namespace")
            measured[cid] = observation
            claims[host_peer.ifindex].add(cid)
        except _PROBE_ERRORS as exc:
            issues.append(MappingIssue(cid, peer_index, str(exc)))

    blocked = set()
    for cid, primary in sorted(primaries.items()):
        if primary.network_mode in ("host", "none"):
            continue
        observation = measured.get(primary.container_id)
        if observation is None:
            if cid != primary.container_id:
                issues.append(MappingIssue(cid, None, "namespace owner has no verified endpoint"))
            continue
        index = observation.peer_ifindex
        assert index is not None
        is_primary = cid == primary.container_id
        container = first[cid]
        identity = observation
        if not is_primary:
            try:
                identity = endpoint(container, False)
                if identity.inode != observation.inode or identity.process_inode <= 0:
                    raise ParseError("shared container namespace or process identity did not verify")
            except _PROBE_ERRORS as exc:
                blocked.add(index)
                issues.append(MappingIssue(cid, index, str(exc)))
                continue
        candidates[index].append(Owner(
            cid, container.name, observation.inode, f"netns:{observation.inode}",
            is_primary, f"{container.pid}/{container.started}/{identity.process_inode}",
        ))

    for index, owners in claims.items():
        if len(owners) > 1:
            blocked.add(index)
            issues.append(MappingIssue(None, index, "multiple primary containers claimed the veth"))

    if first != inventory():
        issues.append(MappingIssue(None, None, "Docker inventory changed during scan"))
        return OwnerMapping({}, tuple(issues))

    by_index = {
        index: tuple(owners) for index, owners in candidates.items() if index not in blocked
    }
    for index, link in links.items():
        if is_veth(link) and link.up and index not in by_index:
            issues.append(MappingIssue(None, index, "live host veth has no verified owner"))
    return OwnerMapping(by_index, tuple(issues))


def _utc_order(value: object) -> tuple[datetime, str]:
    match = _UTC_TIMESTAMP.fullmatch(value) if isinstance(value, str) else None
    if match is None:
        raise ParseError("invalid Docker or runc UTC timestamp")
    try:
        return datetime.fromisoformat(match[1]), (match[2] or "").ljust(9, "0")
    except ValueError as exc:
        raise ParseError("invalid Docker or runc UTC timestamp") from exc


# CHG-2026-070 preflight: on the live NAS runc writes `created` ~40 ms AFTER Docker's
# State.StartedAt, so a strict created <= started ordering rejected every container.
# The incarnation is pinned by pid + init start ticks (checked against /proc) + pidfd;
# the timestamps only need to agree to within a small window.
_INCARNATION_SKEW_NS = 10 * 1_000_000_000


def _utc_ns(value: object) -> int:
    moment, fraction = _utc_order(value)
    return int(moment.replace(tzinfo=timezone.utc).timestamp()) * 1_000_000_000 + int(fraction)


def _runtime_start_ticks(root: Path, container: Container) -> int:
    state = load_json(read_text(root / container.container_id / "state.json", encoding="utf-8"))
    if not isinstance(state, dict):
        raise ParseError("invalid runc state")
    pid, ticks = state.get("init_process_pid"), state.get("init_process_start")
    if (
        state.get("id") != container.container_id
        or type(pid) is not int or pid != container.pid
        or type(ticks) is not int or ticks <= 0
        or abs(_utc_ns(state.get("created")) - _utc_ns(container.started)) > _INCARNATION_SKEW_NS
    ):
        raise ParseError("runc state does not match the Docker incarnation")
    return ticks


def _start_ticks(proc: Path) -> int:
    _, sep, fields = read_text(proc / "stat", encoding="utf-8", limit=65536).rpartition(") ")
    fields = fields.split()
    if not sep or len(fields) <= 19 or not fields[19].isascii() or not fields[19].isdigit():
        raise ParseError("invalid process start timestamp")
    return int(fields[19])


def _require_alive(pidfd: int) -> None:
    poll = select.poll()
    poll.register(pidfd, select.POLLIN)
    if poll.poll(0):
        raise ParseError("Docker init process exited during lookup")


def _lookup_nsid(fd: int, timeout: float, *, target_nsid: int | None = None) -> int:
    """Resolve a pinned FD in the host or a host-relative target namespace."""
    attrs = struct.pack("=HHI", 8, _NETNSA_FD, fd)
    if target_nsid is not None:
        attrs += struct.pack("=HHi", 8, _NETNSA_TARGET_NSID, target_nsid)
    body = _RTGEN + attrs
    request = _NLMSG.pack(_NLMSG.size + len(body), _RTM_GETNSID, 1, 1, 0) + body
    deadline = monotonic() + timeout

    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE) as sock:
        sock.bind((0, 0))
        sock.settimeout(timeout)
        if sock.sendto(request, (0, 0)) != len(request):
            raise OSError("short RTM_GETNSID request")
        remaining = deadline - monotonic()
        if remaining <= 0:
            raise TimeoutError("RTM_GETNSID exceeded its deadline")
        sock.settimeout(remaining)
        data, _, flags, sender = sock.recvmsg(4096)

    start = _NLMSG.size + len(_RTGEN)
    if sender != (0, 0) or flags & socket.MSG_TRUNC or len(data) < start:
        raise ParseError("invalid RTM_GETNSID reply")
    length, kind, _, sequence, _ = _NLMSG.unpack_from(data)
    if length != len(data) or kind != _RTM_NEWNSID or sequence != 1 or data[_NLMSG.size] != 0:
        raise ParseError("unexpected RTM_GETNSID reply")

    values = {}
    for offset in range(start, length, 8):
        if offset + 8 > length:
            raise ParseError("truncated RTM_GETNSID attribute")
        size, attr = _NLA.unpack_from(data, offset)
        if size != 8 or attr not in (_NETNSA_NSID, _NETNSA_CURRENT_NSID) or attr in values:
            raise ParseError("invalid RTM_GETNSID attribute")
        values[attr] = struct.unpack_from("=i", data, offset + _NLA.size)[0]
    nsid = values.get(_NETNSA_NSID, -1)
    if nsid < 0:
        raise ParseError("peer network namespace has no assigned NSID")
    return nsid


def read_owners(
    links: Mapping[int, Link],
    host_inode: int,
    runc_root: Path = DEFAULT_RUNC_ROOT,
) -> OwnerMapping:
    """Read Docker and runc state, retaining namespace and PID FDs through the scan."""
    if sys.maxsize <= (1 << 32):
        raise ParseError("owner continuity requires 64-bit pidfs inode identities")

    deadline = monotonic() + 8
    docker = ["docker", "--host", "unix:///var/run/docker.sock", "container"]
    env = {**os.environ, "LC_ALL": "C"}
    for key in ("DOCKER_CONTEXT", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_TLS"):
        env.pop(key, None)

    def remaining() -> float:
        seconds = deadline - monotonic()
        if seconds <= 0:
            raise TimeoutError("Docker namespace scan exceeded its deadline")
        return min(seconds, 2.0)

    def inventory() -> dict[str, Container]:
        text = run_text(docker + ["ls", "--quiet", "--no-trunc"], timeout=remaining(), env=env)
        ids = text.splitlines()
        if not ids:
            return {}
        if len(ids) > 512 or len(set(ids)) != len(ids) or not all(
            _CONTAINER_ID.fullmatch(cid) for cid in ids
        ):
            raise ParseError("invalid or oversized Docker container list")
        text = run_text(
            docker + ["inspect", "--format", _INSPECT_FORMAT, *ids],
            timeout=remaining(), env=env,
        )
        result = parse_docker_inspect(text)
        if result.keys() != set(ids):
            raise ParseError("Docker list and inspect results disagree")
        return result

    with ExitStack() as pins:
        def pin(fd: int) -> int:
            pins.callback(os.close, fd)
            return fd

        host_fd = pin(os.open("/proc/self/ns/net", os.O_RDONLY | os.O_CLOEXEC))
        if os.fstat(host_fd).st_ino != host_inode:
            raise ParseError("host namespace changed before the owner scan")
        identities: dict[str, tuple[Path, int, int, int]] = {}

        def endpoint(container: Container, need_link: bool) -> Endpoint:
            remaining()
            proc = Path(f"/proc/{container.pid}")
            pidfd = pin(os.pidfd_open(container.pid))
            _require_alive(pidfd)
            ticks = _runtime_start_ticks(runc_root, container)
            if _start_ticks(proc) != ticks:
                raise ParseError("Docker PID start ticks do not match runc init")
            process_inode = os.fstat(pidfd).st_ino
            namespace = proc / "ns/net"
            fd = pin(os.open(namespace, os.O_RDONLY | os.O_CLOEXEC))
            inode = os.fstat(fd).st_ino
            local = peer = host_nsid = None
            if need_link:
                if inode == host_inode:
                    raise ParseError("container eth0 is in the host namespace")
                local, peer, eth0_nsid = parse_veth_eth0(run_text(
                    ["nsenter", f"--net=/proc/self/fd/{fd}", "--",
                     "ip", "-j", "-d", "link", "show", "eth0"],
                    timeout=remaining(), pass_fds=(fd,),
                ))
                host_nsid = _lookup_nsid(fd, min(0.35, remaining()))
                reverse_nsid = _lookup_nsid(
                    host_fd, min(0.35, remaining()), target_nsid=host_nsid,
                )
                if eth0_nsid != reverse_nsid:
                    raise ParseError("eth0 peer namespace does not match the pinned host namespace")

            if _start_ticks(proc) != ticks or namespace.stat().st_ino != inode:
                raise ParseError("Docker PID or namespace changed during lookup")
            _require_alive(pidfd)
            identities[container.container_id] = (proc, pidfd, ticks, inode)
            return Endpoint(inode, local, peer, host_nsid, process_inode)

        mapping = discover_owners(links, host_inode, inventory, endpoint)
        observed_ns = time.clock_gettime_ns(time.CLOCK_BOOTTIME)
        for cid, (proc, pidfd, ticks, inode) in identities.items():
            remaining()
            try:
                current = (_start_ticks(proc), (proc / "ns/net").stat().st_ino)
                if current != (ticks, inode):
                    raise ParseError("Docker PID or namespace changed during scan")
                _require_alive(pidfd)
            except _PROBE_ERRORS as exc:
                return OwnerMapping({}, mapping.issues + (MappingIssue(cid, None, str(exc)),))
        return replace(mapping, observed_ns=observed_ns)
