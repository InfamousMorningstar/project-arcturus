"""Bounded local reads and child-process cleanup for the Linux collector."""

from __future__ import annotations

import logging
import os
import selectors
import subprocess
from collections.abc import Sequence
from pathlib import Path
from time import monotonic

LOG = logging.getLogger(__name__)
READ_LIMIT = 2 * 1024 * 1024
_stalled_command: subprocess.Popen[bytes] | None = None


def read_text(path: Path, *, encoding: str, limit: int = READ_LIMIT) -> str:
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if len(data) > limit:
        raise OSError(f"{path} exceeds the {limit}-byte read limit")
    return data.decode(encoding)


def stop_child(proc: subprocess.Popen[bytes], label: str) -> bool:
    """Attempt termination and reaping within two bounded waits."""
    if proc.poll() is not None:
        return True
    try:
        proc.terminate()
        proc.wait(timeout=0.5)
    except subprocess.TimeoutExpired:
        LOG.warning("%s did not exit after SIGTERM", label)
        try:
            proc.kill()
            proc.wait(timeout=0.5)
        except subprocess.TimeoutExpired:
            LOG.warning("%s did not exit after SIGKILL", label)
            return False
        except OSError as exc:
            LOG.warning("could not kill or reap %s: %s", label, exc)
            return False
    except OSError as exc:
        LOG.warning("could not terminate or reap %s: %s", label, exc)
        return False
    return True


def run_text(
    args: Sequence[str],
    *,
    timeout: float,
    pass_fds: tuple[int, ...] = (),
    env: dict[str, str] | None = None,
    reject_stderr: bool = False,
    limit: int = READ_LIMIT,
) -> str:
    """Drain both pipes with independent byte caps and a shared deadline."""
    global _stalled_command

    if _stalled_command is not None:
        if _stalled_command.poll() is None:
            raise OSError("previous collector command has not exited")
        _stalled_command = None
    if timeout <= 0:
        raise TimeoutError(f"{args[0]} exceeded its deadline")

    deadline = monotonic() + timeout
    proc = subprocess.Popen(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        bufsize=0, pass_fds=pass_fds,
        env=env if env is not None else {**os.environ, "LC_ALL": "C"},
    )
    stdout, stderr = proc.stdout, proc.stderr
    assert stdout is not None and stderr is not None
    output = {"stdout": bytearray(), "stderr": bytearray()}

    try:
        with selectors.DefaultSelector() as selector:
            selector.register(stdout, selectors.EVENT_READ, "stdout")
            selector.register(stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                remaining = deadline - monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"{args[0]} exceeded its deadline")
                for key, _ in selector.select(remaining):
                    data = output[key.data]
                    chunk = os.read(key.fd, min(65536, limit + 1 - len(data)))
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    data.extend(chunk)
                    if len(data) > limit:
                        raise OSError(f"{args[0]} {key.data} exceeds the {limit}-byte read limit")

        returncode = proc.wait(timeout=max(0, deadline - monotonic()))
        if returncode:
            raise subprocess.CalledProcessError(returncode, args)
        if reject_stderr and output["stderr"].strip():
            raise OSError(f"{args[0]} wrote to stderr")
        return output["stdout"].decode("utf-8")
    finally:
        stdout.close()
        stderr.close()
        if proc.poll() is None and not stop_child(proc, args[0]):
            _stalled_command = proc
