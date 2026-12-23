"""Run the Linux interface sampler until SIGTERM or SIGINT.

Launch with python3 -B -m netsigint.run. The chronyc Unix client socket is
runtime IPC. Chronyc may create and unlink it in chrony's runtime directory.
"""

from __future__ import annotations

import sys

if __name__ == "__main__" and not sys.flags.dont_write_bytecode:
    raise SystemExit("launch with python3 -B -m netsigint.run")

import argparse
import logging
import math
import os
import signal
import time
from contextlib import closing
from pathlib import Path
from threading import Event

from .attribution import DEFAULT_RUNC_ROOT
from .collector import KERNEL_EVIDENCE_ID, Collector, LinuxReaders
from .semantics import Registry
from .store import open_store
from .watch import LinkWatch


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path)
    parser.add_argument("--interval", type=float, default=5)
    parser.add_argument("--log", type=Path)
    parser.add_argument("--chrony-socket", default="/var/run/chrony/chronyd.sock")
    parser.add_argument("--runc-root", type=Path, default=DEFAULT_RUNC_ROOT)
    parser.add_argument("--lifetime-contract", default=KERNEL_EVIDENCE_ID)
    args = parser.parse_args(argv)
    if not sys.flags.dont_write_bytecode:
        parser.error("launch with python3 -B -m netsigint.run")
    if not math.isfinite(args.interval) or args.interval <= 0:
        parser.error("--interval must be finite and positive")
    if sys.platform != "linux" or os.geteuid() != 0:
        parser.error("the live collector requires Linux and root for nsenter")

    import fcntl

    try:
        readers = LinuxReaders(args.chrony_socket, args.runc_root)
        readers.host_netns_inode()
    except (ValueError, OSError) as exc:
        parser.error(str(exc))
    if not args.lifetime_contract.strip():
        parser.error("--lifetime-contract must be a nonempty evidence ID")

    log_path = args.log if args.log is not None else args.db.with_suffix(args.db.suffix + ".log")
    if log_path.resolve() == args.db.resolve() or (
        log_path.exists() and args.db.exists() and log_path.samefile(args.db)
    ):
        parser.error("the log and DB must be separate files")
    handler = logging.FileHandler(log_path, encoding="utf-8")
    formatter = logging.Formatter("%(asctime)sZ %(levelname)s %(name)s: %(message)s")
    formatter.converter = time.gmtime
    handler.setFormatter(formatter)
    logging.basicConfig(level=logging.INFO, handlers=[handler])
    log = logging.getLogger(__name__)

    stopping = False
    wake = Event()

    def stop(_signum: int, _frame: object) -> None:
        nonlocal stopping
        stopping = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)

    with closing(open_store(args.db)) as conn, args.db.open("rb") as lock:
        try:
            fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            log.error("a collector already holds the ledger lock")
            return 1

        watch = LinkWatch(wake.set)
        try:
            collector = Collector(
                conn, Registry(), readers, watch, lifetime_contract=args.lifetime_contract
            )
            log.info("interface collector started")
            while not stopping:
                wake.clear()
                due = time.monotonic() + args.interval
                collector.cycle()
                while not stopping:
                    remaining = due - time.monotonic()
                    if remaining <= 0 or wake.wait(min(remaining, 0.25)):
                        break
        finally:
            watch.close()
            log.info("interface collector stopped")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
