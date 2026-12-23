"""Collect one host interface batch per cycle and maintain attribution evidence."""

from __future__ import annotations

import logging
import os
import re
import sqlite3
import subprocess
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from sqlite3 import Connection
from typing import Protocol

from . import collector_store, store
from ._linux_io import read_text, run_text
from .adapter_parse import Link, ParseError, parse_chrony_csv, parse_links
from .attribution import DEFAULT_RUNC_ROOT, MappingIssue, OwnerMapping, is_veth, read_owners
from .collector_store import Health, OwnerWindow
from .engine import Obs
from .semantics import Domain, Registry, Reset, SeriesSpec
from .watch import LinkEvent, WatchCut

LOG = logging.getLogger(__name__)
NIC = "enp3s0"
NIC_RATE_BPS = 2_500_000_000
KERNEL_EVIDENCE_ID = "evidence/kernel-counter-lifetime.md"
OWNER_INTERVAL_NS = 60_000_000_000
CHRONY_MAX_AGE_NS = 64_000_000_000
MAX_DUMP_NS = 1_000_000_000
NS_PER_MS = 1_000_000
_BOOT_ID = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
)
_INTERFACE_KEY = re.compile(r"if:(enp3s0|veth[A-Za-z0-9_.-]{0,11}):([1-9][0-9]{0,9}):(rx|tx)")
_READ_ERRORS = (OSError, subprocess.SubprocessError, ParseError, UnicodeError)


class Watch(Protocol):
    def prepare(self) -> None: ...
    def checkpoint(self) -> WatchCut: ...
    def events_since(
        self, cursor: WatchCut | None, through: WatchCut
    ) -> tuple[LinkEvent, ...] | None: ...


class Readers(Protocol):
    def boot_id(self) -> str: ...
    def boottime_ns(self) -> int: ...
    def wall_ns(self) -> int: ...
    def cpu_ns(self) -> int: ...
    def host_netns_inode(self) -> int: ...
    def chrony(self) -> str: ...
    def links(self) -> str: ...
    def owners(self, links: Mapping[int, Link], host_inode: int) -> OwnerMapping: ...


class LinuxReaders:
    def __init__(
        self,
        chrony_socket: str = "/var/run/chrony/chronyd.sock",
        runc_root: Path = DEFAULT_RUNC_ROOT,
    ) -> None:
        if not chrony_socket.startswith("/") or "," in chrony_socket:
            raise ValueError("chrony requires one absolute Unix socket path")
        if not runc_root.is_absolute():
            raise ValueError("runc state root must be absolute")
        self.chrony_socket = chrony_socket
        self.runc_root = runc_root

    @staticmethod
    def _command(*args: str) -> str:
        return run_text(args, timeout=3, reject_stderr=True)

    def boot_id(self) -> str:
        return read_text(
            Path("/proc/sys/kernel/random/boot_id"), encoding="ascii", limit=128,
        ).strip()

    def boottime_ns(self) -> int:
        return time.clock_gettime_ns(time.CLOCK_BOOTTIME)

    def wall_ns(self) -> int:
        return time.time_ns()

    def cpu_ns(self) -> int:
        return time.process_time_ns()

    def host_netns_inode(self) -> int:
        host = os.readlink("/proc/1/ns/net")
        match = re.fullmatch(r"net:\[([1-9][0-9]*)\]", host)
        if match is None or os.readlink("/proc/self/ns/net") != host:
            raise ParseError("collector is outside PID 1's network namespace")
        return int(match[1])

    def chrony(self) -> str:
        return self._command("chronyc", "-n", "-c", "-h", self.chrony_socket, "tracking")

    def links(self) -> str:
        return self._command("ip", "-j", "-s", "-d", "link", "show")

    def owners(self, links: Mapping[int, Link], host_inode: int) -> OwnerMapping:
        return read_owners(links, host_inode, self.runc_root)


class InterfaceRegistry(Registry):
    """Resolve collector-owned series from their canonical keys on demand."""

    def __init__(self, registry: Registry, lifetime_contract: str = KERNEL_EVIDENCE_ID) -> None:
        self._registry = registry
        self._lifetime_contract = lifetime_contract

    def add(self, spec: SeriesSpec) -> None:
        self._registry.add(spec)

    def get(self, key: str) -> SeriesSpec:
        match = _INTERFACE_KEY.fullmatch(key)
        if match is None or int(match[2]) >= (1 << 31):
            return self._registry.get(key)
        physical = match[1] == NIC
        spec = SeriesSpec(
            key, Domain.PHYSICAL_INTERFACE if physical else Domain.CONTAINER_INTERFACE,
            match[3], Reset.TO_ZERO, "host",
            max_rate_bps=NIC_RATE_BPS if physical else None,
            lifetime_contract=self._lifetime_contract,
        )
        try:
            existing = self._registry.get(key)
        except KeyError:
            return spec
        if existing != spec:
            raise ValueError(f"incompatible registry entry for {key}")
        return existing


@dataclass(frozen=True)
class _OwnerScan:
    boot_id: str
    boottime_ns: int
    cut: WatchCut
    links: dict[int, str]
    mapping: OwnerMapping


def _changed(events: tuple[LinkEvent, ...]) -> set[int]:
    return {event.ifindex for event in events}


class Collector:
    def __init__(
        self,
        conn: Connection,
        registry: Registry,
        readers: Readers,
        watch: Watch,
        *,
        lifetime_contract: str = KERNEL_EVIDENCE_ID,
        ingest: Callable[..., store.IngestResult] = store.ingest_batch,
    ) -> None:
        if not lifetime_contract.strip():
            raise ValueError("kernel lifetime evidence ID is required")
        collector_store.init_schema(conn)
        self.conn = conn
        self.registry = InterfaceRegistry(registry, lifetime_contract)
        self.readers = readers
        self.watch = watch
        self._ingest = ingest
        self._last_ids: dict[str, str] = {}
        self._active: set[str] = set()
        self._last_cut: WatchCut | None = None
        self._owner_scan: _OwnerScan | None = None

    def _chrony(self) -> tuple[int | None, int]:
        start = self.readers.boottime_ns()
        try:
            text = self.readers.chrony()
        except _READ_ERRORS as exc:
            LOG.warning("chrony tracking failed: %s", exc)
            return None, self.readers.boottime_ns()
        end = self.readers.boottime_ns()
        return parse_chrony_csv(text, end - start), end

    def _owners(
        self,
        boot_id: str,
        sample_ns: int,
        links: dict[int, Link],
        host_inode: int,
        before: WatchCut,
        after: WatchCut,
        within_sample: tuple[LinkEvent, ...] | None,
    ) -> tuple[list[OwnerWindow], tuple[MappingIssue, ...]]:
        names = {index: link.ifname for index, link in links.items() if is_veth(link)}
        previous = self._owner_scan
        if previous is not None and previous.boot_id != boot_id:
            previous = None

        if within_sample is None:
            self._owner_scan = None
            return [], (MappingIssue(None, None, "owner scan lacks watch coverage"),)

        prior_events = self.watch.events_since(previous.cut, after) if previous else None
        if previous and prior_events == () and sample_ns - previous.boottime_ns < OWNER_INTERVAL_NS:
            # An interface missing from an intermediate dump breaks its owner window.
            retained = {
                index: owners for index, owners in previous.mapping.by_index.items()
                if names.get(index) == previous.links.get(index)
            }
            self._owner_scan = _OwnerScan(
                boot_id, previous.boottime_ns, previous.cut, previous.links, OwnerMapping(retained)
            )
            return [], ()

        try:
            mapping = self.readers.owners(links, host_inode)
        except _READ_ERRORS as exc:
            self._owner_scan = None
            return [], (MappingIssue(None, None, str(exc)),)

        scanned_ns = mapping.observed_ns
        if scanned_ns is None:
            scanned_ns = self.readers.boottime_ns()
        scan_end = self.watch.checkpoint()
        scan_events = self.watch.events_since(before, scan_end)
        if scan_events is None:
            self._owner_scan = None
            return [], mapping.issues + (
                MappingIssue(None, None, "watch broke during owner scan"),
            )
        changed_in_scan = _changed(scan_events)
        earlier = self.watch.events_since(previous.cut, scan_end) if previous else None
        changed_since_prior = _changed(earlier) if earlier is not None else set()

        windows = []
        issues = list(mapping.issues)
        verified = {}
        for index, owners in sorted(mapping.by_index.items()):
            if index not in names or index in changed_in_scan:
                issues.append(MappingIssue(None, index, "veth changed or vanished during owner scan"))
                continue
            first_ns = scanned_ns
            if (
                previous is not None and earlier is not None
                and index not in changed_since_prior
                and previous.links.get(index) == names[index]
                and previous.mapping.by_index.get(index) == owners
            ):
                first_ns = previous.boottime_ns
            windows.append(OwnerWindow(boot_id, index, names[index], first_ns, scanned_ns, owners))
            verified[index] = owners

        # Retain a pre-probe cut so an event just after the proof timestamp
        # remains visible to the next refresh.
        self._owner_scan = _OwnerScan(boot_id, scanned_ns, after, names, OwnerMapping(verified))
        return windows, tuple(issues)

    def cycle(self, now: int | None = None) -> store.IngestResult | None:
        """Sample once. An optional `now` supplies the sample's UTC epoch milliseconds."""
        started_ns = self.readers.boottime_ns()
        cpu_start = self.readers.cpu_ns()
        boot_id = sample_ns = wall_ms = committed_id = None
        windows = []
        issues = ()
        outcome = "read_failed"

        try:
            candidate_boot = self.readers.boot_id()
            if not _BOOT_ID.fullmatch(candidate_boot):
                raise ParseError("invalid Linux boot ID")
            boot_id = candidate_boot
            host_inode = self.readers.host_netns_inode()
            if type(host_inode) is not int or host_inode <= 0:
                raise ParseError("invalid host namespace inode")

            self.watch.prepare()
            bound, chrony_at = self._chrony()
            before = self.watch.checkpoint()
            dump_start_ns = self.readers.boottime_ns()
            wall_start_ns = self.readers.wall_ns()
            raw_links = self.readers.links()
            wall_end_ns = self.readers.wall_ns()
            sample_ns = self.readers.boottime_ns()
            wall_ms = wall_end_ns // NS_PER_MS if now is None else now

            elapsed_ns = sample_ns - dump_start_ns
            wall_elapsed_ns = wall_end_ns - wall_start_ns
            if (
                not 0 <= elapsed_ns <= MAX_DUMP_NS
                or not 0 <= wall_elapsed_ns <= MAX_DUMP_NS
                or not 0 <= sample_ns - chrony_at <= CHRONY_MAX_AGE_NS
            ):
                bound = None
            elif bound is not None:
                dump_ns = max(elapsed_ns, wall_elapsed_ns)
                rounding_ns = wall_end_ns % NS_PER_MS if now is None else 0
                bound += (dump_ns + rounding_ns + NS_PER_MS - 1) // NS_PER_MS

            after = self.watch.checkpoint()
            all_links = parse_links(raw_links)
            links = {
                index: link for index, link in all_links.items()
                if link.up and (
                    (link.ifname == NIC and link.link_type == "ether" and link.kind is None)
                    or is_veth(link)
                )
            }

            within = self.watch.events_since(before, after)
            since_previous = self.watch.events_since(self._last_cut, after)
            changed = _changed(since_previous) if since_previous is not None else set()
            prefix = f"{boot_id[:8]}:{sample_ns}"
            observations = []
            for index, link in sorted(links.items()):
                for direction, value in (("rx", link.rx_bytes), ("tx", link.tx_bytes)):
                    key = f"if:{link.ifname}:{index}:{direction}"
                    self.registry.get(key)
                    previous_id = self._last_ids.get(key)
                    if previous_id is None:
                        previous_id = collector_store.baseline_id(self.conn, key)
                    observations.append(Obs(
                        series=key, obs_id=f"{prefix}:{key}", wall_ms=wall_ms,
                        boottime_ns=sample_ns, boot_id=boot_id, value=value,
                        netns_inode=host_inode, ifindex=index, ifname=link.ifname,
                        utc_bound_ms=bound,
                        lifecycle_watch_unbroken=(
                            within is not None and since_previous is not None
                            and key in self._active and index not in changed
                        ),
                        watch_id=after.watch_id,
                        watch_from_obs_id=previous_id,
                    ))

            # The prior cut must precede the prior stats read. Using its
            # post-read cut could hide an event that followed the prior sample.
            batch = (self.conn, self.registry, prefix, "iface", tuple(observations), str(sample_ns))
            result = None
            for attempt in (1, 2):
                try:
                    result = self._ingest(*batch)
                    break
                except Exception:
                    LOG.exception("iface batch %s attempt %d failed", prefix, attempt)
            if result is not None:
                outcome = result.status
                committed_id = prefix
                self._last_ids = {obs.series: obs.obs_id for obs in observations}
                self._active = set(self._last_ids)
                self._last_cut = before if within is not None else None
            else:
                outcome = "ingest_failed"
                self._last_ids.clear()
                self._active.clear()
                self._last_cut = None

            windows, issues = self._owners(
                boot_id, sample_ns, links, host_inode, before, after, within
            )
            return result
        except (*_READ_ERRORS, sqlite3.Error) as exc:
            LOG.warning("interface sampling failed: %s", exc)
            self._last_ids.clear()
            self._active.clear()
            self._last_cut = None
            self._owner_scan = None
            return None
        finally:
            if outcome == "read_failed" and boot_id is not None:
                issue_ns = sample_ns if sample_ns is not None else started_ns
                sample_ns = issue_ns
                issues = (MappingIssue(None, None, "interface sample unavailable"),)
            health = Health(
                boot_id, sample_ns, wall_ms, committed_id,
                self.readers.cpu_ns() - cpu_start,
                self.readers.boottime_ns() - started_ns,
                outcome,
            )
            try:
                collector_store.append_cycle(self.conn, health, windows, issues)
            except Exception:
                self._owner_scan = None
                LOG.exception("could not persist collector health or attribution")
