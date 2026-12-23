"""Append-only collector tables and whole-window attribution queries."""

from __future__ import annotations

import sqlite3
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import astuple, dataclass

from .attribution import MappingIssue, Owner
from .engine import Record
from .semantics import CrossDomainSum, Domain, Registry
from .store import _transaction

_SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS veth_owner (
        boot_id TEXT NOT NULL,
        ifindex INT NOT NULL CHECK (ifindex > 0),
        ifname TEXT NOT NULL,
        first_seen_boottime INT NOT NULL CHECK (first_seen_boottime >= 0),
        last_seen_boottime INT NOT NULL CHECK (last_seen_boottime >= first_seen_boottime),
        container_id TEXT NOT NULL,
        container_name TEXT NOT NULL,
        netns_inode INT NOT NULL CHECK (netns_inode > 0),
        overlap_group TEXT NOT NULL,
        is_primary INT NOT NULL CHECK (is_primary IN (0, 1)),
        incarnation TEXT NOT NULL,
        PRIMARY KEY (boot_id, ifindex, ifname, first_seen_boottime,
                     last_seen_boottime, container_id)
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS veth_owner_failure (
        id INTEGER PRIMARY KEY,
        boot_id TEXT NOT NULL,
        boottime_ns INT NOT NULL,
        container_id TEXT,
        ifindex INT,
        reason TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS collector_health (
        id INTEGER PRIMARY KEY,
        boot_id TEXT,
        boottime_ns INT,
        wall_ms INT,
        batch_id TEXT REFERENCES batches(batch_id),
        cpu_ns INT NOT NULL CHECK (cpu_ns >= 0),
        duration_ns INT NOT NULL CHECK (duration_ns >= 0),
        network_bytes INT NOT NULL CHECK (network_bytes = 0),
        outcome TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS collector_health_batch_id ON collector_health (batch_id)",
)


@dataclass(frozen=True)
class OwnerWindow:
    boot_id: str
    ifindex: int
    ifname: str
    first_ns: int
    last_ns: int
    owners: tuple[Owner, ...]


@dataclass(frozen=True)
class Health:
    boot_id: str | None
    boottime_ns: int | None
    wall_ms: int | None
    batch_id: str | None
    cpu_ns: int
    duration_ns: int
    outcome: str


def init_schema(conn: sqlite3.Connection) -> None:
    with _transaction(conn):
        for statement in _SCHEMA:
            conn.execute(statement)


def baseline_id(conn: sqlite3.Connection, key: str) -> str | None:
    """Fetch one engine baseline ID without decoding checkpoint state in Python."""
    # Collector interface keys are quoted JSON path labels.
    row = conn.execute(
        "SELECT json_extract(state, ?) FROM checkpoint WHERE id = 1",
        (f'$.baselines."{key}".obs_id',),
    ).fetchone()
    return row[0] if row is not None and isinstance(row[0], str) else None


def append_cycle(
    conn: sqlite3.Connection,
    health: Health,
    windows: Iterable[OwnerWindow],
    issues: Iterable[MappingIssue],
) -> None:
    with _transaction(conn):
        conn.executemany(
            """
            INSERT INTO veth_owner (
                boot_id, ifindex, ifname, first_seen_boottime, last_seen_boottime,
                container_id, container_name, netns_inode, overlap_group, is_primary,
                incarnation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                (window.boot_id, window.ifindex, window.ifname, window.first_ns,
                 window.last_ns, *astuple(owner))
                for window in windows for owner in window.owners
            ),
        )
        conn.executemany(
            """
            INSERT INTO veth_owner_failure
                (boot_id, boottime_ns, container_id, ifindex, reason)
            VALUES (?, ?, ?, ?, ?)
            """,
            ((health.boot_id, health.boottime_ns, *astuple(issue)) for issue in issues),
        )
        conn.execute(
            """
            INSERT INTO collector_health (
                boot_id, boottime_ns, wall_ms, batch_id, cpu_ns, duration_ns,
                outcome, network_bytes
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 0)
            """,
            astuple(health),
        )


def owners_for(conn: sqlite3.Connection, record: Record) -> tuple[Owner, ...]:
    """Return a single stable owner group covering the whole counted window."""
    start, end = record.from_at, record.to_at
    if (
        record.kind != "counted" or start.boot_id is None or start.boot_id != end.boot_id
        or start.boottime_ns is None or end.boottime_ns is None
        or start.boottime_ns >= end.boottime_ns
    ):
        return ()
    parts = record.series.split(":")
    if (
        len(parts) != 4 or parts[0] != "if" or not parts[1].startswith("veth")
        or not parts[2].isascii() or not parts[2].isdigit() or len(parts[2]) > 10
        or parts[3] not in ("rx", "tx")
    ):
        return ()
    lo, hi = start.boottime_ns, end.boottime_ns
    rows = conn.execute(
        """
        SELECT first_seen_boottime, last_seen_boottime, container_id, container_name,
               netns_inode, overlap_group, is_primary, incarnation
        FROM veth_owner
        WHERE boot_id = ? AND ifindex = ? AND ifname = ?
          AND first_seen_boottime <= ? AND last_seen_boottime >= ?
        ORDER BY first_seen_boottime, last_seen_boottime, container_id
        """,
        (start.boot_id, int(parts[2]), parts[1], hi, lo),
    )
    segments: dict[tuple[int, int], list[Owner]] = defaultdict(list)
    for first, last, cid, name, inode, group, primary, incarnation in rows:
        segments[first, last].append(Owner(cid, name, inode, group, bool(primary), incarnation))

    group = ()
    coverage = lo
    for (first, last), owners in segments.items():
        current = tuple(owners)
        if (
            sum(owner.primary for owner in current) != 1
            or len({(owner.netns_inode, owner.overlap_group) for owner in current}) != 1
            or (group and group != current)
            or first > coverage
        ):
            return ()
        group = current
        coverage = max(coverage, last)
    return group if coverage >= hi else ()


def attribute_record(conn: sqlite3.Connection, record: Record) -> Owner | None:
    return next((owner for owner in owners_for(conn, record) if owner.primary), None)


def sum_attributed(
    conn: sqlite3.Connection,
    registry: Registry,
    selections: Iterable[tuple[str, Record]],
) -> tuple[Domain, str, int]:
    """Sum container-labeled records, refusing to count shared records twice."""
    seen = set()
    by_series: dict[str, int] = defaultdict(int)
    for container_id, record in selections:
        if record.rec_id in seen:
            raise CrossDomainSum("same counted record selected twice, including shared aliases")
        if not any(owner.container_id == container_id for owner in owners_for(conn, record)):
            raise ValueError("container lacks ownership coverage for the counted record")
        seen.add(record.rec_id)
        by_series[record.series] += record.bytes
    return registry.sum(list(by_series.items()))
