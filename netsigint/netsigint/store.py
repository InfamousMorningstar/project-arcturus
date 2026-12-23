"""Durable, append-only storage for engine observations and records."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import struct
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing, contextmanager
from dataclasses import asdict, dataclass, fields
from functools import lru_cache
from os import PathLike
from pathlib import Path
from time import sleep, time_ns
from typing import Literal

from .engine import RULES_VERSION, At, Engine, Evidence, Obs, Record
from .report import PERIOD_KINDS, Totals, period_totals
from .semantics import Registry

SCHEMA_VERSION = 3
BUSY_TIMEOUT_MS = 5_000
OBS_FIELDS = tuple(field.name for field in fields(Obs))
FAIL_POINTS = (
    "before_records",
    "before_checkpoint",
    "before_commit",
    "sleep_before_commit",
)

# A compact observation identifier consists of two dictionary IDs.
# The first occupies the high bits and the second the low 24 bits, so series
# terms first seen after ~16.7M dictionary entries fall back to literal TEXT
# (at one cycle-prefix term per 5 s that is years away; 16 bits ran out in days).
# Literal TEXT is the lossless fallback.
_ID_SHIFT = 24
_ID_MASK = (1 << _ID_SHIFT) - 1
_ID_HEAD_LIMIT = 1 << (63 - _ID_SHIFT)

_SCHEMA = (
    """
    CREATE TABLE schema_version (
        version INT PRIMARY KEY
    ) STRICT
    """,
    """
    CREATE TABLE batches (
        id INTEGER PRIMARY KEY,
        batch_id TEXT NOT NULL UNIQUE,
        source TEXT NOT NULL,
        committed_at_ms INT NOT NULL,
        n_obs INT NOT NULL,
        n_records INT NOT NULL,
        digest BLOB NOT NULL CHECK (length(digest) = 32)
    ) STRICT
    """,
    """
    CREATE TABLE terms (
        id INTEGER PRIMARY KEY,
        value ANY NOT NULL UNIQUE
    ) STRICT
    """,
    """
    CREATE TABLE obs_profiles (
        id INTEGER PRIMARY KEY,
        series INT NOT NULL REFERENCES terms(id),
        netns_inode ANY,
        ifindex ANY,
        ifname INT REFERENCES terms(id),
        unbroken ANY NOT NULL,
        watch_id INT REFERENCES terms(id)
    ) STRICT
    """,
    """
    CREATE TABLE record_profiles (
        id INTEGER PRIMARY KEY,
        series INT NOT NULL REFERENCES terms(id),
        kind INT NOT NULL REFERENCES terms(id),
        reason INT NOT NULL REFERENCES terms(id),
        contract_id INT REFERENCES terms(id),
        watch_id INT REFERENCES terms(id),
        rules_version INT NOT NULL REFERENCES terms(id)
    ) STRICT
    """,
    """
    CREATE TABLE obs_frames (
        id INTEGER PRIMARY KEY,
        batch_id INT NOT NULL REFERENCES batches(id)
            DEFERRABLE INITIALLY DEFERRED,
        boot_id INT REFERENCES terms(id),
        wall_ms ANY,
        boottime_ns ANY,
        utc_bound_ms ANY
    ) STRICT
    """,
    """
    CREATE TABLE record_frames (
        id INTEGER PRIMARY KEY,
        batch_id INT NOT NULL REFERENCES batches(id)
            DEFERRABLE INITIALLY DEFERRED,
        from_boot INT REFERENCES terms(id),
        from_wall ANY,
        from_ns ANY,
        from_bound ANY,
        to_boot INT REFERENCES terms(id),
        to_wall ANY,
        to_ns ANY,
        to_bound ANY,
        place_lo ANY,
        place_hi ANY,
        evidence_from ANY,
        evidence_to ANY
    ) STRICT
    """,
    """
    CREATE TABLE observations (
        obs_id ANY NOT NULL UNIQUE,
        frame_id INT NOT NULL REFERENCES obs_frames(id),
        profile_id INT NOT NULL REFERENCES obs_profiles(id),
        value ANY,
        watch_from_obs_id ANY
    ) STRICT
    """,
    """
    CREATE TABLE records (
        id INTEGER PRIMARY KEY,
        rec_id ANY NOT NULL UNIQUE,
        frame_id INT NOT NULL REFERENCES record_frames(id),
        profile_id INT NOT NULL REFERENCES record_profiles(id),
        byte_count ANY NOT NULL,
        input_0 ANY,
        input_1 ANY,
        resolved_by ANY,
        has_links INT NOT NULL CHECK (has_links IN (0, 1))
    ) STRICT
    """,
    """
    CREATE TABLE record_links (
        record_id INT NOT NULL REFERENCES records(id),
        role INT NOT NULL CHECK (role IN (0, 1)),
        position INT NOT NULL CHECK (position >= 0),
        identifier ANY NOT NULL,
        PRIMARY KEY (record_id, role, position)
    ) STRICT, WITHOUT ROWID
    """,
    """
    CREATE TABLE checkpoint (
        id INT PRIMARY KEY CHECK (id = 1),
        rules_version TEXT NOT NULL,
        state TEXT NOT NULL,
        batch_id TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE source_progress (
        source TEXT PRIMARY KEY,
        cursor TEXT,
        batch_id TEXT NOT NULL
    ) STRICT
    """,
    # The profile lookup indexes also cover their leading FK columns.
    """
    CREATE INDEX obs_profiles_lookup ON obs_profiles
        (series, netns_inode, ifindex, ifname, unbroken, watch_id)
    """,
    """
    CREATE INDEX record_profiles_lookup ON record_profiles
        (series, kind, reason, contract_id, watch_id, rules_version)
    """,
    "CREATE INDEX obs_profiles_ifname ON obs_profiles (ifname)",
    "CREATE INDEX obs_profiles_watch ON obs_profiles (watch_id)",
    "CREATE INDEX record_profiles_kind ON record_profiles (kind)",
    "CREATE INDEX record_profiles_reason ON record_profiles (reason)",
    "CREATE INDEX record_profiles_contract ON record_profiles (contract_id)",
    "CREATE INDEX record_profiles_watch ON record_profiles (watch_id)",
    "CREATE INDEX record_profiles_rules ON record_profiles (rules_version)",
    "CREATE INDEX obs_frames_batch ON obs_frames (batch_id)",
    "CREATE INDEX obs_frames_boot ON obs_frames (boot_id)",
    "CREATE INDEX record_frames_batch ON record_frames (batch_id)",
    "CREATE INDEX record_frames_from_boot ON record_frames (from_boot)",
    "CREATE INDEX record_frames_to_boot ON record_frames (to_boot)",
    "CREATE INDEX observations_frame ON observations (frame_id)",
    "CREATE INDEX observations_profile ON observations (profile_id)",
    "CREATE INDEX records_frame ON records (frame_id)",
    "CREATE INDEX records_profile ON records (profile_id)",
    # record_links' primary key starts with record_id.
)

_OBS_SELECT = """
    SELECT o.obs_id, p.series, f.wall_ms, f.boottime_ns, f.boot_id,
           o.value, p.netns_inode, p.ifindex, p.ifname, f.utc_bound_ms,
           p.unbroken, p.watch_id, o.watch_from_obs_id
    FROM observations AS o
    JOIN obs_profiles AS p ON p.id = o.profile_id
    JOIN obs_frames AS f ON f.id = o.frame_id
"""

_RECORD_SELECT = """
    SELECT r.id, r.rec_id, p.series, p.kind, p.reason,
           f.from_wall, f.from_ns, f.from_boot, f.from_bound,
           f.to_wall, f.to_ns, f.to_boot, f.to_bound,
           r.byte_count, f.place_lo, f.place_hi,
           r.input_0, r.input_1,
           p.contract_id, p.watch_id,
           f.evidence_from, f.evidence_to,
           p.rules_version, r.resolved_by, r.has_links
    FROM records AS r
    JOIN record_profiles AS p ON p.id = r.profile_id
    JOIN record_frames AS f ON f.id = r.frame_id
"""


class SchemaVersionError(ValueError):
    """The database does not have the supported schema version."""


class BatchConflict(ValueError):
    """A batch ID was reused with a different digest."""


class ObservationConflict(ValueError):
    """An observation ID was reused with a different body."""


class RecordConflict(ValueError):
    """A record ID was reused with a different body."""


class InjectedFailure(RuntimeError):
    """The transaction reached a requested failure point."""


@dataclass(frozen=True)
class IngestResult:
    status: Literal["committed", "already_committed"]
    n_obs: int
    n_records: int


def _encode_frozenset(value: object) -> list:
    if isinstance(value, frozenset):
        return sorted(value, key=_canonical_json)
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


def _canonical_json(value: object) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
        default=_encode_frozenset,
    )


def _sha256(value: object) -> str:
    return hashlib.sha256(_canonical_json(value).encode("ascii")).hexdigest()


def _observation(value: Obs | Mapping[str, object]) -> Obs:
    if isinstance(value, Obs):
        return Obs(**{name: getattr(value, name) for name in OBS_FIELDS})
    return Obs(**{name: value[name] for name in OBS_FIELDS if name in value})


def _scalar(value: object) -> object:
    """Preserve canonical scalar types outside SQLite's native integer range.

    Ordinary signed integers and NULL use their native SQLite representations.
    Tagged BLOBs preserve unsigned counters, arbitrary integers, floats,
    booleans and unusual quarantined values.
    """
    if value is None:
        return None
    if type(value) is int:
        if -(1 << 63) <= value < (1 << 63):
            return value
        if 0 <= value < (1 << 64):
            return b"u" + value.to_bytes(8, "big")
        return b"i" + str(value).encode("ascii")
    if type(value) is float:
        return b"f" + struct.pack(">d", value)
    if type(value) is bool:
        return b"t" if value else b"b"
    if type(value) is str:
        return value

    # Engine.process can quarantine malformed counter values.
    # This escape is for individual unusual values, never an Obs/Record body.
    return b"j" + _canonical_json(value).encode("ascii")


def _unscalar(value: object) -> object:
    if not isinstance(value, bytes):
        return value
    tag, payload = value[:1], value[1:]
    if tag == b"u":
        return int.from_bytes(payload, "big")
    if tag == b"i":
        return int(payload)
    if tag == b"f":
        return struct.unpack(">d", payload)[0]
    if tag == b"t":
        return True
    if tag == b"b":
        return False
    if tag == b"j":
        return json.loads(payload)
    raise ValueError("unknown stored scalar tag")


def _digest_id(value: str | None) -> bytes | str | None:
    """Pack only canonical lowercase SHA-256 strings."""
    if value is not None and len(value) == 64:
        try:
            packed = bytes.fromhex(value)
        except ValueError:
            pass
        else:
            if len(packed) == 32 and packed.hex() == value:
                return packed
    return value


def _undigest_id(value: bytes | str | None) -> str | None:
    return value.hex() if isinstance(value, bytes) else value


@contextmanager
def _transaction(
    conn: sqlite3.Connection, begin: str = "BEGIN IMMEDIATE",
) -> Iterator[None]:
    conn.execute(begin)
    try:
        yield
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise


def _check_schema_version(conn: sqlite3.Connection) -> None:
    version_table = conn.execute(
        "SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = 'schema_version'"
    ).fetchone()
    if version_table is None:
        raise SchemaVersionError("database has no schema_version table")
    versions = conn.execute("SELECT version FROM schema_version").fetchall()
    if versions != [(SCHEMA_VERSION,)]:
        raise SchemaVersionError(
            f"expected schema version {SCHEMA_VERSION}, found {versions!r}"
        )


def open_store(path: str | PathLike[str]) -> sqlite3.Connection:
    """Open a file-backed store and initialize a new database atomically."""
    conn = sqlite3.connect(path, isolation_level=None)
    try:
        conn.execute(f"PRAGMA busy_timeout = {BUSY_TIMEOUT_MS}")
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA synchronous = FULL")
        mode = conn.execute("PRAGMA journal_mode = WAL").fetchone()[0]
        if mode != "wal":
            raise sqlite3.OperationalError(f"store requires WAL journal mode, got {mode}")

        with _transaction(conn):
            existing = conn.execute(
                "SELECT 1 FROM sqlite_schema WHERE name NOT GLOB 'sqlite_*' LIMIT 1"
            ).fetchone()
            if existing is None:
                for statement in _SCHEMA:
                    conn.execute(statement)
                conn.execute(
                    "INSERT INTO schema_version (version) VALUES (?)", (SCHEMA_VERSION,)
                )
            _check_schema_version(conn)
    except BaseException:
        conn.close()
        raise
    return conn


def _load_engine(conn: sqlite3.Connection, registry: Registry) -> Engine:
    engine = Engine(registry)
    row = conn.execute(
        "SELECT rules_version, state FROM checkpoint WHERE id = 1"
    ).fetchone()
    if row is not None:
        version, state = row
        if version != RULES_VERSION:
            raise ValueError(f"unsupported checkpoint rules version: {version!r}")
        engine.load(json.loads(state))
    return engine


def _fail(fail_at: str | None, point: str) -> None:
    if fail_at == point:
        raise InjectedFailure(point)


class _Reader:
    """Decode stored rows without retaining an unbounded dictionary cache."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn

        @lru_cache(maxsize=4096)
        def term(key):
            if key is None:
                return None
            row = conn.execute(
                "SELECT value FROM terms WHERE id = ?", (key,)
            ).fetchone()
            if row is None:
                raise ValueError(f"missing dictionary entry {key}")
            return _unscalar(row[0])

        self.term = term

    def obs_id(self, value):
        if type(value) is int:
            head = self.term(value >> _ID_SHIFT)
            tail = self.term(value & _ID_MASK)
            return head + ":" + tail
        return _unscalar(value)

    def observation(self, row) -> Obs:
        (
            obs_id, series, wall, ns, boot, value, inode, index, name,
            bound, unbroken, watch, previous,
        ) = row
        return Obs(
            series=self.term(series),
            obs_id=self.obs_id(obs_id),
            wall_ms=_unscalar(wall),
            boottime_ns=_unscalar(ns),
            boot_id=self.term(boot),
            value=_unscalar(value),
            netns_inode=_unscalar(inode),
            ifindex=_unscalar(index),
            ifname=self.term(name),
            utc_bound_ms=_unscalar(bound),
            lifecycle_watch_unbroken=_unscalar(unbroken),
            watch_id=self.term(watch),
            watch_from_obs_id=self.obs_id(previous),
        )

    def record(self, row) -> Record:
        (
            row_id, rec_id, series, kind, reason,
            from_wall, from_ns, from_boot, from_bound,
            to_wall, to_ns, to_boot, to_bound,
            byte_count, lo, hi, input_0, input_1,
            contract, watch, evidence_from, evidence_to,
            rules, resolved, has_links,
        ) = row

        inputs = [
            self.obs_id(value)
            for value in (input_0, input_1)
            if value is not None
        ]
        members = []
        if has_links:
            for role, identifier in self.conn.execute(
                """
                SELECT role, identifier FROM record_links
                WHERE record_id = ? ORDER BY role, position
                """,
                (row_id,),
            ):
                if role == 0:
                    inputs.append(self.obs_id(identifier))
                else:
                    members.append(_undigest_id(identifier))

        return Record(
            series=self.term(series),
            kind=self.term(kind),
            reason=self.term(reason),
            from_at=At(
                _unscalar(from_wall),
                _unscalar(from_ns),
                self.term(from_boot),
                _unscalar(from_bound),
            ),
            to_at=At(
                _unscalar(to_wall),
                _unscalar(to_ns),
                self.term(to_boot),
                _unscalar(to_bound),
            ),
            bytes=_unscalar(byte_count),
            place_lo=_unscalar(lo),
            place_hi=_unscalar(hi),
            rec_id=_undigest_id(rec_id),
            input_obs_ids=tuple(inputs),
            evidence=Evidence(
                self.term(contract),
                self.term(watch),
                (_unscalar(evidence_from), _unscalar(evidence_to)),
            ),
            rules_version=self.term(rules),
            resolved_by=_undigest_id(resolved),
            member_rec_ids=tuple(members),
        )


class _Writer:
    """Transaction-local interning and frame sharing."""

    def __init__(self, conn: sqlite3.Connection, batch: int):
        self.conn = conn
        self.batch = batch
        self.reader = _Reader(conn)
        self.terms = {}
        self.obs_profiles = {}
        self.record_profiles = {}
        self.obs_frames = {}
        self.record_frames = {}

    def term(self, value):
        if value is None:
            return None
        encoded = _scalar(value)
        key = self.terms.get(encoded)
        if key is None:
            row = self.conn.execute(
                "SELECT id FROM terms WHERE value = ?", (encoded,)
            ).fetchone()
            if row is None:
                key = self.conn.execute(
                    "INSERT INTO terms (value) VALUES (?)", (encoded,)
                ).lastrowid
            else:
                key = row[0]
            self.terms[encoded] = key
        return key

    def obs_id(self, value):
        if value is None:
            return None
        if not isinstance(value, str):
            # Preserve malformed scalar fields without confusing them
            # with packed integer identifiers.
            return b"j" + _canonical_json(value).encode("ascii")

        parts = value.split(":", 2)
        if len(parts) != 3:
            return value

        # Split literally, without parsing or regenerating any component.
        # Leading zeroes, additional colons and arbitrary suffixes survive.
        head = self.term(parts[0] + ":" + parts[1])
        tail = self.term(parts[2])
        if head < _ID_HEAD_LIMIT and tail <= _ID_MASK:
            return (head << _ID_SHIFT) | tail
        return value

    def _intern(self, table, columns, values, cache):
        key = cache.get(values)
        if key is not None:
            return key

        # IS gives NULL-safe equality. Both lookup indexes include every
        # column, and BEGIN IMMEDIATE serializes competing writers.
        where = " AND ".join(f"{column} IS ?" for column in columns)
        row = self.conn.execute(
            f"SELECT id FROM {table} WHERE {where}", values
        ).fetchone()
        if row is None:
            placeholders = ",".join("?" for _ in values)
            key = self.conn.execute(
                f"INSERT INTO {table} VALUES (NULL,{placeholders})", values
            ).lastrowid
        else:
            key = row[0]
        cache[values] = key
        return key

    def _frame(self, table, values, cache):
        # Frames belong to exactly one batch. Looking in the transaction's
        # cache is sufficient, even when many series share one timestamp.
        key = cache.get(values)
        if key is None:
            placeholders = ",".join("?" for _ in values)
            key = self.conn.execute(
                f"INSERT INTO {table} VALUES (NULL,?,{placeholders})",
                (self.batch, *values),
            ).lastrowid
            cache[values] = key
        return key

    def observation(self, obs: Obs, body: dict) -> bool:
        identifier = self.obs_id(obs.obs_id)
        stored = self.conn.execute(
            _OBS_SELECT + " WHERE o.obs_id = ?", (identifier,)
        ).fetchone()
        if stored is not None:
            previous = self.reader.observation(stored)
            if _canonical_json(asdict(previous)) != _canonical_json(body):
                raise ObservationConflict(obs.obs_id)
            return False

        profile = self._intern(
            "obs_profiles",
            ("series", "netns_inode", "ifindex", "ifname", "unbroken", "watch_id"),
            (
                self.term(obs.series),
                _scalar(obs.netns_inode),
                _scalar(obs.ifindex),
                self.term(obs.ifname),
                _scalar(obs.lifecycle_watch_unbroken),
                self.term(obs.watch_id),
            ),
            self.obs_profiles,
        )
        frame = self._frame(
            "obs_frames",
            (
                self.term(obs.boot_id),
                _scalar(obs.wall_ms),
                _scalar(obs.boottime_ns),
                _scalar(obs.utc_bound_ms),
            ),
            self.obs_frames,
        )
        self.conn.execute(
            """
            INSERT INTO observations
                (obs_id, frame_id, profile_id, value, watch_from_obs_id)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                identifier, frame, profile, _scalar(obs.value),
                self.obs_id(obs.watch_from_obs_id),
            ),
        )
        return True

    def record(self, record: Record) -> bool:
        identifier = _digest_id(record.rec_id)
        stored = self.conn.execute(
            _RECORD_SELECT + " WHERE r.rec_id = ?", (identifier,)
        ).fetchone()
        if stored is not None:
            previous = self.reader.record(stored)
            if _canonical_json(asdict(previous)) != _canonical_json(asdict(record)):
                raise RecordConflict(record.rec_id)
            return False

        evidence = record.evidence
        profile = self._intern(
            "record_profiles",
            (
                "series", "kind", "reason", "contract_id",
                "watch_id", "rules_version",
            ),
            (
                self.term(record.series),
                self.term(record.kind),
                self.term(record.reason),
                self.term(evidence.contract_id),
                self.term(evidence.watch_id),
                self.term(record.rules_version),
            ),
            self.record_profiles,
        )
        start, end = record.from_at, record.to_at
        frame = self._frame(
            "record_frames",
            (
                self.term(start.boot_id),
                _scalar(start.wall_ms),
                _scalar(start.boottime_ns),
                _scalar(start.utc_bound_ms),
                self.term(end.boot_id),
                _scalar(end.wall_ms),
                _scalar(end.boottime_ns),
                _scalar(end.utc_bound_ms),
                _scalar(record.place_lo),
                _scalar(record.place_hi),
                _scalar(evidence.clock_bounds_ms[0]),
                _scalar(evidence.clock_bounds_ms[1]),
            ),
            self.record_frames,
        )

        inputs = record.input_obs_ids
        has_links = len(inputs) > 2 or bool(record.member_rec_ids)
        row_id = self.conn.execute(
            """
            INSERT INTO records (
                rec_id, frame_id, profile_id, byte_count,
                input_0, input_1, resolved_by, has_links
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                identifier,
                frame,
                profile,
                _scalar(record.bytes),
                self.obs_id(inputs[0]) if inputs else None,
                self.obs_id(inputs[1]) if len(inputs) > 1 else None,
                _digest_id(record.resolved_by),
                int(has_links),
            ),
        ).lastrowid

        if has_links:
            self.conn.executemany(
                """
                INSERT INTO record_links (record_id, role, position, identifier)
                VALUES (?, ?, ?, ?)
                """,
                (
                    (row_id, 0, position, self.obs_id(value))
                    for position, value in enumerate(inputs[2:], start=2)
                ),
            )
            self.conn.executemany(
                """
                INSERT INTO record_links (record_id, role, position, identifier)
                VALUES (?, ?, ?, ?)
                """,
                (
                    (row_id, 1, position, _digest_id(value))
                    for position, value in enumerate(record.member_rec_ids)
                ),
            )
        return True


def ingest_batch(
    conn: sqlite3.Connection,
    registry: Registry,
    batch_id: str,
    source: str,
    observations: Iterable[Obs | Mapping[str, object]],
    cursor: str | None,
    *,
    fail_at: str | None = None,
) -> IngestResult:
    """Commit a batch and its checkpoint, or recognize an exact replay."""
    if fail_at is not None and fail_at not in FAIL_POINTS:
        raise ValueError(f"unknown failure point: {fail_at!r}")

    clean = [_observation(value) for value in observations]
    bodies = [asdict(obs) for obs in clean]
    digest = bytes.fromhex(
        _sha256({"observations": bodies, "source": source, "cursor": cursor})
    )

    with _transaction(conn):
        batch = conn.execute(
            "SELECT digest FROM batches WHERE batch_id = ?", (batch_id,)
        ).fetchone()
        if batch is not None:
            if batch[0] != digest:
                raise BatchConflict(batch_id)
            return IngestResult("already_committed", 0, 0)

        engine = _load_engine(conn, registry)

        # The INTEGER PRIMARY KEY supplies an indexed maximum lookup.
        # BEGIN IMMEDIATE prevents another writer allocating this number.
        batch_number = conn.execute(
            "SELECT coalesce(max(id), 0) + 1 FROM batches"
        ).fetchone()[0]
        writer = _Writer(conn, batch_number)

        n_obs = 0
        records: list[Record] = []
        for obs, body in zip(clean, bodies):
            # An earlier insertion in this transaction is visible here too.
            if writer.observation(obs, body):
                records.extend(engine.process(obs))
                n_obs += 1

        _fail(fail_at, "before_records")

        n_records = 0
        for record in records:
            if writer.record(record):
                n_records += 1

        _fail(fail_at, "before_checkpoint")
        conn.execute(
            """
            INSERT INTO checkpoint (id, rules_version, state, batch_id)
            VALUES (1, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                rules_version = excluded.rules_version,
                state = excluded.state,
                batch_id = excluded.batch_id
            """,
            (RULES_VERSION, _canonical_json(engine.dump()), batch_id),
        )
        conn.execute(
            """
            INSERT INTO source_progress (source, cursor, batch_id) VALUES (?, ?, ?)
            ON CONFLICT(source) DO UPDATE SET
                cursor = excluded.cursor,
                batch_id = excluded.batch_id
            """,
            (source, cursor, batch_id),
        )
        conn.execute(
            """
            INSERT INTO batches (
                id, batch_id, source, committed_at_ms, n_obs, n_records, digest
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_number, batch_id, source, time_ns() // 1_000_000,
                n_obs, n_records, digest,
            ),
        )
        _fail(fail_at, "before_commit")
        if fail_at == "sleep_before_commit":
            sleep(0.05)

    return IngestResult("committed", n_obs, n_records)


def load_records(conn: sqlite3.Connection) -> list[Record]:
    """Read records in batch commit order and insertion order within each batch."""
    reader = _Reader(conn)
    # The append-only integer primary key is allocated in insertion order.
    # BEGIN IMMEDIATE makes that order identical to batch commit order.
    return [
        reader.record(row)
        for row in conn.execute(_RECORD_SELECT + " ORDER BY r.id")
    ]


def load_observations(
    conn: sqlite3.Connection,
    *,
    batch_id: str | None = None,
    series: str | None = None,
) -> list[Obs]:
    """Read stored observations in insertion order, optionally for one batch or series."""
    reader = _Reader(conn)
    where, params = [], []
    if batch_id is not None:
        where.append("f.batch_id = (SELECT id FROM batches WHERE batch_id = ?)")
        params.append(batch_id)
    if series is not None:
        where.append("p.series = (SELECT id FROM terms WHERE value = ?)")
        params.append(series)
    sql = _OBS_SELECT + (" WHERE " + " AND ".join(where) if where else "") + " ORDER BY o.rowid"
    return [reader.observation(row) for row in conn.execute(sql, params)]


def report(conn: sqlite3.Connection, kind: str) -> dict[str, Totals]:
    return period_totals(load_records(conn), kind)


def backup(conn: sqlite3.Connection, path: str | PathLike[str]) -> None:
    """Copy a consistent snapshot through SQLite's online backup API."""
    with closing(sqlite3.connect(path)) as target:
        conn.backup(target)


def verify_backup(path: str | PathLike[str]) -> str:
    """Hash both reports and the decoded checkpoint from one read snapshot."""
    uri = Path(path).resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None)) as conn:
        with _transaction(conn, "BEGIN"):
            _check_schema_version(conn)
            row = conn.execute(
                "SELECT id, rules_version, state, batch_id FROM checkpoint WHERE id = 1"
            ).fetchone()
            checkpoint = None
            if row is not None:
                checkpoint = {
                    "id": row[0],
                    "rules_version": row[1],
                    "state": json.loads(row[2]),
                    "batch_id": row[3],
                }
            return _sha256({
                "reports": {kind: report(conn, kind) for kind in PERIOD_KINDS},
                "checkpoint": checkpoint,
            })
