from __future__ import annotations

import hashlib
import json
import multiprocessing
import os
import random
import signal
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict, replace
from datetime import datetime, timezone

import pytest

import netsigint.store as store
from netsigint.engine import RULES_VERSION, At, Engine, Evidence, Obs, Record
from netsigint.periods import calendar_period
from netsigint.report import PERIOD_KINDS, period_totals
from netsigint.semantics import Domain, Registry, Reset, SeriesSpec

BASE_MS = int(datetime(2026, 12, 12, 18, tzinfo=timezone.utc).timestamp()) * 1_000
COMMIT_NS = BASE_MS * 1_000_000
SOURCE = "host"
SERIES = "eth0.rx"
CUT_SERIES = "eth1.rx"

TABLES = (
    "schema_version",
    "batches",
    "terms",
    "obs_profiles",
    "record_profiles",
    "obs_frames",
    "record_frames",
    "observations",
    "records",
    "record_links",
    "checkpoint",
    "source_progress",
)

BOOT = "f7ac561d-0a43-4ebd-abc0-091b93b7d44a"
WATCH = "8316cd64-d63f-4b84-8e3b-1279e02e5f5e"
CONTRACT = "evidence/kernel-counter-lifetime.md"


@pytest.fixture(autouse=True)
def fixed_commit_clock(monkeypatch):
    monkeypatch.setattr(store, "time_ns", lambda: COMMIT_NS)


def _registry() -> Registry:
    return Registry([
        SeriesSpec(
            key=series,
            domain=Domain.PHYSICAL_INTERFACE,
            direction="rx",
            reset=Reset.TO_ZERO,
            source_kind="host",
            lifetime_contract="test-interface-lifetime",
        )
        for series in (SERIES, CUT_SERIES)
    ])


def _obs(
    number: int,
    *,
    series: str = SERIES,
    boot: str = "z-old",
    elapsed_ms: int | None = None,
    obs_id: str | None = None,
) -> Obs:
    if elapsed_ms is None:
        elapsed_ms = number * 1_000
    return Obs(
        series=series,
        obs_id=obs_id if obs_id is not None else f"obs-{number}",
        wall_ms=BASE_MS + elapsed_ms,
        boottime_ns=elapsed_ms * 1_000_000,
        boot_id=boot,
        value=number * 100,
        netns_inode=5,
        ifindex=2,
        ifname="eth0",
        utc_bound_ms=0,
        lifecycle_watch_unbroken=True,
        watch_id="test-watch",
        watch_from_obs_id=f"obs-{number - 1}",
    )


def _ingest(conn, number, observations=None, **kwargs):
    if observations is None:
        observations = [_obs(number)]
    return store.ingest_batch(
        conn, _registry(), f"batch-{number}", SOURCE, observations, str(number), **kwargs
    )


def _json(value) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode("ascii")


def _dump(conn) -> bytes:
    def cell(value):
        if isinstance(value, bytes):
            return {"sqlite_blob": value.hex()}
        return value

    result = {}
    for table in TABLES:
        order = "record_id, role, position" if table == "record_links" else "rowid"
        rows = conn.execute(f"SELECT * FROM {table} ORDER BY {order}")
        result[table] = [[cell(value) for value in row] for row in rows]
    return _json(result)


def _observations(conn):
    reader = store._Reader(conn)
    return [
        reader.observation(row)
        for row in conn.execute(store._OBS_SELECT + " ORDER BY o.rowid")
    ]


def _reports(conn):
    return {kind: store.report(conn, kind) for kind in PERIOD_KINDS}


def _live_hash(conn) -> str:
    row = conn.execute(
        "SELECT id, rules_version, state, batch_id FROM checkpoint"
    ).fetchone()
    checkpoint = None
    if row is not None:
        checkpoint = dict(zip(("id", "rules_version", "state", "batch_id"), row))
        checkpoint["state"] = json.loads(checkpoint["state"])
    return hashlib.sha256(_json({
        "reports": _reports(conn),
        "checkpoint": checkpoint,
    })).hexdigest()


def _reference_record(record):
    # Independent reconstruction of the v2 canonical JSON representation.
    data = json.loads(_json(asdict(record)))
    data["from_at"] = At(**data["from_at"])
    data["to_at"] = At(**data["to_at"])
    evidence = data["evidence"]
    evidence["clock_bounds_ms"] = tuple(evidence["clock_bounds_ms"])
    data["evidence"] = Evidence(**evidence)
    data["input_obs_ids"] = tuple(data["input_obs_ids"])
    data["member_rec_ids"] = tuple(data["member_rec_ids"])
    return Record(**data)


def test_exact_replay_is_a_logical_noop(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        observations = [_obs(1), _obs(2)]
        assert _ingest(conn, 1, observations) == store.IngestResult("committed", 2, 2)
        committed = _dump(conn)
        changes = conn.total_changes
        for _ in range(5):
            assert _ingest(conn, 1, observations, fail_at="before_records") == (
                store.IngestResult("already_committed", 0, 0)
            )
            assert _dump(conn) == committed
            assert conn.total_changes == changes
            assert not conn.in_transaction


@pytest.mark.parametrize("point", ["before_records", "before_checkpoint", "before_commit"])
def test_injected_failure_rolls_back_and_retry_matches_clean_run(tmp_path, point):
    with (
        closing(store.open_store(tmp_path / "actual.sqlite")) as actual,
        closing(store.open_store(tmp_path / "clean.sqlite")) as clean,
    ):
        _ingest(actual, 1)
        _ingest(clean, 1)
        before = _dump(actual)
        observations = [_obs(2), _obs(3)]

        with pytest.raises(store.InjectedFailure, match=point):
            _ingest(actual, 2, observations, fail_at=point)
        assert not actual.in_transaction
        assert _dump(actual) == before

        assert _ingest(actual, 2, observations) == _ingest(clean, 2, observations)
        assert _dump(actual) == _dump(clean)


@pytest.mark.parametrize("point", store.FAIL_POINTS)
def test_failed_first_batch_leaves_no_dictionary_rows(tmp_path, monkeypatch, point):
    def interrupt_sleep(seconds):
        raise store.InjectedFailure("sleep_before_commit")

    if point == "sleep_before_commit":
        monkeypatch.setattr(store, "sleep", interrupt_sleep)

    observations = [
        replace(
            _obs(1),
            obs_id="prefix:000100:arbitrary:series",
            watch_id="new-watch",
            watch_from_obs_id=None,
        ),
        replace(
            _obs(2),
            obs_id="prefix:000200:arbitrary:series",
            watch_id="new-watch",
            watch_from_obs_id="prefix:000100:arbitrary:series",
        ),
    ]
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        before = _dump(conn)
        with pytest.raises(store.InjectedFailure, match=point):
            _ingest(conn, 1, observations, fail_at=point)
        assert not conn.in_transaction
        assert _dump(conn) == before
        for table in TABLES:
            if table != "schema_version":
                assert conn.execute(
                    f"SELECT count(*) FROM {table}"
                ).fetchone() == (0,)


def test_lost_acknowledgment_after_commit(tmp_path):
    path = tmp_path / "store.sqlite"

    def ingest_and_lose_ack(conn):
        _ingest(conn, 2)
        raise ConnectionError("acknowledgment lost")

    with closing(store.open_store(path)) as conn:
        _ingest(conn, 1)
        with pytest.raises(ConnectionError, match="acknowledgment lost"):
            ingest_and_lose_ack(conn)
        committed = _dump(conn)

    with closing(store.open_store(path)) as conn:
        assert _ingest(conn, 2) == store.IngestResult("already_committed", 0, 0)
        assert _dump(conn) == committed


def _kill_worker(path, number, channel, hold_before_commit):
    store.time_ns = lambda: COMMIT_NS

    def pause(seconds):
        channel.send("before_commit")
        if hold_before_commit:
            channel.recv()
        else:
            time.sleep(seconds)

    store.sleep = pause
    with channel, closing(store.open_store(path)) as conn:
        _ingest(conn, number, fail_at="sleep_before_commit")
        channel.send("after_commit")
        channel.recv()


def _kill_ingester(ctx, path, number, phase, delay):
    parent, child = ctx.Pipe()
    worker = ctx.Process(
        target=_kill_worker,
        args=(path, number, child, phase == "before_commit"),
    )
    with parent, child:
        worker.start()
        child.close()
        try:
            assert parent.poll(6), "child did not reach the commit hook"
            assert parent.recv() == "before_commit"
            if phase == "after_commit":
                assert parent.poll(6), "child did not commit"
                assert parent.recv() == "after_commit"
            elif phase == "race":
                time.sleep(delay)
        finally:
            if worker.is_alive():
                worker.kill()
            worker.join(6)
            assert not worker.is_alive(), "killed child did not exit"

        exitcode = worker.exitcode
        worker.close()
        if os.name == "posix":
            assert exitcode == -signal.SIGKILL
        else:
            assert exitcode not in (None, 0)


def test_real_kill_recovers_whole_batch_or_no_batch(tmp_path):
    actual_path = tmp_path / "actual.sqlite"
    ctx = multiprocessing.get_context("spawn")
    rng = random.Random(18)
    phases = ("before_commit", "after_commit", "race", "race", "race", "race")

    with closing(store.open_store(tmp_path / "clean.sqlite")) as clean:
        with closing(store.open_store(actual_path)) as actual:
            _ingest(actual, 1)
        _ingest(clean, 1)

        for number, phase in enumerate(phases, start=2):
            before = _dump(clean)
            _ingest(clean, number)
            after = _dump(clean)
            _kill_ingester(ctx, actual_path, number, phase, rng.uniform(0.01, 0.09))

            with closing(store.open_store(actual_path)) as actual:
                recovered = _dump(actual)
                assert recovered in (before, after)
                if phase == "before_commit":
                    assert recovered == before
                elif phase == "after_commit":
                    assert recovered == after
                retry = _ingest(actual, number)
                expected = "already_committed" if recovered == after else "committed"
                assert retry.status == expected
                assert _dump(actual) == after
                assert actual.execute("PRAGMA foreign_key_check").fetchall() == []


def test_partial_replay_skips_old_observations(tmp_path):
    with (
        closing(store.open_store(tmp_path / "replay.sqlite")) as replay,
        closing(store.open_store(tmp_path / "clean.sqlite")) as clean,
    ):
        for number in (1, 2, 3):
            _ingest(replay, number)
            _ingest(clean, number)
        result = _ingest(replay, 4, [_obs(3), _obs(4), _obs(4), _obs(5)])
        assert result == store.IngestResult("committed", 2, 2)
        assert _ingest(clean, 4, [_obs(4), _obs(5)]) == result
        assert replay.execute(
            """
            SELECT o.obs_id
            FROM observations AS o
            JOIN obs_frames AS f ON f.id = o.frame_id
            JOIN batches AS b ON b.id = f.batch_id
            WHERE b.batch_id = 'batch-4'
            ORDER BY o.rowid
            """
        ).fetchall() == [("obs-4",), ("obs-5",)]
        assert replay.execute(
            "SELECT cursor, batch_id FROM source_progress WHERE source = ?", (SOURCE,)
        ).fetchone() == ("4", "batch-4")
        assert store.load_records(replay) == store.load_records(clean)
        assert _reports(replay) == _reports(clean)


def test_ordering_baselines_and_finalized_cuts_survive_restarts(tmp_path, monkeypatch):
    path = tmp_path / "store.sqlite"
    cut = At(BASE_MS + 5_000, 5_000_000_000, "a-new", 0)
    original_process = Engine.process

    def process_with_cut(engine, obs):
        records = original_process(engine, obs)
        if obs.obs_id == "cut-start":
            records.extend(engine.close_open(CUT_SERIES, "test-finalized", cut))
        return records

    with closing(store.open_store(path)) as conn:
        _ingest(conn, 1)
    with monkeypatch.context() as patch:
        patch.setattr(Engine, "process", process_with_cut)
        with closing(store.open_store(path)) as conn:
            _ingest(conn, 2, [
                _obs(2, boot="a-new"),
                _obs(3, boot="a-new", series=CUT_SERIES, obs_id="cut-start"),
            ])

    with closing(store.open_store(path)) as conn:
        _ingest(conn, 3, [
            _obs(30, boot="a-new", elapsed_ms=1_500, obs_id="late-active"),
            _obs(31, elapsed_ms=8_000, obs_id="stale"),
            _obs(32, boot="a-new", elapsed_ms=4_000, series=CUT_SERIES, obs_id="late-cut"),
            _obs(3, boot="a-new"),
            _obs(6, boot="a-new", series=CUT_SERIES, obs_id="after-cut"),
        ])

    with closing(store.open_store(path)) as conn:
        records = store.load_records(conn)
        assert [
            (record.input_obs_ids[0], record.reason)
            for record in records if record.kind == "quarantined"
        ] == [
            ("late-active", "late"),
            ("stale", "stale_boot"),
            ("late-cut", "late"),
        ]
        counted = [record for record in records if record.kind == "counted"]
        assert [(record.input_obs_ids, record.bytes) for record in counted] == [
            (("obs-2", "obs-3"), 100),
        ]
        after_cut, = [record for record in records if record.reason == "after_finalized"]
        assert after_cut.from_at == cut
        assert after_cut.input_obs_ids == ("after-cut",)


def test_backup_hash_and_restore_then_continue(tmp_path):
    snapshot = tmp_path / "backup #1.sqlite"
    restored = tmp_path / "restored.sqlite"
    with closing(store.open_store(tmp_path / "live.sqlite")) as live:
        _ingest(live, 1, [_obs(1), _obs(2)])
        _ingest(live, 2, [_obs(3)])
        backup_state = _dump(live)
        store.backup(live, snapshot)
        assert store.verify_backup(snapshot) == _live_hash(live)
        _ingest(live, 3, [_obs(4), _obs(5)])
        assert store.verify_backup(snapshot) != _live_hash(live)
        expected = _dump(live)
        expected_hash = _live_hash(live)

    with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)) as source:
        store.backup(source, restored)
    with closing(store.open_store(restored)) as conn:
        assert _dump(conn) == backup_state
        _ingest(conn, 3, [_obs(4), _obs(5)])
        assert _dump(conn) == expected
        assert _live_hash(conn) == expected_hash


def test_disk_full_rolls_back_and_connection_can_retry(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        _ingest(conn, 1)
        before = _dump(conn)
        pages = conn.execute("PRAGMA page_count").fetchone()[0]
        original_limit = conn.execute("PRAGMA max_page_count").fetchone()[0]
        assert conn.execute(f"PRAGMA max_page_count = {pages}").fetchone()[0] == pages
        observations = [_obs(2), replace(_obs(3), ifname="x" * 512_000)]

        with pytest.raises(sqlite3.OperationalError, match="database or disk is full") as err:
            _ingest(conn, 2, observations)
        assert getattr(err.value, "sqlite_errorcode", sqlite3.SQLITE_FULL) == sqlite3.SQLITE_FULL
        assert not conn.in_transaction
        assert _dump(conn) == before

        conn.execute(f"PRAGMA max_page_count = {original_limit}")
        assert _ingest(conn, 2, observations).n_obs == 2
        assert conn.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_unallowlisted_canary_never_reaches_database_or_wal(tmp_path):
    path = tmp_path / "store.sqlite"
    wal = path.with_name(path.name + "-wal")
    canary = "B0CANARY-raw-adapter-field"
    safe = _obs(1, obs_id="safe-new-observation")
    raw = {
        **asdict(safe),
        "raw_payload": {"secret": canary},
        "absence": canary,
        "restoration_proof": canary,
    }

    with closing(store.open_store(path)) as conn:
        conn.execute("PRAGMA wal_autocheckpoint = 0")
        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        assert _ingest(conn, 1, [raw]).n_obs == 1
        assert _ingest(conn, 1, [safe]).status == "already_committed"

        decoded, = _observations(conn)
        assert _json(asdict(decoded)) == _json(asdict(safe))
        assert decoded == safe

        wal_bytes = wal.read_bytes()
        assert safe.obs_id.encode("ascii") in wal_bytes
        assert canary.encode("ascii") not in wal_bytes
        assert canary.encode("ascii") not in path.read_bytes()

        conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchall()
        db_bytes = path.read_bytes()
        assert safe.obs_id.encode("ascii") in db_bytes
        assert canary.encode("ascii") not in db_bytes
        if wal.exists():
            assert canary.encode("ascii") not in wal.read_bytes()


def test_fresh_stores_have_deterministic_records_reports_and_order(tmp_path):
    streams = [
        [_obs(1, obs_id="z-baseline")],
        [replace(_obs(2, obs_id="a-sample"), watch_from_obs_id="z-baseline")],
        [_obs(3, boot="a-new", obs_id="m-reboot")],
    ]
    paths = [tmp_path / "first.sqlite", tmp_path / "second.sqlite"]
    for path in paths:
        for batch_id, observations in zip(("z-batch", "a-batch", "m-batch"), streams):
            with closing(store.open_store(path)) as conn:
                store.ingest_batch(conn, _registry(), batch_id, SOURCE, observations, batch_id)

    engine = Engine(_registry())
    expected = [record for batch in streams for obs in batch for record in engine.process(obs)]
    with closing(store.open_store(paths[0])) as first, closing(store.open_store(paths[1])) as second:
        left, right = store.load_records(first), store.load_records(second)
        assert {record.rec_id for record in left} == {record.rec_id for record in right}
        assert left == right == expected
        assert _reports(first) == _reports(second)
        for totals in _reports(first).values():
            assert sum(totals[SERIES]["assigned"].values()) == 100


def test_batch_conflicts_include_source_cursor_and_observation_order(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        observations = [_obs(1), _obs(2)]
        _ingest(conn, 1, observations)
        before = _dump(conn)
        for source, cursor, payload in (
            ("other", "1", observations),
            (SOURCE, "other", observations),
            (SOURCE, "1", list(reversed(observations))),
            (SOURCE, "1", [_obs(1), replace(_obs(2), value=201)]),
        ):
            with pytest.raises(store.BatchConflict, match="batch-1"):
                store.ingest_batch(conn, _registry(), "batch-1", source, payload, cursor)
            assert _dump(conn) == before
            assert not conn.in_transaction


@pytest.mark.parametrize("already_stored", [True, False])
def test_observation_conflict_within_or_across_batches(tmp_path, already_stored):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        if already_stored:
            _ingest(conn, 1)
        before = _dump(conn)
        observations = [_obs(2), replace(_obs(1), value=101)]
        if not already_stored:
            observations.insert(0, _obs(1))

        with pytest.raises(store.ObservationConflict, match="obs-1"):
            _ingest(conn, 2, observations)
        assert _dump(conn) == before
        assert not conn.in_transaction


def test_record_body_round_trip_and_id_conflict(tmp_path, monkeypatch):
    start = At(BASE_MS, 0, "z-old", 8)
    end = At(BASE_MS + 1_000, 1_000_000_000, "z-old", 0.5)
    record = Record(
        series=SERIES,
        kind="event",
        reason="test",
        from_at=start,
        to_at=end,
        bytes=(1 << 64) - 1,
        place_lo=None,
        place_hi=None,
        rec_id="shared-record-id",
        input_obs_ids=("z-obs", "a-obs"),
        evidence=Evidence("contract", "watch", (8, 0.5)),
        resolved_by="another-record-id",
        member_rec_ids=("z-record", "a-record"),
    )

    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        monkeypatch.setattr(Engine, "process", lambda self, obs: [record, record])
        assert _ingest(conn, 1) == store.IngestResult("committed", 1, 1)
        assert _ingest(conn, 2) == store.IngestResult("committed", 1, 0)
        assert store.load_records(conn) == [record]

        decoded, = store.load_records(conn)
        assert _json(asdict(decoded)) == _json(asdict(record))
        assert type(decoded.bytes) is int

        before = _dump(conn)
        monkeypatch.setattr(
            Engine, "process", lambda self, obs: [replace(record, bytes=1)]
        )
        with pytest.raises(store.RecordConflict, match=record.rec_id):
            _ingest(conn, 3)
        assert _dump(conn) == before
        assert not conn.in_transaction


def test_store_uses_strict_tables_and_enforces_deferred_foreign_keys(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        assert conn.execute("PRAGMA journal_mode").fetchone() == ("wal",)
        assert conn.execute("PRAGMA synchronous").fetchone() == (2,)
        assert conn.execute("PRAGMA foreign_keys").fetchone() == (1,)
        assert conn.execute("PRAGMA busy_timeout").fetchone()[0] > 0
        assert {
            row[1] for row in conn.execute("PRAGMA table_list") if row[5]
        } == set(TABLES)

        for table in ("obs_frames", "record_frames"):
            conn.execute("BEGIN IMMEDIATE")
            conn.execute(f"INSERT INTO {table} (batch_id) VALUES (?)", (12345,))
            with pytest.raises(sqlite3.IntegrityError, match="FOREIGN KEY"):
                conn.execute("COMMIT")
            conn.execute("ROLLBACK")


@pytest.mark.parametrize("versions", [(), (99,), (1, 99)])
def test_rejects_unsupported_schema_versions(tmp_path, versions):
    path = tmp_path / "store.sqlite"
    with closing(store.open_store(path)) as conn:
        conn.execute("DELETE FROM schema_version")
        conn.executemany("INSERT INTO schema_version VALUES (?)", [(v,) for v in versions])
        before = _dump(conn)

    with pytest.raises(store.SchemaVersionError):
        store.open_store(path)
    with closing(sqlite3.connect(path)) as conn:
        assert _dump(conn) == before


def test_rejects_existing_database_without_version_table(tmp_path):
    path = tmp_path / "unversioned.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        conn.execute("CREATE TABLE old_data (value TEXT)")
    with pytest.raises(store.SchemaVersionError, match="no schema_version"):
        store.open_store(path)
    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table'"
        ).fetchall() == [("old_data",)]


def test_rejects_unknown_checkpoint_rules_version(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        _ingest(conn, 1)
        conn.execute("UPDATE checkpoint SET rules_version = 'unknown'")
        before = _dump(conn)

        assert _ingest(conn, 1).status == "already_committed"
        with pytest.raises(ValueError, match="unsupported checkpoint rules version"):
            _ingest(conn, 2)
        assert _dump(conn) == before
        assert not conn.in_transaction


def _fk_child_columns_without_index(conn):
    missing = []
    tables = [r[0] for r in conn.execute(
        "SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT GLOB 'sqlite_*'"
    )]
    for table in tables:
        indexed = set()
        for index in conn.execute(f"PRAGMA index_list({table})").fetchall():
            first = conn.execute(f"PRAGMA index_info({index[1]})").fetchone()
            if first is not None:
                indexed.add(first[2])
        for fk in conn.execute(f"PRAGMA foreign_key_list({table})").fetchall():
            if fk[3] not in indexed:
                missing.append((table, fk[3]))
    return missing


def test_every_foreign_key_child_column_is_indexed(tmp_path):
    # Regression for the CHG-2026-070 soak. Check both levels of the
    # batch-to-frame-to-ledger relationship.
    from netsigint import collector_store

    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        collector_store.init_schema(conn)
        assert _fk_child_columns_without_index(conn) == []
        for table, column in (
            ("obs_frames", "batch_id"),
            ("record_frames", "batch_id"),
            ("observations", "frame_id"),
            ("records", "frame_id"),
            ("observations", "profile_id"),
            ("records", "profile_id"),
        ):
            plan = " ".join(str(row[3]) for row in conn.execute(
                f"EXPLAIN QUERY PLAN SELECT 1 FROM {table} WHERE {column} = ?", (1,)
            ))
            assert "USING" in plan and "INDEX" in plan, plan


def test_version_1_database_is_rejected_not_migrated(tmp_path):
    path = tmp_path / "v1.sqlite"
    with closing(store.open_store(path)) as conn:
        conn.execute("UPDATE schema_version SET version = 1")
    with pytest.raises(store.SchemaVersionError):
        store.open_store(path)


def test_version_2_database_is_rejected_not_migrated(tmp_path):
    path = tmp_path / "v2.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        conn.executescript("""
            CREATE TABLE schema_version (version INT PRIMARY KEY) STRICT;
            INSERT INTO schema_version VALUES (2);
            CREATE TABLE observations (
                obs_id TEXT PRIMARY KEY,
                batch_id TEXT NOT NULL,
                series TEXT NOT NULL,
                body TEXT NOT NULL
            ) STRICT;
            INSERT INTO observations VALUES ('old', 'batch', 'series', '{}');
        """)

    with pytest.raises(store.SchemaVersionError):
        store.open_store(path)

    with closing(sqlite3.connect(path)) as conn:
        assert conn.execute("SELECT version FROM schema_version").fetchall() == [(2,)]
        assert conn.execute("SELECT * FROM observations").fetchall() == [
            ("old", "batch", "series", "{}")
        ]
        assert conn.execute(
            "SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name"
        ).fetchall() == [("observations",), ("schema_version",)]


def test_batch_digest_and_record_id_have_exact_binary_representation(tmp_path):
    observations = [_obs(1), _obs(2)]
    expected_digest = hashlib.sha256(_json({
        "observations": [asdict(obs) for obs in observations],
        "source": SOURCE,
        "cursor": "1",
    })).digest()

    engine = Engine(_registry())
    expected_records = [
        record for obs in observations for record in engine.process(obs)
    ]
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        _ingest(conn, 1, observations)
        assert conn.execute("SELECT digest FROM batches").fetchone() == (
            expected_digest,
        )
        assert conn.execute(
            "SELECT rec_id FROM records ORDER BY id"
        ).fetchall() == [
            (bytes.fromhex(record.rec_id),) for record in expected_records
        ]
        assert store.load_records(conn) == expected_records


@pytest.mark.parametrize("change", [
    {"watch_id": "other-watch"},
    {"boot_id": "different-boot"},
    {"ifname": "different-name"},
    {"series": CUT_SERIES},
    {"utc_bound_ms": 0.0},
    {"lifecycle_watch_unbroken": 1},
    {"watch_from_obs_id": None},
    {"value": (1 << 64) - 1},
])
def test_observation_conflict_full_canonical_content(tmp_path, change):
    original = replace(_obs(1), obs_id="boot:0001:arbitrary:rx")
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        _ingest(conn, 1, [original])
        before = _dump(conn)
        with pytest.raises(store.ObservationConflict):
            _ingest(conn, 2, [replace(original, **change)])
        assert _dump(conn) == before
        assert not conn.in_transaction


@pytest.mark.parametrize("field", [
    "reason",
    "kind",
    "series",
    "rules_version",
    "contract_id",
    "watch_id",
    "clock_bounds_ms",
    "from_at",
    "to_at",
    "place_lo",
    "place_hi",
    "bytes",
    "resolved_by",
    "member_rec_ids",
    "input_obs_ids",
])
def test_record_conflict_full_canonical_content(tmp_path, monkeypatch, field):
    record = Record(
        series=SERIES,
        kind="counted",
        reason="normal",
        from_at=At(BASE_MS, 0, "old", 0),
        to_at=At(BASE_MS + 1000, 1_000_000_000, "old", 0),
        bytes=73,
        place_lo=BASE_MS,
        place_hi=BASE_MS + 1000,
        rec_id="a" * 64,
        input_obs_ids=("one", "two", "three"),
        evidence=Evidence("contract", "watch", (0, 0)),
        member_rec_ids=("b" * 64, "member"),
    )

    changes = {
        "reason": "different-reason",
        "kind": "gap",
        "series": CUT_SERIES,
        "rules_version": "other-version",
        "from_at": replace(record.from_at, utc_bound_ms=0.0),
        "to_at": replace(record.to_at, boot_id="different"),
        "place_lo": BASE_MS - 1,
        "place_hi": BASE_MS + 1001,
        "bytes": 74,
        "resolved_by": "c" * 64,
        "member_rec_ids": ("member", "b" * 64),
        "input_obs_ids": ("one", "two", "different"),
    }
    if field in ("contract_id", "watch_id", "clock_bounds_ms"):
        value = (0.0, 0) if field == "clock_bounds_ms" else "changed"
        changed = replace(
            record, evidence=replace(record.evidence, **{field: value})
        )
    else:
        changed = replace(record, **{field: changes[field]})

    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        monkeypatch.setattr(Engine, "process", lambda self, obs: [record])
        _ingest(conn, 1)
        before = _dump(conn)
        monkeypatch.setattr(Engine, "process", lambda self, obs: [changed])
        with pytest.raises(store.RecordConflict, match=record.rec_id):
            _ingest(conn, 2)
        assert _dump(conn) == before
        assert not conn.in_transaction


def test_identifier_encodings_are_lossless_and_distinct(tmp_path):
    identifiers = [
        "plain",
        "one:colon",
        "boot:000000001:series:rx",
        "boot:1:series:rx",
        "boot:1:series:tx",
        "not:a:number:with:colons",
        "::",
        "α:零:ключ:rx",
        "123456789",
        "boot:1:",
    ]
    observations = [
        replace(
            _obs(i, obs_id=identifier),
            watch_from_obs_id=identifiers[i - 2] if i > 1 else None,
        )
        for i, identifier in enumerate(identifiers, start=1)
    ]
    path = tmp_path / "store.sqlite"
    with closing(store.open_store(path)) as conn:
        assert _ingest(conn, 1, observations).n_obs == len(observations)

    with closing(store.open_store(path)) as conn:
        assert _observations(conn) == observations
        assert _ingest(conn, 2, observations).n_obs == 0
        assert conn.execute(
            "SELECT DISTINCT typeof(obs_id) FROM observations ORDER BY 1"
        ).fetchall() == [("integer",), ("text",)]


def test_identifier_dictionary_limit_falls_back_losslessly(tmp_path):
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        conn.execute(
            "INSERT INTO terms (id, value) VALUES (?, ?)",
            (1 << 24, "large-series-key"),  # first id past the 24-bit tail field
        )
        obs = _obs(1, obs_id="boot:0001:large-series-key")
        _ingest(conn, 1, [obs])
        assert _observations(conn) == [obs]
        assert conn.execute(
            "SELECT typeof(obs_id) FROM observations"
        ).fetchone() == ("text",)
        assert _ingest(conn, 2, [obs]).n_obs == 0


def test_scalar_round_trip_and_quarantined_values(tmp_path):
    values = [
        0,
        (1 << 63) - 1,
        1 << 63,
        (1 << 64) - 1,
        1 << 64,
        -(1 << 80),
        False,
        1.0,
        None,
        "invalid",
    ]
    observations = [
        replace(
            _obs(i),
            value=value,
            utc_bound_ms=(None, 0, 0.0, -0.0, 0.125)[i % 5],
        )
        for i, value in enumerate(values, start=1)
    ]
    engine = Engine(_registry())
    expected = [
        record for obs in observations for record in engine.process(obs)
    ]

    path = tmp_path / "store.sqlite"
    with closing(store.open_store(path)) as conn:
        _ingest(conn, 1, observations)

    with closing(store.open_store(path)) as conn:
        decoded = _observations(conn)
        assert _json([asdict(o) for o in decoded]) == _json(
            [asdict(o) for o in observations]
        )
        assert _json([asdict(r) for r in store.load_records(conn)]) == _json(
            [asdict(r) for r in expected]
        )
        assert _ingest(conn, 2, observations).n_obs == 0


def test_varied_engine_round_trip_reports_and_backup(tmp_path, monkeypatch):
    base = replace(_registry().get(SERIES), max_rate_bps=1)
    registry = Registry([
        base,
        replace(base, key="unverified", lifetime_contract=None),
        replace(base, key="persisted", reset=Reset.PERSISTED),
        replace(base, key="aggregate", aggregate=True),
        replace(base, key="application", domain=Domain.APPLICATION_PAYLOAD),
    ])

    observations = [
        _obs(1),
        replace(_obs(2), value=(1 << 64) - 1, utc_bound_ms=0.5),
        _obs(3),
        replace(_obs(4), watch_id=None),
        replace(_obs(5), ifname="renamed"),
        replace(_obs(6), ifindex=None),
        _obs(7),
        replace(_obs(8), utc_bound_ms=None),
        _obs(9, boot="new"),
        _obs(10, boot="new", elapsed_ms=9000),
        _obs(11, boot="z-old"),
        replace(_obs(12, boot="new"), value=-1),
        _obs(13, boot="new", series="persisted"),
        _obs(14, boot="new", series="aggregate"),
        _obs(15, boot="new", series="application"),
        _obs(16, boot="new", series="unverified"),
        _obs(17, boot="new", series="unverified"),
        _obs(18, boot="new"),
        _obs(20, boot="new"),
        _obs(21, boot="new"),
    ]

    original = Engine.process

    def process_with_cuts(engine, obs):
        if obs.obs_id == "obs-1":
            engine.collection_start_ms = BASE_MS
        if obs.obs_id == "obs-18":
            engine.mark_discontinuity(SERIES, "adapter_break")
        result = original(engine, obs)
        if obs.obs_id == "obs-18":
            result.extend(engine.close_open(
                SERIES,
                "finalized",
                At(BASE_MS + 19000, 19_000_000_000, "new", 0),
            ))
        return result

    engine = Engine(registry)
    expected = [
        record
        for obs in observations
        for record in process_with_cuts(engine, obs)
    ]

    assert {record.kind for record in expected} == {
        "baseline", "counted", "gap", "event", "quarantined",
    }
    assert {
        "first_observation",
        "before_first_observation",
        "new_baseline",
        "normal",
        "reboot",
        "interface_changed",
        "interface_identity_unavailable",
        "counter_lifetime_unverified",
        "lifecycle_watch_unproven",
        "counter_decreased",
        "clock_inconsistent",
        "exceeds_byte_bound",
        "invalid_value",
        "late",
        "stale_boot",
        "persisted_counter",
        "aggregate_unsupported",
        "non_interface_counter",
        "after_finalized",
        "adapter_break",
        "finalized",
    } <= {record.reason for record in expected}

    reference = [_reference_record(record) for record in expected]
    reference_reports = {
        kind: period_totals(reference, kind) for kind in PERIOD_KINDS
    }
    reference_checkpoint = {
        "id": 1,
        "rules_version": RULES_VERSION,
        "state": json.loads(_json(engine.dump())),
        "batch_id": "varied",
    }
    expected_hash = hashlib.sha256(_json({
        "reports": reference_reports,
        "checkpoint": reference_checkpoint,
    })).hexdigest()

    path = tmp_path / "store.sqlite"
    snapshot = tmp_path / "backup.sqlite"
    monkeypatch.setattr(Engine, "process", process_with_cuts)

    with closing(store.open_store(path)) as conn:
        result = store.ingest_batch(
            conn, registry, "varied", SOURCE, observations, "cursor"
        )
        assert result == store.IngestResult(
            "committed", len(observations), len(reference)
        )
        store.backup(conn, snapshot)

    with closing(store.open_store(path)) as conn:
        assert _observations(conn) == observations
        actual = store.load_records(conn)
        assert actual == reference
        assert _json([asdict(r) for r in actual]) == _json(
            [asdict(r) for r in expected]
        )
        assert _reports(conn) == reference_reports
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

    assert store.verify_backup(snapshot) == expected_hash


def test_round_trip_arbitrary_record_tuples_and_independent_evidence(
    tmp_path, monkeypatch,
):
    _, _, boundary = calendar_period(BASE_MS)
    start = At(boundary - 1000, 10_000_000_000, BOOT, 0)
    end = At(boundary + 1000, 12_000_000_000, BOOT, 0.0)

    record = Record(
        series=SERIES,
        kind="counted",
        reason="hourly_compaction",
        from_at=start,
        to_at=end,
        bytes=(1 << 64) + 123,
        place_lo=boundary - 1000,
        place_hi=boundary + 1000,
        rec_id="d" * 64,
        input_obs_ids=(
            "plain",
            "α:00001:arbitrary:series",
            "third",
            "third",
            "final",
        ),
        evidence=Evidence(None, WATCH, (None, 1.25)),
        rules_version="custom-rules",
        resolved_by="e" * 64,
        member_rec_ids=("a" * 64, "literal", "b" * 64, "literal"),
    )
    records = [
        record,
        replace(
            record,
            rec_id="A" * 64,
            kind="event",
            reason="point",
            from_at=At(BASE_MS, None, None, None),
            to_at=At(BASE_MS, None, None, None),
            input_obs_ids=(),
            member_rec_ids=(),
            resolved_by=None,
            place_lo=None,
            place_hi=None,
            bytes=0,
            evidence=Evidence(None, None, (None, None)),
        ),
        replace(
            record,
            rec_id="non-digest-record-id",
            kind="gap",
            reason="custom-gap",
            input_obs_ids=("single",),
            member_rec_ids=("literal",),
            resolved_by="A" * 64,
            place_lo=None,
            place_hi=None,
            bytes=0,
        ),
    ]
    reference = [_reference_record(r) for r in records]
    reports = {kind: period_totals(reference, kind) for kind in PERIOD_KINDS}
    assert reports["calendar"][SERIES]["pending"][0]["rec_ids"] == (
        record.member_rec_ids
    )

    # This injected process leaves the engine state empty.
    expected_hash = hashlib.sha256(_json({
        "reports": reports,
        "checkpoint": {
            "id": 1,
            "rules_version": RULES_VERSION,
            "state": Engine(_registry()).dump(),
            "batch_id": "batch-1",
        },
    })).hexdigest()

    monkeypatch.setattr(Engine, "process", lambda self, obs: list(records))
    snapshot = tmp_path / "backup.sqlite"
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        assert _ingest(conn, 1).n_records == len(records)
        assert store.load_records(conn) == reference
        assert _json([asdict(r) for r in store.load_records(conn)]) == _json(
            [asdict(r) for r in records]
        )
        assert _reports(conn) == reports
        store.backup(conn, snapshot)
        assert _ingest(conn, 2).n_records == 0

    assert store.verify_backup(snapshot) == expected_hash


def test_collector_schema_remains_compatible(tmp_path):
    from netsigint import collector_store

    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        collector_store.init_schema(conn)
        _ingest(conn, 1)
        assert collector_store.baseline_id(conn, SERIES) == "obs-1"

        health = collector_store.Health(
            boot_id="z-old",
            boottime_ns=1_000_000_000,
            wall_ms=BASE_MS + 1000,
            batch_id="batch-1",
            cpu_ns=50_000_000,
            duration_ns=80_000_000,
            outcome="ok",
        )
        collector_store.append_cycle(conn, health, (), ())
        assert conn.execute(
            "SELECT batch_id FROM collector_health"
        ).fetchone() == ("batch-1",)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_v3_size_per_observation_record_pair(tmp_path):
    series_count = 20
    cycles = 2_000
    pairs = series_count * cycles
    start_ns = 68_062_852_895_586
    start_ms = 1_797_176_168_891

    interfaces = [
        (f"veth{0x1C2E2CA + i:07x}", 18 + i)
        for i in range(series_count // 2)
    ]
    series = [
        (f"if:{name}:{index}:{direction}", name, index, direction)
        for name, index in interfaces
        for direction in ("rx", "tx")
    ]
    registry = Registry([
        SeriesSpec(
            key=key,
            domain=Domain.CONTAINER_INTERFACE,
            direction=direction,
            reset=Reset.TO_ZERO,
            source_kind="container",
            lifetime_contract=CONTRACT,
            overlap_group=f"netns-{index}",
        )
        for key, _, index, direction in series
    ])

    def identifier(ns, key):
        return f"{BOOT[:8]}:{ns}:{key}"

    path = tmp_path / "size.sqlite"
    with closing(store.open_store(path)) as conn:
        for cycle in range(cycles):
            ns = start_ns + cycle * 5_000_000_000
            wall = start_ms + cycle * 5_000
            bound = 26 + (cycle * 63) % 80

            observations = [
                Obs(
                    series=key,
                    obs_id=identifier(ns, key),
                    wall_ms=wall,
                    boottime_ns=ns,
                    boot_id=BOOT,
                    value=(
                        40_699 + j * 1_000_000
                        + cycle * (0 if j % 4 == 0 else 127_381 + j)
                    ),
                    netns_inode=4_026_531_833,
                    ifindex=index,
                    ifname=name,
                    utc_bound_ms=bound,
                    lifecycle_watch_unbroken=cycle > 0,
                    watch_id=WATCH,
                    watch_from_obs_id=(
                        identifier(ns - 5_000_000_000, key)
                        if cycle else None
                    ),
                )
                for j, (key, name, index, _) in enumerate(series)
            ]

            result = store.ingest_batch(
                conn,
                registry,
                f"{BOOT}:{ns}",
                SOURCE,
                observations,
                str(ns),
            )
            assert result == store.IngestResult(
                "committed", series_count, series_count
            )

        assert conn.execute("SELECT count(*) FROM observations").fetchone() == (pairs,)
        assert conn.execute("SELECT count(*) FROM records").fetchone() == (pairs,)
        assert conn.execute("SELECT count(*) FROM obs_frames").fetchone() == (cycles,)
        assert conn.execute("SELECT count(*) FROM record_frames").fetchone() == (cycles,)
        assert conn.execute("SELECT count(*) FROM record_links").fetchone() == (0,)
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []

        # Measure the database allocation, including indexes and schema pages.
        # No VACUUM or post-ingest repacking.
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        freelist_count = conn.execute("PRAGMA freelist_count").fetchone()[0]
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        used_bytes = (page_count - freelist_count) * page_size
        bytes_per_pair = used_bytes / pairs

        print(
            f"\nv3 size: {bytes_per_pair:.2f} bytes/pair "
            f"({used_bytes:,} bytes, {pairs:,} pairs, "
            f"{page_count} pages, {freelist_count} free, "
            f"{page_size}-byte pages)"
        )
        assert bytes_per_pair <= 250, (
            f"ledger uses {bytes_per_pair:.2f} bytes/pair, target is 250"
        )


def test_profiles_with_null_fields_are_reused_across_batches(tmp_path):
    # Interning must be NULL-safe, or every batch adds a duplicate profile row.
    from dataclasses import replace
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        for number in range(1, 4):
            obs = replace(_obs(number), netns_inode=None, ifindex=None, ifname=None,
                          watch_id=None)
            _ingest(conn, number, [obs])
        assert conn.execute("SELECT count(*) FROM obs_profiles").fetchone() == (1,)


def test_series_first_seen_after_65536_terms_still_packs_obs_ids(tmp_path):
    # Each collector cycle adds one "<boot8>:<boottime>" term, so after a few
    # days a new series gets a term id above 65,535. Its obs_ids must still pack.
    with closing(store.open_store(tmp_path / "store.sqlite")) as conn:
        conn.execute("BEGIN")
        conn.executemany("INSERT INTO terms (value) VALUES (?)",
                         ((f"filler-{i}",) for i in range(70_000)))
        conn.execute("COMMIT")
        _ingest(conn, 1, [_obs(1, obs_id="01234567:1000:late-series")])
        assert conn.execute("SELECT typeof(obs_id) FROM observations").fetchone() == ("integer",)
        assert [o.obs_id for o in store.load_observations(conn)] == ["01234567:1000:late-series"]
