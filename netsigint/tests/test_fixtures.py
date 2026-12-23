from __future__ import annotations

import importlib
import json
import zoneinfo
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from importlib.resources import files

import pytest
import tzdata

from netsigint import periods
from netsigint.engine import RULES_VERSION, At, Engine, Obs
from netsigint.lifecycle import Ctr, apply_to_engine, reconcile
from netsigint.report import InvalidPlacement, compact_hourly, container_totals, period_totals
from netsigint.semantics import CrossDomainSum, Domain, Registry, Reset, SeriesSpec

BILL_NOV = 1_794_031_200_000
CAL_DEC = 1_796_104_800_000
BILL_DEC = 1_796_623_200_000
CAL_JAN = 1_798_783_200_000
BILL_JAN = 1_799_301_600_000
BASE = BILL_DEC + 10_000
BILL_CANDIDATES = ["billing 2026-11-07", "billing 2026-12-07"]


def spec(key="rx", **changes):
    fields = {
        "domain": Domain.PHYSICAL_INTERFACE,
        "direction": "rx",
        "reset": Reset.TO_ZERO,
        "source_kind": "host",
        "lifetime_contract": "kernel-contract",
    }
    fields.update(changes)
    return SeriesSpec(key, **fields)


def obs(step, value, *, series="rx", boot="A", **changes):
    fields = {
        "series": series,
        "obs_id": f"{series}:{boot}:{step}",
        "wall_ms": BASE + step * 1_000,
        "boottime_ns": step * 1_000_000_000,
        "boot_id": boot,
        "value": value,
        "netns_inode": 31,
        "ifindex": 7,
        "ifname": "eth0",
        "utc_bound_ms": 1,
        "lifecycle_watch_unbroken": True,
        "watch_id": "watch-1",
        "watch_from_obs_id": f"{series}:{boot}:{step - 1}",
    }
    fields.update(changes)
    return Obs(**fields)


def run(engine, *observations):
    return [record for sample in observations for record in engine.process(sample)]


def counted_bytes(records):
    return sum(record.bytes for record in records if record.kind == "counted")


def outcomes(records):
    return [(record.kind, record.reason, record.bytes) for record in records]


def totals(*, assigned=None, pending=None, unplaced=0):
    return {
        "assigned": {} if assigned is None else assigned,
        "pending": [] if pending is None else pending,
        "unplaced": unplaced,
    }


def test_calendar_and_billing_endpoints():
    assert periods.TZDATA_VERSION == tzdata.IANA_VERSION
    assert periods.calendar_period(CAL_DEC + 1) == ("2026-12", CAL_DEC, CAL_JAN)
    assert periods.calendar_period(CAL_JAN) == ("2026-12", CAL_DEC, CAL_JAN)
    assert periods.classify(CAL_JAN, CAL_JAN + 1, "calendar") == {
        "status": "assigned", "period": "2027-01",
    }
    assert periods.classify(CAL_DEC - 1, CAL_JAN + 1, "calendar") == {
        "status": "boundary_pending", "candidates": ["2026-11", "2026-12", "2027-01"],
    }
    assert periods.billing_period(BILL_DEC) == ("billing 2026-11-07", BILL_NOV, BILL_DEC)
    assert periods.billing_period(BILL_DEC + 1) == ("billing 2026-12-07", BILL_DEC, BILL_JAN)
    assert periods.billing_period(BILL_JAN) == ("billing 2026-12-07", BILL_DEC, BILL_JAN)
    assert periods.classify(BILL_DEC - 1, BILL_DEC, "billing") == {
        "status": "assigned", "period": "billing 2026-11-07",
    }
    assert periods.classify(BILL_DEC, BILL_DEC + 1, "billing") == {
        "status": "assigned", "period": "billing 2026-12-07",
    }
    assert periods.classify(BILL_DEC - 1, BILL_DEC + 1, "billing") == {
        "status": "boundary_pending", "candidates": BILL_CANDIDATES,
    }


def test_edmonton_dst_transitions():
    assert periods.calendar_period(1_773_000_000_000) == (
        "2026-03", 1_772_348_400_000, 1_775_023_200_000,
    )
    assert periods.billing_period(1_773_000_000_000) == (
        "billing 2026-03-07", 1_772_866_800_000, 1_775_541_600_000,
    )
    utc = timezone.utc
    zone = periods.EDMONTON
    before = datetime(2026, 3, 8, 8, 59, 59, tzinfo=utc).astimezone(zone)
    after = datetime(2026, 3, 8, 9, tzinfo=utc).astimezone(zone)
    assert (before.hour, before.minute, before.utcoffset()) == (1, 59, timedelta(hours=-7))
    assert (after.hour, after.minute, after.utcoffset()) == (3, 0, timedelta(hours=-6))
    early = datetime(2026, 11, 1, 7, 30, tzinfo=utc).astimezone(zone)
    late = datetime(2026, 11, 1, 8, 30, tzinfo=utc).astimezone(zone)
    assert (early.hour, early.minute, early.fold, early.utcoffset()) == (
        1, 30, 0, timedelta(hours=-6),
    )
    # Alberta stopped changing clocks on 2026-11-01 (permanent UTC-6): no fall-back, no fold.
    assert (late.hour, late.minute, late.fold, late.utcoffset()) == (
        2, 30, 0, timedelta(hours=-6),
    )


def test_edmonton_bypasses_poisoned_zoneinfo_cache(tmp_path):
    key = "America/Edmonton"
    fake = tmp_path / "America" / "Edmonton"
    fake.parent.mkdir()
    fake.write_bytes(files("tzdata.zoneinfo").joinpath("UTC").read_bytes())
    old_path = zoneinfo.TZPATH
    zoneinfo.ZoneInfo.clear_cache(only_keys=[key])
    try:
        zoneinfo.reset_tzpath([str(tmp_path)])
        poisoned = zoneinfo.ZoneInfo(key)
        winter = datetime(2026, 12, 7, 7, tzinfo=timezone.utc)
        assert winter.astimezone(poisoned).utcoffset() == timedelta(0)

        importlib.reload(periods)
        assert zoneinfo.ZoneInfo(key) is poisoned
        assert winter.astimezone(periods.EDMONTON).utcoffset() == timedelta(hours=-6)
        assert periods.billing_period(BILL_DEC + 1) == (
            "billing 2026-12-07", BILL_DEC, BILL_JAN,
        )
    finally:
        zoneinfo.reset_tzpath(old_path)
        zoneinfo.ZoneInfo.clear_cache(only_keys=[key])


@pytest.mark.parametrize("value", [-1, 1 << 64, True, 1.0, "1", None])
def test_invalid_value_quarantines_without_state_change(value):
    engine = Engine(Registry([spec()]))
    baseline = engine.process(obs(0, 1_000))
    before = engine.dump()
    records = engine.process(obs(1, value, boot="unseen"))
    assert outcomes(records) == [("quarantined", "invalid_value", 0)]
    assert records[0].resolved_by is None
    assert counted_bytes(baseline + records) == 0
    assert engine.dump() == before


def test_uint64_maximum_is_accepted():
    engine = Engine(Registry([spec()]))
    records = run(engine, obs(0, 0), obs(1, (1 << 64) - 1))
    assert counted_bytes(records) == (1 << 64) - 1


def test_late_restoration_counts_zero():
    engine = Engine(Registry([spec()]))
    records = run(
        engine, obs(0, 1_000), obs(2, 900, watch_from_obs_id="rx:A:0"),
    )
    before = engine.dump()
    late = engine.process(obs(1, 1_200, restoration_proof="legacy-proof"))
    assert outcomes(records) == [
        ("baseline", "first_observation", 0),
        ("gap", "counter_decreased", 0),
        ("baseline", "new_baseline", 0),
    ]
    assert outcomes(late) == [("quarantined", "late", 0)]
    assert before["watermarks"] == {"rx": ["A", 2_000_000_000]}
    assert before["baselines"]["rx"]["value"] == 900
    assert engine.dump() == before
    assert counted_bytes(records + late) == 0


def test_empty_legacy_proof_cannot_replace_a_watch():
    engine = Engine(Registry([spec()]))
    records = run(
        engine, obs(0, 1_000), obs(1, 900),
        obs(2, 1_200, restoration_proof="", lifecycle_watch_unbroken=False),
    )
    assert outcomes(records)[-2:] == [
        ("gap", "lifecycle_watch_unproven", 0),
        ("baseline", "new_baseline", 0),
    ]
    assert counted_bytes(records) == 0


def test_increase_after_decrease_uses_new_baseline():
    engine = Engine(Registry([spec()]))
    records = run(engine, obs(0, 1_000), obs(1, 900), obs(2, 1_200))
    assert outcomes(records) == [
        ("baseline", "first_observation", 0),
        ("gap", "counter_decreased", 0),
        ("baseline", "new_baseline", 0),
        ("counted", "normal", 300),
    ]


def test_aggregate_absence_proof_counts_zero():
    engine = Engine(Registry([spec(aggregate=True)]))
    proof = {
        "epoch": "legacy-epoch",
        "at_wall_ms": BASE - 1,
        "at_mono_ns": 0,
        "boot_id": "A",
        "netns": "31",
        "inventory_complete": True,
    }
    records = run(engine, obs(1, 1_000, absence=proof), obs(2, 1_200))
    assert outcomes(records) == [("event", "aggregate_unsupported", 0)] * 2
    assert counted_bytes(records) == 0
    assert engine.dump()["baselines"] == {}


def test_persisted_counters_are_diagnostic_only():
    registry = Registry([spec(domain=Domain.APPLICATION_ACCOUNTED, reset=Reset.PERSISTED)])
    engine = Engine(registry)
    records = run(engine, obs(0, 1_000), obs(1, 1_200), obs(2, 900))
    assert outcomes(records) == [("event", "persisted_counter", 0)] * 3
    assert engine.dump()["watermarks"] == {"rx": ["A", 2_000_000_000]}
    assert engine.dump()["baselines"] == {}


def test_stale_boot_is_global_and_survives_reload():
    registry = Registry([spec(), spec("other")])
    engine = Engine(registry)
    records = run(engine, obs(0, 1_000), obs(0, 500, series="other", boot="B"))
    snapshot = json.loads(json.dumps(engine.dump()))
    restored = Engine(registry)
    restored.load(snapshot)
    stale = restored.process(obs(1, 1_200))
    assert outcomes(stale) == [("quarantined", "stale_boot", 0)]
    assert counted_bytes(records + stale) == 0
    assert snapshot["boot_order"] == ["A", "B"]
    assert restored.dump() == snapshot


def test_reboot_gaps_even_with_matching_interface_and_watch_id():
    engine = Engine(Registry([spec()]))
    records = run(
        engine, obs(1, 1_000), obs(2, 1_200, boot="B", watch_from_obs_id="rx:A:1"),
    )
    assert outcomes(records) == [
        ("baseline", "first_observation", 0),
        ("gap", "reboot", 0),
        ("baseline", "new_baseline", 0),
    ]
    assert engine.dump()["boot_order"] == ["A", "B"]


def test_equal_watermark_is_late():
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    before = engine.dump()
    assert outcomes(engine.process(obs(0, 1_200))) == [("quarantined", "late", 0)]
    assert engine.dump() == before


@pytest.mark.parametrize(
    ("changes", "reason"),
    [
        ({"lifecycle_watch_unbroken": False}, "lifecycle_watch_unproven"),
        ({"watch_id": ""}, "lifecycle_watch_unproven"),
        ({"watch_from_obs_id": None}, "lifecycle_watch_unproven"),
        ({"netns_inode": 32}, "interface_changed"),
        ({"ifindex": 8}, "interface_changed"),
        ({"ifname": "eth1"}, "interface_changed"),
        ({"ifindex": None}, "interface_identity_unavailable"),
    ],
)
def test_continuity_breaks_make_gap_and_baseline(changes, reason):
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    assert outcomes(engine.process(obs(1, 1_200, **changes))) == [
        ("gap", reason, 0),
        ("baseline", "new_baseline", 0),
    ]


def test_contract_required():
    engine = Engine(Registry([spec(lifetime_contract=None)]))
    engine.process(obs(0, 1_000))
    assert outcomes(engine.process(obs(1, 1_200))) == [
        ("gap", "counter_lifetime_unverified", 0),
        ("baseline", "new_baseline", 0),
    ]


def test_watch_must_begin_at_the_accepted_baseline():
    engine = Engine(Registry([spec()]))
    records = run(engine, obs(0, 1_000), obs(1, -1), obs(2, 1_200))
    assert outcomes(records) == [
        ("baseline", "first_observation", 0),
        ("quarantined", "invalid_value", 0),
        ("gap", "lifecycle_watch_unproven", 0),
        ("baseline", "new_baseline", 0),
    ]
    assert records[2].input_obs_ids == ("rx:A:0", "rx:A:2")


def test_unbroken_watch_counts_200_and_rounds_bounds_outward():
    registry = Registry([spec()])
    start = obs(0, 1_000, utc_bound_ms=0.25)
    end = obs(1, 1_200, utc_bound_ms=0.5)
    records = run(Engine(registry), start, end)
    assert outcomes(records) == [
        ("baseline", "first_observation", 0),
        ("counted", "normal", 200),
    ]
    record = records[-1]
    assert (record.place_lo, record.place_hi) == (BASE - 1, BASE + 1_001)
    assert record.input_obs_ids == ("rx:A:0", "rx:A:1")
    assert record.evidence.contract_id == "kernel-contract"
    assert record.evidence.watch_id == "watch-1"
    assert record.evidence.clock_bounds_ms == (0.25, 0.5)
    assert record.rules_version == RULES_VERSION
    assert run(Engine(registry), start, end) == records


@pytest.mark.parametrize("bound", [None, -1, float("inf"), float("nan")])
def test_untrusted_clock_counts_unplaced_and_links_diagnostic(bound):
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    counted, event = engine.process(obs(1, 1_200, utc_bound_ms=bound))
    assert outcomes([counted, event]) == [
        ("counted", "normal", 200),
        ("event", "clock_inconsistent", 0),
    ]
    assert (counted.place_lo, counted.place_hi) == (None, None)
    assert event.resolved_by == counted.rec_id
    assert counted.evidence.clock_bounds_ms == (1, None)
    assert period_totals([counted, event], "calendar") == {"rx": totals(unplaced=200)}
    next_count, next_event = engine.process(obs(2, 1_300))
    assert next_count.bytes == 100
    assert next_count.place_lo is None
    assert next_event.resolved_by == next_count.rec_id
    resumed, = engine.process(obs(3, 1_350))
    assert (resumed.bytes, resumed.place_lo, resumed.place_hi) == (50, BASE + 1_999, BASE + 3_001)


@pytest.mark.parametrize(
    ("end_offset", "expected_status"),
    [(-10, "assigned"), (-1, "boundary_pending")],
)
def test_anchor_b_minus_100_uses_only_endpoint_bounds(end_offset, expected_status):
    engine = Engine(Registry([spec()]))
    records = run(
        engine,
        obs(0, 1_000, wall_ms=BILL_DEC - 100, utc_bound_ms=1),
        obs(
            1, 1_200, wall_ms=BILL_DEC + end_offset,
            boottime_ns=(100 + end_offset) * 1_000_000, utc_bound_ms=2,
        ),
    )
    count = records[-1]
    assert count.bytes == 200
    assert (count.place_lo, count.place_hi) == (BILL_DEC - 101, BILL_DEC + end_offset + 2)
    expected = (
        {"status": "assigned", "period": "billing 2026-11-07"}
        if expected_status == "assigned"
        else {"status": "boundary_pending", "candidates": BILL_CANDIDATES}
    )
    assert periods.classify(count.place_lo, count.place_hi, "billing") == expected


@pytest.mark.parametrize(
    ("elapsed_ns", "is_placed"), [(1_002_000_000, True), (1_002_000_001, False)],
)
def test_clock_checks_combined_bounds_without_rounding_elapsed(elapsed_ns, is_placed):
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    records = engine.process(obs(1, 1_200, boottime_ns=elapsed_ns))
    counted = records[0]
    assert counted.bytes == 200
    if is_placed:
        assert len(records) == 1
        assert (counted.place_lo, counted.place_hi) == (BASE - 1, BASE + 1_001)
    else:
        assert (counted.place_lo, counted.place_hi) == (None, None)
        assert records[1].reason == "clock_inconsistent"
        assert records[1].resolved_by == counted.rec_id


def test_suspend_clock_disagreement_is_unplaced():
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    count, event = engine.process(obs(1, 1_200, boottime_ns=8_000_000_000))
    assert (count.place_lo, count.place_hi) == (None, None)
    assert event.reason == "clock_inconsistent"
    assert event.resolved_by == count.rec_id
    assert period_totals([count, event], "billing") == {"rx": totals(unplaced=200)}


def test_december_7_boundary_values_are_month_assigned_and_billing_pending():
    engine = Engine(Registry([spec(), spec("tx", direction="tx")]))
    records = []
    for series, delta in [("rx", 672_857), ("tx", 5_283_371)]:
        records.extend(run(
            engine,
            obs(0, 1_000, series=series, wall_ms=BILL_DEC - 2),
            obs(1, 1_000 + delta, series=series, wall_ms=BILL_DEC + 3, boottime_ns=5_000_000),
        ))
    counts = [record for record in records if record.kind == "counted"]
    assert [(r.place_lo, r.place_hi) for r in counts] == [(BILL_DEC - 3, BILL_DEC + 4)] * 2
    assert period_totals(records, "calendar") == {
        "rx": totals(assigned={"2026-12": 672_857}),
        "tx": totals(assigned={"2026-12": 5_283_371}),
    }
    assert period_totals(records, "billing") == {
        "rx": totals(pending=[{
            "rec_ids": (counts[0].rec_id,), "bytes": 672_857, "candidates": BILL_CANDIDATES,
        }]),
        "tx": totals(pending=[{
            "rec_ids": (counts[1].rec_id,), "bytes": 5_283_371, "candidates": BILL_CANDIDATES,
        }]),
    }
    assert compact_hourly(records) == records


@pytest.mark.parametrize("bounds", [(None, BASE), (BASE, None), (BASE, BASE), (BASE + 1, BASE)])
def test_report_rejects_invalid_placement(bounds):
    engine = Engine(Registry([spec()]))
    count = run(engine, obs(0, 1_000), obs(1, 1_200))[-1]
    invalid = replace(count, place_lo=bounds[0], place_hi=bounds[1])
    with pytest.raises(InvalidPlacement, match=count.rec_id):
        period_totals([invalid], "calendar")
    with pytest.raises(InvalidPlacement, match=count.rec_id):
        compact_hourly([invalid])


def test_compaction_preserves_members_and_diagnostic_resolution():
    engine = Engine(Registry([spec(max_rate_bps=800)]))
    raw = run(engine, obs(0, 1_000), obs(1, 1_200), obs(2, 1_250), obs(3, 1_300))
    assert outcomes(raw) == [
        ("baseline", "first_observation", 0),
        ("counted", "normal", 200),
        ("event", "exceeds_byte_bound", 0),
        ("counted", "normal", 50),
        ("counted", "normal", 50),
    ]
    baseline, first, event, second, third = raw
    compacted = compact_hourly(raw)
    assert compacted[0] == baseline
    assert compacted[2:] == [event]
    merged = compacted[1]
    assert merged.bytes == 300
    assert merged.member_rec_ids == (first.rec_id, second.rec_id, third.rec_id)
    assert merged.input_obs_ids == ("rx:A:0", "rx:A:1", "rx:A:2", "rx:A:3")
    assert event.resolved_by == first.rec_id
    assert (merged.place_lo, merged.place_hi) == (BASE - 1, BASE + 3_001)
    for kind, period in [("calendar", "2026-12"), ("billing", "billing 2026-12-07")]:
        expected = {"rx": totals(assigned={period: 300})}
        assert period_totals(raw, kind) == period_totals(compacted, kind) == expected
    assert compact_hourly(compacted) == compacted


def test_compaction_stops_at_gap_and_preserves_its_diagnostic():
    engine = Engine(Registry([spec()]))
    records = run(
        engine, obs(0, 1_000), obs(1, 1_200),
        obs(2, 900, boottime_ns=3_000_000_000),
        obs(3, 1_000, boottime_ns=4_000_000_000),
    )
    gap, event = records[2:4]
    assert (gap.kind, gap.reason) == ("gap", "counter_decreased")
    assert (event.reason, event.resolved_by) == ("clock_inconsistent", gap.rec_id)
    assert compact_hourly(records) == records


def test_container_totals_use_only_common_complete_windows():
    registry = Registry([
        spec("a", domain=Domain.CONTAINER_INTERFACE, overlap_group="a"),
        spec("b", domain=Domain.CONTAINER_INTERFACE, overlap_group="b"),
    ])
    engine = Engine(registry)
    rows = run(
        engine,
        obs(0, 100, series="a"), obs(0, 200, series="b"),
        obs(1, 220, series="b"), obs(2, 150, series="a", watch_from_obs_id="a:A:0"),
        obs(2, 240, series="b"), obs(3, 350, series="a"),
        obs(3, 300, series="b", lifecycle_watch_unbroken=False),
    )
    assert counted_bytes(rows) == 290
    assert container_totals(rows, registry, ["a", "b"], "calendar") == totals(
        assigned={"2026-12": 90},
    )
    assert container_totals(rows, registry, ["a", "b"], "billing") == totals(
        assigned={"billing 2026-12-07": 90},
    )
    with pytest.raises(ValueError, match="raw counted records"):
        container_totals(compact_hourly(rows), registry, ["a", "b"], "calendar")


def test_container_placement_contains_every_member_placement():
    registry = Registry([
        spec("a", domain=Domain.CONTAINER_INTERFACE, overlap_group="ga"),
        spec("b", domain=Domain.CONTAINER_INTERFACE, overlap_group="gb"),
    ])
    engine = Engine(registry)
    rows = run(
        engine,
        obs(0, 100, series="a", wall_ms=BILL_DEC - 10, utc_bound_ms=0),
        obs(0, 100, series="b", wall_ms=BILL_DEC - 10, utc_bound_ms=0),
        obs(1, 130, series="a", wall_ms=BILL_DEC - 1, boottime_ns=9_000_000, utc_bound_ms=0),
        obs(1, 150, series="b", wall_ms=BILL_DEC - 1, boottime_ns=9_000_000, utc_bound_ms=2),
    )
    ids = tuple(record.rec_id for record in rows if record.kind == "counted")
    assert container_totals(rows, registry, ["a", "b"], "billing") == totals(pending=[{
        "rec_ids": ids, "bytes": 80, "candidates": BILL_CANDIDATES,
    }])
    assert container_totals(rows, registry, ["a", "b"], "calendar") == totals(
        assigned={"2026-12": 80},
    )


@pytest.mark.parametrize("group", [None, "", "shared"])
def test_container_totals_require_known_disjoint_overlap_groups(group):
    registry = Registry([
        spec("a", domain=Domain.CONTAINER_INTERFACE, overlap_group="shared"),
        spec("b", domain=Domain.CONTAINER_INTERFACE, overlap_group=group),
    ])
    with pytest.raises(CrossDomainSum):
        container_totals([], registry, ["a", "b"], "calendar")


def test_reconciliation_finalizes_across_boot_and_cut_survives_reload():
    registry = Registry([spec()])
    engine = Engine(registry)
    engine.process(obs(1, 1_000))
    stored = {"ctr": Ctr("id-a", BASE, frozenset({"eth0"}))}
    findings = reconcile(stored, {}, replay_events=[], replay_complete=True)
    assert findings == [{
        "name": "ctr", "status": "container_gone", "source": "startup_reconciliation",
    }]
    cut = At(BASE + 2_000, 100, "B", 2)
    closed = apply_to_engine(engine, findings, {"ctr": ["rx"]}, cut)
    assert outcomes(closed) == [("gap", "container_gone", 0)]
    assert (closed[0].place_lo, closed[0].place_hi) == (BASE + 999, BASE + 2_002)
    assert closed[0].input_obs_ids == ("rx:A:1",)
    assert closed[0].evidence.clock_bounds_ms == (1, 2)
    assert engine.close_open("rx", "container_gone", cut) == []

    snapshot = json.loads(json.dumps(engine.dump()))
    assert snapshot["boot_order"] == ["A", "B"]
    assert snapshot["watermarks"] == {"rx": ["B", 100]}
    assert snapshot["baselines"] == {}
    assert snapshot["finalized_cuts"] == {"rx": {
        "wall_ms": BASE + 2_000, "boottime_ns": 100, "boot_id": "B", "utc_bound_ms": 2,
    }}

    restored = Engine(registry)
    restored.load(snapshot)
    assert outcomes(restored.process(obs(0, 1_300, boot="B"))) == [("quarantined", "late", 0)]
    assert restored.dump() == snapshot
    first = obs(1, 1_500, boot="B", wall_ms=BASE + 3_000)
    reopened = restored.process(first)
    assert outcomes(reopened) == [("gap", "after_finalized", 0), ("baseline", "first_observation", 0)]
    assert reopened[0].from_at == cut
    assert reopened[0].input_obs_ids == (first.obs_id,)
    assert counted_bytes(restored.process(obs(2, 1_550, boot="B", wall_ms=BASE + 4_000))) == 50


def test_finalization_without_both_clock_bounds_is_unplaced():
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    gap, event = engine.close_open("rx", "collector_stopped", At(BASE + 1_000, 10, "B"))
    assert (gap.place_lo, gap.place_hi) == (None, None)
    assert event.reason == "clock_inconsistent"
    assert event.resolved_by == gap.rec_id


def test_reconciliation_break_survives_reload():
    registry = Registry([spec()])
    engine = Engine(registry)
    engine.process(obs(0, 1_000))
    stored = {"ctr": Ctr("id-a", BASE, frozenset({"eth0"}))}
    live = {"ctr": Ctr("id-a", BASE + 1, frozenset({"eth0"}))}
    findings = reconcile(stored, live, replay_events=[], replay_complete=True)
    assert findings == [{
        "name": "ctr", "status": "container_restarted", "source": "startup_reconciliation",
        "old_started": BASE, "new_started": BASE + 1,
    }]
    assert apply_to_engine(engine, findings, {"ctr": ["rx"]}, At(BASE + 1, 1_000_000, "A", 1)) == []
    restored = Engine(registry)
    restored.load(json.loads(json.dumps(engine.dump())))
    assert outcomes(restored.process(obs(1, 1_200))) == [
        ("gap", "container_restarted", 0),
        ("baseline", "new_baseline", 0),
    ]


def test_slice_three_snapshot_is_rejected_without_changing_state():
    engine = Engine(Registry([spec()]))
    engine.process(obs(0, 1_000))
    before = engine.dump()
    with pytest.raises(ValueError, match="slice-4 snapshot"):
        engine.load({"state": {}, "anchor": {}, "candidate": {}})
    assert engine.dump() == before
