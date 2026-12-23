"""Period assignment, container totals, and UTC-hour compaction."""

from __future__ import annotations

from collections.abc import Iterable
from typing import TypedDict

from .engine import RULES_VERSION, Placement, Position, Record, _record
from .periods import classify
from .semantics import CrossDomainSum, Domain, Registry, Reset

HOUR_MS = 3_600_000
PERIOD_KINDS = ("calendar", "billing")


class InvalidPlacement(ValueError):
    """A placement must have two ordered integer bounds or two absent bounds."""


class Pending(TypedDict):
    rec_ids: tuple[str, ...]
    bytes: int
    candidates: list[str]


class Totals(TypedDict):
    assigned: dict[str, int]
    pending: list[Pending]
    unplaced: int


def _empty() -> Totals:
    return {"assigned": {}, "pending": [], "unplaced": 0}


def _check_kind(kind: str) -> None:
    if kind not in PERIOD_KINDS:
        raise ValueError(f"unknown period kind: {kind!r}")


def _checked_placement(record: Record) -> Placement | None:
    lo, hi = record.place_lo, record.place_hi
    if lo is None and hi is None:
        return None
    if type(lo) is not int or type(hi) is not int or lo >= hi:
        raise InvalidPlacement(f"{record.rec_id}: invalid placement ({lo!r}, {hi!r}]")
    return lo, hi


def _member_ids(record: Record) -> tuple[str, ...]:
    return record.member_rec_ids or (record.rec_id,)


def _add(
    totals: Totals,
    kind: str,
    placement: Placement | None,
    nbytes: int,
    rec_ids: tuple[str, ...],
) -> None:
    if placement is None:
        totals["unplaced"] += nbytes
        return
    assignment = classify(*placement, kind)
    if assignment["status"] == "assigned":
        period = assignment["period"]
        totals["assigned"][period] = totals["assigned"].get(period, 0) + nbytes
    else:
        totals["pending"].append({
            "rec_ids": rec_ids,
            "bytes": nbytes,
            "candidates": assignment["candidates"],
        })


def period_totals(records: Iterable[Record], kind: str) -> dict[str, Totals]:
    """Report one period kind, with separate totals for each counted series."""
    _check_kind(kind)
    output: dict[str, Totals] = {}
    for record in records:
        placement = _checked_placement(record)
        if record.kind == "counted":
            if record.series not in output:
                output[record.series] = _empty()
            _add(output[record.series], kind, placement, record.bytes, _member_ids(record))
    return output


def _cover(
    stream: dict[Position, Record], start: Position, end: Position,
) -> list[Record]:
    """Find a chain of whole records with exactly these endpoints."""
    records = []
    point = start
    while point < end:
        record = stream.get(point)
        if record is None:
            return []
        point = record.to_at.position()
        if point > end:
            return []
        records.append(record)
    return records


def container_totals(
    records: Iterable[Record], registry: Registry, members: Iterable[str], kind: str,
) -> Totals:
    """Sum disjoint container interfaces over their common counted windows.

    Use raw engine records. A common window may contain different numbers of
    samples per member. Each member must cover it with complete, adjacent
    counted intervals.
    """
    _check_kind(kind)
    keys = tuple(members)
    domain, _, _ = registry.sum([(key, 0) for key in keys])
    if domain != Domain.CONTAINER_INTERFACE:
        raise CrossDomainSum("container totals require container interfaces")
    for key in keys:
        spec = registry.get(key)
        if spec.aggregate or spec.reset == Reset.PERSISTED:
            raise CrossDomainSum(f"{key}: expected a countable per-interface series")
        group = spec.overlap_group
        if not isinstance(group, str) or not group.strip():
            raise CrossDomainSum(f"{key}: overlap group is unknown")

    streams: dict[str, dict[Position, Record]] = {key: {} for key in keys}
    for record in records:
        _checked_placement(record)
        if record.kind != "counted" or record.series not in streams:
            continue
        if record.member_rec_ids:
            raise ValueError("container totals require raw counted records")
        start, end = record.from_at.position(), record.to_at.position()
        if start[0] != end[0] or start >= end:
            raise ValueError(f"{record.rec_id}: invalid counted window")
        stream = streams[record.series]
        if start in stream:
            raise ValueError(f"{record.rec_id}: duplicate counted window start")
        stream[start] = record

    boundaries = []
    for stream in streams.values():
        points = set()
        previous_end = None
        for start, record in sorted(stream.items()):
            if previous_end is not None and start < previous_end:
                raise ValueError(f"{record.rec_id}: overlapping counted windows")
            previous_end = record.to_at.position()
            points.update((start, previous_end))
        boundaries.append(points)

    shared = sorted(set.intersection(*boundaries))
    totals = _empty()
    for start, end in zip(shared, shared[1:]):
        if start[0] != end[0]:
            continue
        chains = [_cover(stream, start, end) for stream in streams.values()]
        if not all(chains):
            continue
        window = [record for chain in chains for record in chain]
        placements = [_checked_placement(record) for record in window]
        credible = [placement for placement in placements if placement is not None]
        placement = None
        if len(credible) == len(window):
            placement = (min(lo for lo, _ in credible), max(hi for _, hi in credible))
        _add(
            totals, kind, placement, sum(record.bytes for record in window),
            tuple(record.rec_id for record in window),
        )
    return totals


def _merge_hour(left: Record, right: Record) -> Record | None:
    if (
        left.to_at != right.from_at
        or left.input_obs_ids[-1] != right.input_obs_ids[0]
        or left.evidence.contract_id != right.evidence.contract_id
        or left.evidence.watch_id != right.evidence.watch_id
        or left.rules_version != RULES_VERSION
        or right.rules_version != RULES_VERSION
    ):
        return None
    a, b = _checked_placement(left), _checked_placement(right)
    if a is None or b is None:
        return None
    lo, hi = min(a[0], b[0]), max(a[1], b[1])
    if lo // HOUR_MS != (hi - 1) // HOUR_MS:
        return None
    if any(classify(lo, hi, kind)["status"] != "assigned" for kind in PERIOD_KINDS):
        return None

    return _record(
        left.series, "counted", "hourly_compaction", left.from_at, right.to_at,
        left.input_obs_ids + right.input_obs_ids[1:],
        contract_id=left.evidence.contract_id, watch_id=left.evidence.watch_id,
        byte_count=left.bytes + right.bytes, placement=(lo, hi),
        member_rec_ids=_member_ids(left) + _member_ids(right),
    )


def compact_hourly(records: Iterable[Record]) -> list[Record]:
    """Compact adjacent counts inside each UTC hour while preserving raw IDs."""
    output: list[Record] = []
    last_count: dict[str, int] = {}
    for record in records:
        _checked_placement(record)
        if record.kind == "counted":
            index = last_count.get(record.series)
            merged = None if index is None else _merge_hour(output[index], record)
            if merged is not None:
                output[index] = merged
                continue
            last_count[record.series] = len(output)
        elif record.kind in {"gap", "baseline"}:
            last_count.pop(record.series, None)
        output.append(record)
    return output
