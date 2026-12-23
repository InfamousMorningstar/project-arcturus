"""Slice-4 per-interface counter accounting.

The caller commits the records and dump() together. The adapter supplies fresh
UTC bounds and attests lifecycle coverage from the named baseline observation.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import InitVar, asdict, dataclass
from fractions import Fraction
from typing import Iterable

from .semantics import Domain, Registry, Reset, SeriesSpec

RULES_VERSION = "slice-4"
NS_PER_MS = 1_000_000
U64_LIMIT = 1 << 64
INTERFACE_DOMAINS = {Domain.PHYSICAL_INTERFACE, Domain.CONTAINER_INTERFACE}

Bound = int | float | None
Position = tuple[str, int]
Placement = tuple[int, int]


def _identifier(value: object) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _trusted_bound(bound: Bound) -> Bound:
    if type(bound) is int and bound >= 0:
        return bound
    if type(bound) is float and math.isfinite(bound) and bound >= 0:
        return bound
    return None


@dataclass(frozen=True)
class At:
    wall_ms: int
    boottime_ns: int | None
    boot_id: str | None
    utc_bound_ms: Bound = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "utc_bound_ms", _trusted_bound(self.utc_bound_ms))

    def position(self) -> Position:
        if (
            type(self.wall_ms) is not int
            or not _identifier(self.boot_id)
            or type(self.boottime_ns) is not int
            or self.boottime_ns < 0
        ):
            raise ValueError("expected integer wall and boottime stamps and a boot ID")
        return self.boot_id, self.boottime_ns


@dataclass(frozen=True)
class Obs:
    series: str
    obs_id: str
    wall_ms: int
    boottime_ns: int
    boot_id: str
    value: int
    netns_inode: int | None = None
    ifindex: int | None = None
    ifname: str | None = None
    utc_bound_ms: Bound = None
    lifecycle_watch_unbroken: bool = False
    watch_id: str | None = None
    watch_from_obs_id: str | None = None

    # Accept legacy input fields without retaining or interpreting them.
    absence: InitVar[object] = None
    restoration_proof: InitVar[object] = None

    def __post_init__(self, absence: object, restoration_proof: object) -> None:
        object.__setattr__(self, "utc_bound_ms", _trusted_bound(self.utc_bound_ms))

    @property
    def at(self) -> At:
        return At(self.wall_ms, self.boottime_ns, self.boot_id, self.utc_bound_ms)

    @property
    def interface(self) -> tuple[int, int, str] | None:
        if (
            type(self.netns_inode) is not int
            or self.netns_inode <= 0
            or type(self.ifindex) is not int
            or self.ifindex <= 0
            or not _identifier(self.ifname)
        ):
            return None
        return self.netns_inode, self.ifindex, self.ifname


@dataclass(frozen=True)
class Evidence:
    contract_id: str | None
    watch_id: str | None
    clock_bounds_ms: tuple[Bound, Bound]


@dataclass(frozen=True)
class Record:
    series: str
    kind: str
    reason: str
    from_at: At
    to_at: At
    bytes: int
    place_lo: int | None
    place_hi: int | None
    rec_id: str
    input_obs_ids: tuple[str, ...]
    evidence: Evidence
    rules_version: str = RULES_VERSION
    resolved_by: str | None = None
    member_rec_ids: tuple[str, ...] = ()

    @property
    def from_ms(self) -> int:
        return self.from_at.wall_ms

    @property
    def to_ms(self) -> int:
        return self.to_at.wall_ms


def _record(
    series: str,
    kind: str,
    reason: str,
    start: At,
    end: At,
    obs_ids: tuple[str, ...],
    *,
    contract_id: str | None,
    watch_id: str | None = None,
    byte_count: int = 0,
    placement: Placement | None = None,
    resolved_by: str | None = None,
    member_rec_ids: tuple[str, ...] = (),
) -> Record:
    identity = [
        series,
        kind,
        reason,
        [start.boot_id, start.boottime_ns, start.wall_ms],
        [end.boot_id, end.boottime_ns, end.wall_ms],
        obs_ids,
    ]
    encoded = json.dumps(identity, ensure_ascii=True, separators=(",", ":"))
    rec_id = hashlib.sha256(encoded.encode("ascii")).hexdigest()
    lo, hi = placement if placement is not None else (None, None)
    return Record(
        series=series,
        kind=kind,
        reason=reason,
        from_at=start,
        to_at=end,
        bytes=byte_count,
        place_lo=lo,
        place_hi=hi,
        rec_id=rec_id,
        input_obs_ids=obs_ids,
        evidence=Evidence(contract_id, watch_id, (start.utc_bound_ms, end.utc_bound_ms)),
        resolved_by=resolved_by,
        member_rec_ids=member_rec_ids,
    )


def _placement(start: At, end: At) -> Placement | None:
    if start.utc_bound_ms is None or end.utc_bound_ms is None:
        return None
    start_bound = Fraction(start.utc_bound_ms)
    end_bound = Fraction(end.utc_bound_ms)
    if start.boot_id == end.boot_id:
        elapsed_ns = end.boottime_ns - start.boottime_ns
        wall_ns = (end.wall_ms - start.wall_ms) * NS_PER_MS
        if abs(wall_ns - elapsed_ns) > (start_bound + end_bound) * NS_PER_MS:
            return None
    # Cross-boot gaps use the two bounds without comparing boottime readings.
    lo = math.floor(start.wall_ms - start_bound)
    hi = math.ceil(end.wall_ms + end_bound)
    return (lo, hi) if lo < hi else None


class Engine:
    def __init__(
        self,
        registry: Registry,
        collection_start_ms: int | None = None,
        *,
        boot_order: Iterable[str] = (),
    ):
        self.reg = registry
        self.collection_start_ms = collection_start_ms
        self._boot_order = dict.fromkeys(boot_order)
        self._watermarks: dict[str, Position] = {}
        self._baselines: dict[str, Obs] = {}
        self._finalized_cuts: dict[str, At] = {}
        self._breaks: dict[str, str] = {}

    def dump(self) -> dict:
        return {
            "rules_version": RULES_VERSION,
            "collection_start_ms": self.collection_start_ms,
            "boot_order": list(self._boot_order),
            "watermarks": {key: list(pos) for key, pos in self._watermarks.items()},
            "baselines": {key: asdict(obs) for key, obs in self._baselines.items()},
            "finalized_cuts": {key: asdict(at) for key, at in self._finalized_cuts.items()},
            "breaks": dict(self._breaks),
        }

    def load(self, data: dict) -> None:
        if data.get("rules_version") != RULES_VERSION:
            raise ValueError("expected a slice-4 snapshot")
        boot_order = dict.fromkeys(data["boot_order"])
        watermarks = {key: tuple(pos) for key, pos in data["watermarks"].items()}
        baselines = {key: Obs(**fields) for key, fields in data["baselines"].items()}
        cuts = {key: At(**fields) for key, fields in data["finalized_cuts"].items()}
        breaks = dict(data["breaks"])
        self.collection_start_ms = data["collection_start_ms"]
        self._boot_order = boot_order
        self._watermarks = watermarks
        self._baselines = baselines
        self._finalized_cuts = cuts
        self._breaks = breaks

    def _ordering_error(self, series: str, position: Position) -> str | None:
        boot, since_boot = position
        if boot in self._boot_order and boot != next(reversed(self._boot_order)):
            return "stale_boot"
        watermark = self._watermarks.get(series)
        if watermark is not None and boot == watermark[0] and since_boot <= watermark[1]:
            return "late"
        return None

    def _advance(self, series: str, position: Position) -> None:
        self._boot_order.setdefault(position[0], None)
        self._watermarks[series] = position

    def mark_discontinuity(self, series: str, reason: str) -> None:
        if series in self._baselines:
            self._breaks[series] = reason

    def close_open(self, series: str, reason: str, at: At) -> list[Record]:
        """Close an open window at a later position, including across boots."""
        previous = self._baselines.get(series)
        if previous is None:
            return []
        position = at.position()
        if self._ordering_error(series, position) is not None:
            return []

        records = self._window(
            self.reg.get(series), previous.at, at, (previous.obs_id,),
            kind="gap", reason=reason,
        )
        self._advance(series, position)
        del self._baselines[series]
        self._breaks.pop(series, None)
        self._finalized_cuts[series] = at
        return records

    @staticmethod
    def _point(spec: SeriesSpec, obs: Obs, kind: str, reason: str) -> Record:
        at = obs.at
        return _record(
            spec.key, kind, reason, at, at, (obs.obs_id,),
            contract_id=spec.lifetime_contract, watch_id=obs.watch_id,
        )

    @staticmethod
    def _window(
        spec: SeriesSpec,
        start: At,
        end: At,
        obs_ids: tuple[str, ...],
        *,
        kind: str,
        reason: str,
        watch_id: str | None = None,
        byte_count: int = 0,
        exceeds_rate: bool = False,
    ) -> list[Record]:
        placement = _placement(start, end)
        window = _record(
            spec.key, kind, reason, start, end, obs_ids,
            contract_id=spec.lifetime_contract, watch_id=watch_id,
            byte_count=byte_count, placement=placement,
        )
        flags = []
        if placement is None:
            flags.append("clock_inconsistent")
        if exceeds_rate:
            flags.append("exceeds_byte_bound")
        return [window] + [
            _record(
                spec.key, "event", flag, start, end, obs_ids,
                contract_id=spec.lifetime_contract, watch_id=watch_id,
                placement=placement, resolved_by=window.rec_id,
            )
            for flag in flags
        ]

    @staticmethod
    def _unsupported(spec: SeriesSpec) -> str | None:
        if spec.reset == Reset.PERSISTED:
            return "persisted_counter"
        if spec.aggregate:
            return "aggregate_unsupported"
        if spec.domain not in INTERFACE_DOMAINS:
            return "non_interface_counter"
        return None

    def _break_reason(self, spec: SeriesSpec, prev: Obs, obs: Obs) -> str | None:
        if spec.key in self._breaks:
            return self._breaks[spec.key]
        if prev.boot_id != obs.boot_id:
            return "reboot"
        if prev.interface is None or obs.interface is None:
            return "interface_identity_unavailable"
        if prev.interface != obs.interface:
            return "interface_changed"
        if not _identifier(spec.lifetime_contract):
            return "counter_lifetime_unverified"
        if (
            obs.lifecycle_watch_unbroken is not True
            or not _identifier(obs.watch_id)
            or obs.watch_from_obs_id != prev.obs_id
        ):
            return "lifecycle_watch_unproven"
        if obs.value < prev.value:
            return "counter_decreased"
        return None

    def _first(self, spec: SeriesSpec, obs: Obs) -> list[Record]:
        cut = self._finalized_cuts.get(obs.series)
        records = []
        if cut is not None:
            records = self._window(
                spec, cut, obs.at, (obs.obs_id,), kind="gap", reason="after_finalized",
                watch_id=obs.watch_id,
            )
        elif self.collection_start_ms is not None and self.collection_start_ms < obs.wall_ms:
            start = At(self.collection_start_ms, None, None)
            records = self._window(
                spec, start, obs.at, (obs.obs_id,), kind="gap",
                reason="before_first_observation", watch_id=obs.watch_id,
            )
        return records + [self._point(spec, obs, "baseline", "first_observation")]

    def _next(self, spec: SeriesSpec, prev: Obs, obs: Obs) -> list[Record]:
        ids = (prev.obs_id, obs.obs_id)
        reason = self._break_reason(spec, prev, obs)
        if reason is not None:
            return self._window(
                spec, prev.at, obs.at, ids, kind="gap", reason=reason,
                watch_id=obs.watch_id,
            ) + [self._point(spec, obs, "baseline", "new_baseline")]

        delta = obs.value - prev.value
        elapsed_ns = obs.boottime_ns - prev.boottime_ns
        rate = spec.max_rate_bps
        exceeds_rate = rate is not None and delta * 8 * 1_000_000_000 > rate * elapsed_ns
        return self._window(
            spec, prev.at, obs.at, ids, kind="counted", reason="normal",
            watch_id=obs.watch_id, byte_count=delta, exceeds_rate=exceeds_rate,
        )

    def process(self, obs: Obs) -> list[Record]:
        spec = self.reg.get(obs.series)
        if type(obs.value) is not int or not 0 <= obs.value < U64_LIMIT:
            return [self._point(spec, obs, "quarantined", "invalid_value")]
        if not _identifier(obs.obs_id):
            raise ValueError("expected an observation ID")
        position = obs.at.position()
        ordering_error = self._ordering_error(obs.series, position)
        if ordering_error is not None:
            return [self._point(spec, obs, "quarantined", ordering_error)]

        unsupported = self._unsupported(spec)
        if unsupported is not None:
            records = [self._point(spec, obs, "event", unsupported)]
        else:
            previous = self._baselines.get(obs.series)
            records = self._first(spec, obs) if previous is None else self._next(spec, previous, obs)

        self._advance(obs.series, position)
        if unsupported is None:
            self._baselines[obs.series] = obs
            self._breaks.pop(obs.series, None)
        return records
