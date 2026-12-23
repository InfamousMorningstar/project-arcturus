"""Semantics registry (B16). Bytes from different measurement domains are never summed,
and neither are two series that can see the same bytes (overlap_group)."""
from __future__ import annotations
from dataclasses import dataclass
from enum import Enum
from typing import Optional


class Domain(str, Enum):
    PHYSICAL_INTERFACE = "physical_interface"
    CONTAINER_INTERFACE = "container_interface"
    APPLICATION_PAYLOAD = "application_payload"
    APPLICATION_ACCOUNTED = "application_accounted"   # e.g. qBit all-time (payload + overhead)
    NODE_TUNNEL = "node_tunnel"
    HTTP_RESPONSE = "http_response"


class Reset(str, Enum):
    TO_ZERO = "to_zero"        # a new counter epoch starts at 0 (veth, NIC, qBit session)
    PERSISTED = "persisted"    # a new epoch restores a saved value; may roll back (qBit all-time)


@dataclass(frozen=True)
class SeriesSpec:
    key: str
    domain: Domain
    direction: str                     # "rx" | "tx"
    reset: Reset
    source_kind: str                   # "host" | "container" | "process"
    max_rate_bps: Optional[int] = None # physical bound for THIS series; None = no credible bound
                                       # (veth traffic between containers is not limited by the NIC)
    aggregate: bool = False            # value is a sum over an interface set
    overlap_group: Optional[str] = None  # series that can count the same bytes (shared netns)
    lifetime_contract: Optional[str] = None
    # Source-level guarantee (with provenance) that this counter cannot reset while its epoch
    # token stays the same, and that a new incarnation starts at 0. None = an equal token does
    # NOT prove continuity. See evidence/kernel-counter-lifetime.md.


class CrossDomainSum(ValueError):
    pass


class Registry:
    def __init__(self, specs: list[SeriesSpec] | None = None):
        self._specs: dict[str, SeriesSpec] = {}
        for s in specs or []:
            self.add(s)

    def add(self, spec: SeriesSpec) -> None:
        if spec.key in self._specs:
            raise ValueError(f"duplicate series {spec.key}")
        self._specs[spec.key] = spec

    def get(self, key: str) -> SeriesSpec:
        return self._specs[key]

    def sum(self, items: list[tuple[str, int]]) -> tuple[Domain, str, int]:
        """Sum (series_key, bytes) pairs. Refuses mixed domains, directions or overlapping series."""
        if not items:
            raise ValueError("nothing to sum")
        keys = [k for k, _ in items]
        if len(set(keys)) != len(keys):
            raise CrossDomainSum("same series twice")
        specs = [self.get(k) for k in keys]
        doms = {s.domain for s in specs}
        dirs = {s.direction for s in specs}
        if len(doms) != 1:
            raise CrossDomainSum(f"refusing to sum across domains: {sorted(d.value for d in doms)}")
        if len(dirs) != 1:
            raise CrossDomainSum(f"refusing to sum across directions: {sorted(dirs)}")
        groups = [s.overlap_group for s in specs if s.overlap_group]
        if len(set(groups)) != len(groups):
            raise CrossDomainSum("refusing to sum overlapping series (shared namespace)")
        return doms.pop(), dirs.pop(), sum(b for _, b in items)
