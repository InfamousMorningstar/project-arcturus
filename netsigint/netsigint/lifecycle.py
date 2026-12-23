"""Startup inventory reconciliation (B12/B13). Docker events are hints only;
the live inventory decides. An empty replay never proves that nothing changed."""
from __future__ import annotations
from dataclasses import dataclass
from typing import Optional

from .engine import At, Engine, Record


@dataclass(frozen=True)
class Ctr:
    id: str
    started_at_ms: int
    ifaces: frozenset


def reconcile(stored: dict[str, Ctr], inventory: Optional[dict[str, Ctr]],
              replay_events: Optional[list[dict]], replay_complete: bool) -> list[dict]:
    """stored/inventory are keyed by container name. Returns lifecycle findings."""
    out: list[dict] = []
    if inventory is None:
        return [{"name": n, "status": "generation_unknown", "source": "inventory_unavailable"} for n in sorted(stored)]
    for name in sorted(set(stored) | set(inventory)):
        old, new = stored.get(name), inventory.get(name)
        if old is None:
            out.append({"name": name, "status": "container_new", "source": "startup_reconciliation"})
            continue
        if new is None:
            out.append({"name": name, "status": "container_gone", "source": "startup_reconciliation"})
            continue
        if old.id != new.id:
            out.append({"name": name, "status": "container_recreated", "source": "startup_reconciliation",
                        "old_started": old.started_at_ms, "new_started": new.started_at_ms})
        elif old.started_at_ms != new.started_at_ms:
            out.append({"name": name, "status": "container_restarted", "source": "startup_reconciliation",
                        "old_started": old.started_at_ms, "new_started": new.started_at_ms})
        if old.ifaces != new.ifaces:
            out.append({"name": name, "status": "interface_changed", "source": "startup_reconciliation"})
    # Events can only add evidence; they never override inventory.
    if replay_events is not None:
        for ev in replay_events:
            out.append({"name": ev.get("name"), "status": "event_hint", "action": ev.get("action"),
                        "source": "event_replay"})
    if not replay_complete:
        out.append({"name": None, "status": "event_replay_incomplete", "source": "event_replay"})
    return out


def apply_to_engine(
    engine: Engine, findings: list[dict], series_by_container: dict[str, list[str]], at: At,
) -> list[Record]:
    """Close vanished containers and force a new baseline for changed ones."""
    out = []
    breaking = {"container_restarted", "container_recreated", "interface_changed", "generation_unknown"}
    for finding in findings:
        status = finding["status"]
        for series in series_by_container.get(finding.get("name"), []):
            if status == "container_gone":
                out.extend(engine.close_open(series, status, at))
            elif status in breaking:
                engine.mark_discontinuity(series, status)
    return out
