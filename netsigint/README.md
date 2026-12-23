# NET SIGINT: exact per-container traffic accounting

NET SIGINT is the network accounting engine behind the **NET SIGINT** tab on the ARCTURUS dashboard. It answers three questions with measured numbers only, never estimates:

- how many bytes each app (container) uploaded and downloaded;
- which user used the most data each month;
- how much traffic the whole server moved each month.

**Status: Phase 1, in progress.** The engine, store and collector are built and tested offline. A 72-hour live soak on the NAS passed (51,615 collection cycles, all committed, flat CPU). The user-level and monthly report layers are not finished yet, so the dashboard numbers are still labelled as soak results, not authoritative totals.

## Design rules

- **Counted only with proof.** A byte delta counts only when the counter's continuity is proven: the same interface incarnation (boot id + host netns + host-side ifindex for veth/NIC counters), or a stored absence proof. Anything else becomes an explicit gap. Nothing is interpolated.
- **Fail closed.** Out-of-order samples are quarantined, counter rollbacks are held as diagnostics, and a finalized gap can never be bridged later.
- **Calendar-exact periods.** Months and billing cycles use a pinned `tzdata` (`zoneinfo.reset_tzpath([])`), so the host's zoneinfo never decides where a month ends.
- **One transaction per batch.** State, anchors and records commit together in SQLite (WAL, `synchronous=FULL`). Replaying a batch is a no-op, and a crash at the commit boundary loses nothing and duplicates nothing.
- **No secrets stored.** A canary test checks that raw payloads never reach the database.

## Layout

| Path | What it does |
|---|---|
| `netsigint/engine.py` | Per-series counter state, restart vs recreate, rollback holds, gaps |
| `netsigint/semantics.py` | Counter registry; refuses to add across domains or directions |
| `netsigint/periods.py` | Calendar months and billing cycles in a pinned time zone |
| `netsigint/lifecycle.py` | Startup inventory reconciliation (events are hints only) |
| `netsigint/report.py` | Period totals from counted records only |
| `netsigint/store.py` | SQLite store (schema v3: interned terms, shared frames, ~88% smaller than v2 on real data) |
| `netsigint/adapter_parse.py`, `watch.py`, `_linux_io.py` | Linux netlink/sysfs adapters and the interface watch |
| `netsigint/attribution.py` | Maps host-side veths to their containers |
| `netsigint/collector.py`, `collector_store.py`, `run.py` | The collector loop and its entry point |
| `evidence/` | Kernel notes behind the counter-lifetime rules |
| `tests/` | 152 tests, including crash recovery, replay and fixture scenarios |

## Run the tests

```sh
pip install -r requirements.txt
python3 -m pytest -q tests
```

The collector itself needs root on a Linux Docker host (netlink, `nsenter`, the runc state directory), so the tests run everything against fixtures.

## How it was built

ChatGPT (through a Codex CLI bridge) drafted most modules from written specs, and Claude reviewed every change: the tests were run, mutation checks were done on each slice, and ChatGPT's wrong assumptions were fixed (for example, that Alberta still switches to UTC−7 in winter).
