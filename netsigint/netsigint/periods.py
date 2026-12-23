"""Reporting periods in Edmonton time (B22). Calendar months and billing cycles (start on the 7th).

tzdata is pinned via the `tzdata` package; the host zoneinfo is never read.
Intervals are half-open (from, to]: bytes moved after `from` and up to `to`.
An interval that strictly contains a period boundary is boundary_pending for that period kind.
Calendar and billing candidate sets are independent.
"""
from __future__ import annotations
import zoneinfo
from datetime import datetime, timezone, timedelta
from importlib.resources import files

import tzdata as _tzdata

TZDATA_VERSION = _tzdata.IANA_VERSION
with files("tzdata.zoneinfo").joinpath("America", "Edmonton").open("rb") as _edmonton:
    EDMONTON = zoneinfo.ZoneInfo.from_file(_edmonton, key="America/Edmonton")
BILLING_DAY = 7
UTC = timezone.utc


def _local(ms: int) -> datetime:
    return datetime.fromtimestamp(ms / 1000, UTC).astimezone(EDMONTON)


def _ms(dt: datetime) -> int:
    return int(dt.astimezone(UTC).timestamp() * 1000)


def calendar_period(ms: int) -> tuple[str, int, int]:
    """Calendar month containing instant ms (as the END of a half-open interval)."""
    t = _local(ms - 1)  # an interval ending exactly at midnight belongs to the earlier month
    start = datetime(t.year, t.month, 1, tzinfo=EDMONTON)
    nxt = datetime(t.year + (t.month == 12), t.month % 12 + 1, 1, tzinfo=EDMONTON)
    return f"{t.year:04d}-{t.month:02d}", _ms(start), _ms(nxt)


def billing_period(ms: int) -> tuple[str, int, int]:
    t = _local(ms - 1)
    y, m = t.year, t.month
    if t.day < BILLING_DAY:
        y, m = (y - 1, 12) if m == 1 else (y, m - 1)
    start = datetime(y, m, BILLING_DAY, tzinfo=EDMONTON)
    ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
    nxt = datetime(ny, nm, BILLING_DAY, tzinfo=EDMONTON)
    return f"billing {y:04d}-{m:02d}-{BILLING_DAY:02d}", _ms(start), _ms(nxt)


def classify(from_ms: int, to_ms: int, kind: str) -> dict:
    """Return {'status': 'assigned', 'period': p} or {'status': 'boundary_pending', 'candidates': [...]}."""
    fn = calendar_period if kind == "calendar" else billing_period
    if to_ms <= from_ms:
        raise ValueError("empty or reversed interval")
    first = fn(from_ms + 1)
    last = fn(to_ms)
    if first[0] == last[0]:
        return {"status": "assigned", "period": last[0]}
    cands, p = [], first
    while True:
        cands.append(p[0])
        if p[0] == last[0]:
            break
        p = fn(p[2] + 1)
    return {"status": "boundary_pending", "candidates": cands}
