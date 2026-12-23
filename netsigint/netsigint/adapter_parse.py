"""Strict, side-effect-free parsers for the NAS interface collector."""

from __future__ import annotations

import csv
import json
import math
import re
from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction


class ParseError(ValueError):
    """A command response did not have the expected shape."""


_IFNAME = r"[A-Za-z0-9_.-]{1,15}"
_NAME = re.compile(_IFNAME)
_NUMBER = re.compile(r"[+-]?[0-9]{1,20}(?:\.[0-9]{1,20})?")
_MONITOR = re.compile(
    rf"(?P<deleted>Deleted )?(?P<index>[1-9][0-9]{{0,9}}): "
    rf"(?P<name>{_IFNAME})(?:@{_IFNAME})?: "
    r"<[A-Z0-9_,-]*>(?: [^\r\n]*)?"
)
_OPERSTATES = {
    "UNKNOWN", "NOTPRESENT", "DOWN", "LOWERLAYERDOWN", "TESTING", "DORMANT", "UP",
}


@dataclass(frozen=True)
class Link:
    ifindex: int
    ifname: str
    rx_bytes: int
    tx_bytes: int
    link_type: str
    master: str | None
    up: bool
    kind: str | None
    peer_ifindex: int | None
    peer_nsid: int | None = None


def _json_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ParseError(f"duplicate JSON field {key!r}")
        result[key] = value
    return result


def _invalid_constant(value: str) -> None:
    raise ParseError(f"invalid JSON constant {value!r}")


def load_json(text: str) -> object:
    try:
        return json.loads(
            text, object_pairs_hook=_json_object, parse_constant=_invalid_constant
        )
    except (TypeError, ValueError, RecursionError) as exc:
        raise ParseError("invalid JSON") from exc


def _ifindex(value: object) -> int:
    if type(value) is not int or not 0 < value < (1 << 31):
        raise ParseError("invalid interface index")
    return value


def _ifname(value: object) -> str:
    if not isinstance(value, str) or not _NAME.fullmatch(value):
        raise ParseError("invalid interface name")
    return value


def _token(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_.-]+", value):
        raise ParseError("invalid link type or kind")
    return value


def _kind(row: dict) -> str | None:
    info = row.get("linkinfo", {})
    if not isinstance(info, dict):
        raise ParseError("invalid linkinfo")
    return _token(info["info_kind"]) if "info_kind" in info else None


def _peer_nsid(row: dict) -> int | None:
    if "link_netnsid" not in row:
        return None
    value = row["link_netnsid"]
    if type(value) is not int or not -1 <= value < (1 << 31):
        raise ParseError("invalid peer namespace ID")
    return None if value == -1 else value


def _counter(stats: object, direction: str) -> int:
    if not isinstance(stats, dict) or not isinstance(stats.get(direction), dict):
        raise ParseError(f"missing stats64 {direction}")
    value = stats[direction].get("bytes")
    if type(value) is not int or not 0 <= value < (1 << 64):
        raise ParseError(f"invalid stats64 {direction} byte counter")
    return value


def parse_links(text: str) -> dict[int, Link]:
    """Parse a complete link stats dump, retaining selection and peer metadata."""
    rows = load_json(text)
    if not isinstance(rows, list):
        raise ParseError("expected a JSON list of links")
    links = {}
    names = set()
    for row in rows:
        if not isinstance(row, dict):
            raise ParseError("expected a JSON link object")
        index = _ifindex(row.get("ifindex"))
        name = _ifname(row.get("ifname"))
        if index in links or name in names:
            raise ParseError("duplicate interface index or name")
        flags = row.get("flags")
        if not isinstance(flags, list):
            raise ParseError("missing interface flags")
        for flag in flags:
            _token(flag)
        state = row.get("operstate")
        if not isinstance(state, str) or state not in _OPERSTATES:
            raise ParseError("invalid interface operational state")
        master = _ifname(row["master"]) if "master" in row else None
        peer = _ifindex(row["link_index"]) if "link_index" in row else None
        stats = row.get("stats64")
        links[index] = Link(
            index, name, _counter(stats, "rx"), _counter(stats, "tx"),
            _token(row.get("link_type")), master,
            "UP" in flags and state in ("UP", "UNKNOWN"), _kind(row), peer,
            _peer_nsid(row),
        )
        names.add(name)
    return links


def parse_ip_link_json(text: str) -> dict[int, tuple[str, int, int, str, str | None]]:
    return {
        index: (link.ifname, link.rx_bytes, link.tx_bytes, link.link_type, link.master)
        for index, link in parse_links(text).items()
    }


def _eth0(text: str) -> dict:
    rows = load_json(text)
    if not isinstance(rows, list) or len(rows) != 1:
        raise ParseError("expected one eth0 link")
    row = rows[0]
    if not isinstance(row, dict) or row.get("ifname") != "eth0":
        raise ParseError("expected an eth0 link object")
    return row


def parse_eth0_peer(text: str) -> tuple[int, int]:
    """Return the namespace-local eth0 index and its reported peer index."""
    row = _eth0(text)
    return _ifindex(row.get("ifindex")), _ifindex(row.get("link_index"))


def parse_veth_eth0(text: str) -> tuple[int, int, int]:
    """Return the two indices and the peer NSID from a detailed eth0 dump."""
    row = _eth0(text)
    nsid = _peer_nsid(row)
    if row.get("link_type") != "ether" or _kind(row) != "veth" or nsid is None:
        raise ParseError("eth0 lacks veth kind or peer namespace evidence")
    return _ifindex(row.get("ifindex")), _ifindex(row.get("link_index")), nsid


def parse_chrony_csv(line: str, call_ns: int) -> int | None:
    if (
        not isinstance(line, str)
        or type(call_ns) is not int
        or call_ns < 0
        or len(line) > 1024
    ):
        return None
    try:
        rows = list(csv.reader(line.splitlines(), strict=True))
    except csv.Error:
        return None
    if len(rows) != 1 or len(rows[0]) != 14:
        return None
    row = rows[0]
    if (
        row[13] != "Normal"
        or not re.fullmatch(r"[0-9A-Fa-f]{8}", row[0])
        or not row[1]
        or not re.fullmatch(r"(?:[1-9]|1[0-5])", row[2])
        or not all(_NUMBER.fullmatch(value) for value in row[3:13])
    ):
        return None
    fields = {index: Fraction(Decimal(row[index])) for index in range(3, 13)}
    if any(fields[index] < 0 for index in (3, 6, 9, 10, 11, 12)):
        return None
    clock_ms = (abs(fields[4]) + fields[11] + fields[10] / 2) * 1000
    return math.ceil(clock_ms + Fraction(call_ns, 1_000_000))


def parse_monitor_line(line: str) -> tuple[str, int, str] | None:
    if not isinstance(line, str):
        return None
    match = _MONITOR.fullmatch(line.removesuffix("\n").removesuffix("\r"))
    if match is None:
        return None
    index = int(match["index"])
    if index >= (1 << 31):
        return None
    return ("del" if match["deleted"] else "new"), index, match["name"]
