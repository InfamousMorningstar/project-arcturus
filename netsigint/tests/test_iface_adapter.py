"""Offline tests against recorded command responses and temporary SQLite stores."""

from __future__ import annotations

import copy
import json
import queue
import tempfile
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from netsigint import collector_store, store
from netsigint._linux_io import read_text
from netsigint.adapter_parse import (
    ParseError, parse_chrony_csv, parse_eth0_peer, parse_ip_link_json,
    parse_links, parse_monitor_line, parse_veth_eth0,
)
from netsigint.attribution import (
    Container, Endpoint, Owner, OwnerMapping, discover_owners, parse_docker_inspect, read_owners,
)
from netsigint.collector import Collector
from netsigint.semantics import CrossDomainSum, Domain, Registry, Reset
from netsigint.watch import LinkEvent, LinkWatch, WatchCut

CHRONY = (
    "C6B5C756,203.0.113.1,2,1797129240.827943820,-0.000236969,0.000143635,"
    "0.000185471,-8.253,0.002,0.071,0.017002758,0.002078450,1031.1,Normal"
)
ETH0 = '[{"ifindex":2,"ifname":"eth0","link_index":39,"link_netnsid":0}]'
ETH0_DETAILED = json.dumps([dict(
    json.loads(ETH0)[0], link_type="ether", linkinfo={"info_kind": "veth"},
)])
IP = """[
  {"ifindex":1,"ifname":"lo","flags":["LOOPBACK","UP","LOWER_UP"],"mtu":65536,
   "operstate":"UNKNOWN","link_type":"loopback",
   "stats64":{"rx":{"bytes":4888044091,"packets":1077251,"errors":0,"dropped":0,
                    "over_errors":0,"multicast":0},
              "tx":{"bytes":4888044091,"packets":1077251,"errors":0,"dropped":0,
                    "carrier_errors":0,"collisions":0}}},
  {"ifindex":2,"ifname":"enp3s0","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],
   "mtu":1500,"operstate":"UP","link_type":"ether",
   "stats64":{"rx":{"bytes":55407269239,"packets":148982589,"errors":0,"dropped":0,
                    "over_errors":0,"multicast":74712},
              "tx":{"bytes":380442424842,"packets":308231057,"errors":0,"dropped":0,
                    "carrier_errors":0,"collisions":0}}},
  {"ifindex":3,"ifname":"eno1","flags":["BROADCAST","MULTICAST"],"mtu":1500,
   "operstate":"DOWN","link_type":"ether",
   "stats64":{"rx":{"bytes":0,"packets":0,"errors":0,"dropped":0,"over_errors":0,
                    "multicast":0},
              "tx":{"bytes":0,"packets":0,"errors":0,"dropped":2,
                    "carrier_errors":0,"collisions":0}}},
  {"ifindex":18,"ifname":"veth1c2e2ca","link_index":2,"link_netnsid":0,
   "master":"br-dc1a473e64ae","flags":["BROADCAST","MULTICAST","UP","LOWER_UP"],
   "mtu":1500,"operstate":"UP","link_type":"ether",
   "stats64":{"rx":{"bytes":377674887106,"packets":303171549,"errors":0,"dropped":0,
                    "over_errors":0,"multicast":99},
              "tx":{"bytes":56354700979,"packets":145355600,"errors":0,"dropped":5,
                    "carrier_errors":0,"collisions":0}}}
]"""
BOOT = "01234567-1234-1234-1234-0123456789ab"
BOOT2 = "89abcdef-1234-1234-1234-0123456789ab"
WALL_MS = 1_797_129_240_000
SECOND = 1_000_000_000
OWNER_ID, ALIAS_ID, OTHER_ID, HOST_ID, NONE_ID = (ch * 64 for ch in "abcde")
OWNER = Owner(OWNER_ID, "owner", 4001, "netns:4001", True, "101/started-a/5101")
ALIAS = Owner(ALIAS_ID, "alias", 4001, "netns:4001", False, "102/started-b/5102")
OTHER = Owner(OTHER_ID, "replacement", 4002, "netns:4002", True, "105/started-e/5105")


class ParserTests(unittest.TestCase):
    def test_recorded_link_stats(self):
        links = parse_ip_link_json(IP)
        self.assertEqual(set(links), {1, 2, 3, 18})
        self.assertEqual(links[2], ("enp3s0", 55407269239, 380442424842, "ether", None))
        self.assertEqual(
            links[18], ("veth1c2e2ca", 377674887106, 56354700979, "ether", "br-dc1a473e64ae")
        )
        self.assertFalse(parse_links(IP)[3].up)
        self.assertEqual(parse_links(IP)[18].peer_nsid, 0)
        self.assertEqual(parse_eth0_peer(ETH0), (2, 39))
        self.assertEqual(parse_veth_eth0(ETH0_DETAILED), (2, 39, 0))
        with self.assertRaises(ParseError):
            parse_veth_eth0(ETH0)

    def test_invalid_link_stats_and_peers(self):
        for text in ("junk", IP[:-1], "null", '{"ifindex":2}', '[{"ifindex":2,"ifindex":3}]'):
            with self.subTest(text=text[:30]), self.assertRaises(ParseError):
                parse_ip_link_json(text)
        for value in (-1, True, 1.0, "1", 1 << 64):
            rows = json.loads(IP)
            rows[1]["stats64"]["rx"]["bytes"] = value
            with self.subTest(value=value), self.assertRaises(ParseError):
                parse_ip_link_json(json.dumps(rows))
        rows = json.loads(IP)
        for invalid in (rows + [rows[1]], [dict(rows[1], ifindex=-1)]):
            with self.assertRaises(ParseError):
                parse_ip_link_json(json.dumps(invalid))
        for text in (
            ETH0[:-1], ETH0.replace('"eth0"', '"eth1"'), ETH0.replace("39", "-39"),
            '[{"ifindex":2,"ifname":"eth0"}]',
        ):
            with self.subTest(text=text), self.assertRaises(ParseError):
                parse_eth0_peer(text)

    def test_chrony_bound_and_invalid_inputs(self):
        self.assertEqual(parse_chrony_csv(CHRONY, 0), 11)
        self.assertEqual(parse_chrony_csv(CHRONY + "\r\n", 2_000_000), 13)
        self.assertEqual(parse_chrony_csv(CHRONY, 1_200_000), 13)
        for text in (
            CHRONY.replace("Normal", "Not synchronised"),
            CHRONY.replace("Normal", "Insert second"),
            CHRONY.rsplit(",", 1)[0], CHRONY + "\n" + CHRONY,
            CHRONY.replace("0.017002758", "-0.017002758"),
            CHRONY.replace("0.002078450", "-0.002078450"),
            CHRONY.replace("0.002078450", "nan"),
            CHRONY.replace("0.002078450", "inf"),
            CHRONY.replace("0.000143635", "garbled"),
            "junk",
        ):
            with self.subTest(text=text):
                self.assertIsNone(parse_chrony_csv(text, 1))
        self.assertIsNone(parse_chrony_csv(CHRONY, -1))
        self.assertIsNone(parse_chrony_csv(CHRONY, True))

    def test_monitor_lines(self):
        line = "45: vethabc@if2: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500"
        self.assertEqual(parse_monitor_line(line + "\n"), ("new", 45, "vethabc"))
        self.assertEqual(parse_monitor_line("Deleted " + line), ("del", 45, "vethabc"))
        self.assertEqual(parse_monitor_line("2: enp3s0: <UP>"), ("new", 2, "enp3s0"))
        for junk in ("junk", "Deleted", "-2: a: <UP>", "2: name:", line + "\nmalformed"):
            with self.subTest(junk=junk):
                self.assertIsNone(parse_monitor_line(junk))


def recorded_inventory():
    return {
        OWNER_ID: Container(OWNER_ID, "owner", 101, "started-a", "bridge"),
        ALIAS_ID: Container(ALIAS_ID, "alias", 102, "started-b", f"container:{OWNER_ID}"),
        HOST_ID: Container(HOST_ID, "host", 103, "started-c", "host"),
        NONE_ID: Container(NONE_ID, "isolated", 104, "started-d", "none"),
    }


def detailed_links(ifindex=18):
    rows = json.loads(IP)
    rows[-1].update(ifindex=ifindex, linkinfo={"info_kind": "veth"})
    return parse_links(json.dumps(rows))


class AttributionProbeTests(unittest.TestCase):
    def test_shared_namespace_uses_host_peer_and_skips_host_and_none(self):
        calls = []

        def endpoint(container, want_link):
            pid = container.pid
            calls.append((pid, want_link))
            if want_link:
                return Endpoint(4001, *parse_eth0_peer(ETH0), host_nsid=0, process_inode=5101)
            return Endpoint(4001, process_inode=5102)

        result = discover_owners(detailed_links(39), 4000, recorded_inventory, endpoint)
        self.assertEqual(result.by_index, {39: (OWNER, ALIAS)})
        self.assertEqual(result.issues, ())
        self.assertEqual(calls, [(101, True), (102, False)])

    def test_bad_peer_is_recorded_and_inventory_change_discards_mapping(self):
        links = detailed_links()
        bad = discover_owners(
            links, 4000, recorded_inventory, lambda _c, _want: Endpoint(4001, 2, 39, 0, 5101)
        )
        self.assertFalse(bad.by_index)
        self.assertTrue(any(issue.container_id == OWNER_ID for issue in bad.issues))
        inventories = iter((recorded_inventory(), {}))
        unstable = discover_owners(
            links, 4000, lambda: next(inventories),
            lambda c, want: Endpoint(4001, 2, 18, 0, 5101)
            if want else Endpoint(4001, process_inode=5000 + c.pid),
        )
        self.assertFalse(unstable.by_index)
        self.assertTrue(any("inventory changed" in issue.reason for issue in unstable.issues))

    def test_reciprocal_indices_in_non_peer_namespace_are_rejected(self):
        result = discover_owners(
            detailed_links(), 4000, recorded_inventory,
            lambda _c, _want: Endpoint(4001, 2, 18, 7, 5101),
        )
        self.assertFalse(result.by_index)
        self.assertTrue(any(
            issue.container_id == OWNER_ID and issue.ifindex == 18
            and "peer namespace" in issue.reason for issue in result.issues
        ))

    def test_duplicate_primary_claims_are_rejected_in_discovery(self):
        containers = recorded_inventory()
        containers[ALIAS_ID] = replace(containers[ALIAS_ID], network_mode="bridge")
        result = discover_owners(
            detailed_links(), 4000, lambda: containers,
            lambda c, _want: Endpoint(4001, 2, 18, 0, 5000 + c.pid),
        )
        self.assertFalse(result.by_index)
        self.assertTrue(any(
            issue.ifindex == 18 and "multiple primary" in issue.reason for issue in result.issues
        ))

    def test_runtime_start_tick_mismatch_drops_mapping(self):
        started = "2026-12-13T12:00:00.123456789Z"
        inspect = json.dumps(dict(
            id=OWNER_ID, name="/owner", pid=101, started=started, mode="bridge",
        ))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_dir = root / OWNER_ID
            state_dir.mkdir()
            (state_dir / "state.json").write_text(json.dumps(dict(
                id=OWNER_ID, init_process_pid=101, init_process_start=420,
                created="2026-12-13T12:00:00Z",
            )), encoding="utf-8")

            # Return real fixture content for runc state and replacement ticks for procfs.
            def probe_read(path, **kwargs):
                if path == Path("/proc/101/stat"):
                    fields = ["S"] + ["0"] * 18 + ["421"]
                    return "101 (replacement) " + " ".join(fields)
                return read_text(path, **kwargs)

            with (
                patch("netsigint.attribution.run_text",
                      side_effect=(OWNER_ID, inspect, OWNER_ID, inspect)) as command,
                patch("netsigint.attribution.os.open", return_value=10),
                patch("netsigint.attribution.os.close"),
                patch("netsigint.attribution.os.fstat", return_value=SimpleNamespace(st_ino=4000)),
                patch("netsigint.attribution.os.pidfd_open", return_value=11, create=True),
                patch("netsigint.attribution._require_alive"),
                patch("netsigint.attribution.read_text", side_effect=probe_read),
                patch("netsigint.attribution.time.CLOCK_BOOTTIME", 7, create=True),
                patch("netsigint.attribution.time.clock_gettime_ns", return_value=SECOND, create=True),
            ):
                result = read_owners(detailed_links(), 4000, root)
        self.assertEqual(command.call_count, 4)
        self.assertFalse(result.by_index)
        self.assertTrue(any(
            issue.container_id == OWNER_ID and "start ticks" in issue.reason
            for issue in result.issues
        ))

    def test_runc_state_pid_mismatch_drops_mapping(self):
        # Added by Claude: runc init pid must equal Docker's pid even if ticks match.
        started = "2026-12-13T12:00:00.123456789Z"
        inspect = json.dumps(dict(
            id=OWNER_ID, name="/owner", pid=101, started=started, mode="bridge",
        ))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            state_dir = root / OWNER_ID
            state_dir.mkdir()
            (state_dir / "state.json").write_text(json.dumps(dict(
                id=OWNER_ID, init_process_pid=202, init_process_start=420,
                created="2026-12-13T12:00:00Z",
            )), encoding="utf-8")

            def probe_read(path, **kwargs):
                if path == Path("/proc/101/stat"):
                    fields = ["S"] + ["0"] * 18 + ["420"]
                    return "101 (owner) " + " ".join(fields)
                return read_text(path, **kwargs)

            with (
                patch("netsigint.attribution.run_text",
                      side_effect=(OWNER_ID, inspect, OWNER_ID, inspect)),
                patch("netsigint.attribution.os.open", return_value=10),
                patch("netsigint.attribution.os.close"),
                patch("netsigint.attribution.os.fstat", return_value=SimpleNamespace(st_ino=4000)),
                patch("netsigint.attribution.os.pidfd_open", return_value=11, create=True),
                patch("netsigint.attribution._require_alive"),
                patch("netsigint.attribution.read_text", side_effect=probe_read),
                patch("netsigint.attribution.time.CLOCK_BOOTTIME", 7, create=True),
                patch("netsigint.attribution.time.clock_gettime_ns", return_value=SECOND, create=True),
            ):
                result = read_owners(detailed_links(), 4000, root)
        self.assertFalse(result.by_index)
        self.assertTrue(any(
            issue.container_id == OWNER_ID and "runc state" in issue.reason
            for issue in result.issues
        ))

    def test_runc_created_slightly_after_docker_started_is_same_incarnation(self):
        # Added by Claude (CHG-2026-070 preflight): live runc `created` trails StartedAt ~40 ms.
        from netsigint import attribution
        ok = attribution._utc_ns("2026-12-12T20:43:40.974571084Z") - attribution._utc_ns(
            "2026-12-12T20:43:40.935288448Z")
        self.assertEqual(ok, 39_282_636)
        self.assertLessEqual(ok, attribution._INCARNATION_SKEW_NS)
        far = attribution._utc_ns("2026-12-12T21:43:40Z") - attribution._utc_ns("2026-12-12T20:43:40Z")
        self.assertGreater(far, attribution._INCARNATION_SKEW_NS)

    def test_strict_docker_inspect_projection(self):
        row = dict(id=OWNER_ID, name="/owner", pid=101, started="started-a", mode="bridge")
        self.assertEqual(
            parse_docker_inspect(json.dumps(row)), {OWNER_ID: recorded_inventory()[OWNER_ID]}
        )
        with self.assertRaises(ParseError):
            parse_docker_inspect(json.dumps(dict(row, pid=-1)))


class FakeWatch:
    def __init__(self):
        self.watch_id = "watch-1"
        self.events = []
        self.preparations = 0
        self.ready = True

    def prepare(self):
        self.preparations += 1

    def checkpoint(self):
        return WatchCut(self.watch_id, len(self.events), self.ready)

    def events_since(self, cursor, through):
        if (
            cursor is None or not cursor.ready or not through.ready
            or cursor.watch_id != through.watch_id
        ):
            return None
        return tuple(self.events[cursor.cursor:through.cursor])

    def restart(self):
        self.watch_id = "watch-2"
        self.events.clear()


class FakeReaders:
    def __init__(self, watch):
        self.watch = watch
        self.boot = BOOT
        self.ns = 5 * SECOND
        self.wall = WALL_MS
        self.cpu = 0
        self.rows = json.loads(IP)
        self.tracking = CHRONY
        self.owner_map = {}
        self.scans = 0
        self.ip_calls = 0
        self.on_stats = lambda: None
        self.owner_error = None

    def advance(self, seconds=5, rx=10, tx=20):
        self.ns += seconds * SECOND
        self.wall += seconds * 1000
        for row in self.rows:
            if row["ifname"] == "enp3s0" or row["ifname"].startswith("veth"):
                row["stats64"]["rx"]["bytes"] += rx
                row["stats64"]["tx"]["bytes"] += tx

    def boot_id(self):
        return self.boot

    def boottime_ns(self):
        return self.ns

    def wall_ns(self):
        return self.wall * 1_000_000

    def cpu_ns(self):
        self.cpu += 100
        return self.cpu

    def host_netns_inode(self):
        return 4000

    def chrony(self):
        return self.tracking

    def links(self):
        self.ip_calls += 1
        if self.watch.preparations != self.ip_calls:
            raise AssertionError("watch was not prepared before the stats read")
        text = json.dumps(self.rows)
        self.on_stats()
        return text

    def owners(self, links, host_inode):
        self.scans += 1
        if self.owner_error:
            raise self.owner_error
        return OwnerMapping(self.owner_map.copy())


class CollectorTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.conn = store.open_store(Path(directory.name) / "ledger.db")
        self.addCleanup(self.conn.close)
        self.registry = Registry()
        self.watch = FakeWatch()
        self.readers = FakeReaders(self.watch)
        self.collector = self.make_collector()

    def make_collector(self, **kwargs):
        return Collector(self.conn, self.registry, self.readers, self.watch, **kwargs)

    def records(self, kind):
        return [record for record in store.load_records(self.conn) if record.kind == kind]

    def veth_records(self):
        return [record for record in self.records("counted") if ":veth" in record.series]

    def cycle_after(self, seconds=5, **kwargs):
        self.readers.advance(seconds, **kwargs)
        self.collector.cycle()

    def test_three_cycles_count_exact_raw_deltas_and_health(self):
        bridge = copy.deepcopy(self.readers.rows[-1])
        bridge.update(ifname="vethbridge", ifindex=45, linkinfo={"info_kind": "bridge"})
        down = copy.deepcopy(self.readers.rows[-1])
        down.update(ifname="vethdown", ifindex=46, operstate="DOWN")
        self.readers.rows.extend((bridge, down))
        self.collector.cycle()
        self.cycle_after(rx=7, tx=11)
        self.cycle_after(rx=13, tx=17)
        expected = {
            f"if:{name}:{index}:{direction}": values
            for name, index in (("enp3s0", 2), ("veth1c2e2ca", 18))
            for direction, values in (("rx", [7, 13]), ("tx", [11, 17]))
        }
        counts = {}
        for record in self.records("counted"):
            counts.setdefault(record.series, []).append(record.bytes)
            self.assertIsNotNone(record.place_lo)
        self.assertEqual(counts, expected)
        self.assertFalse(self.records("gap"))
        nic = self.collector.registry.get("if:enp3s0:2:rx")
        veth = self.collector.registry.get("if:veth1c2e2ca:18:rx")
        self.assertEqual((nic.domain, nic.reset, nic.max_rate_bps),
                         (Domain.PHYSICAL_INTERFACE, Reset.TO_ZERO, 2_500_000_000))
        self.assertEqual((veth.domain, veth.reset, veth.max_rate_bps),
                         (Domain.CONTAINER_INTERFACE, Reset.TO_ZERO, None))
        self.assertEqual(self.conn.execute(
            "SELECT cpu_ns, duration_ns, network_bytes, outcome FROM collector_health ORDER BY id"
        ).fetchall(), [(100, 0, 0, "committed")] * 3)
        self.assertEqual(self.conn.execute(
            "SELECT cursor, batch_id FROM source_progress WHERE source = 'iface'"
        ).fetchone(), (str(15 * SECOND), f"01234567:{15 * SECOND}"))
        ids = [obs.obs_id for obs in store.load_observations(self.conn)]
        self.assertIn(f"01234567:{5 * SECOND}:if:enp3s0:2:rx", ids)

    def test_reused_veth_ifindex_gaps_even_when_counters_increase(self):
        self.collector.cycle()
        self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 18)])
        self.cycle_after()
        self.assertEqual({r.series for r in self.records("gap")}, {
            "if:veth1c2e2ca:18:rx", "if:veth1c2e2ca:18:tx",
        })
        self.assertEqual({r.reason for r in self.records("gap")}, {"lifecycle_watch_unproven"})
        self.assertEqual(self.readers.scans, 2)
        self.cycle_after()
        self.assertEqual(len(self.veth_records()), 2)

    def test_event_after_stats_is_retained_for_following_window(self):
        self.collector.cycle()

        def replace_after_snapshot():
            self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 18)])

        self.readers.on_stats = replace_after_snapshot
        self.cycle_after()
        self.readers.on_stats = lambda: None
        self.cycle_after()
        self.assertEqual(len(self.records("gap")), 4)
        self.assertFalse(self.veth_records())
        self.cycle_after()
        self.assertEqual(len(self.veth_records()), 2)

    def test_watch_restart_gaps_all_series_once(self):
        self.collector.cycle()
        self.watch.restart()
        self.cycle_after()
        self.cycle_after()
        self.assertEqual(len(self.records("gap")), 4)
        self.assertEqual(len(self.records("counted")), 4)
        self.assertEqual({r.reason for r in self.records("gap")}, {"lifecycle_watch_unproven"})

    def test_stale_chrony_reading_before_a_fast_dump_leaves_bytes_unplaced(self):
        # Added by Claude: isolates the chrony-age rule from the dump-interval rule.
        self.collector.cycle()
        real_checkpoint = self.watch.checkpoint
        calls = []

        def slow_first_checkpoint():
            calls.append(1)
            if len(calls) == 1:  # the pre-dump cut, after chrony was read
                self.readers.ns += 65 * SECOND
                self.readers.wall += 65_000
            return real_checkpoint()

        self.watch.checkpoint = slow_first_checkpoint
        self.cycle_after()
        latest = max(r.to_at.boottime_ns for r in self.records("counted"))
        placed = [r for r in self.records("counted") if r.to_at.boottime_ns == latest]
        self.assertEqual(len(placed), 4)
        self.assertTrue(all(r.place_lo is None and r.place_hi is None for r in placed))

    def test_unsynchronized_and_stale_chrony_count_but_leave_bytes_unplaced(self):
        self.collector.cycle()
        self.readers.tracking = CHRONY.replace("Normal", "Not synchronised")
        self.cycle_after()
        self.assertEqual(len(self.records("counted")), 4)
        self.assertTrue(all(r.place_lo is None and r.place_hi is None for r in self.records("counted")))
        self.readers.tracking = CHRONY

        def delay_snapshot():
            self.readers.ns += 65 * SECOND
            self.readers.wall += 65_000

        self.readers.on_stats = delay_snapshot
        self.cycle_after()
        observations = store.load_observations(
            self.conn, batch_id=f"01234567:{self.readers.ns}")
        self.assertEqual(len(observations), 4)
        self.assertTrue(all(obs.utc_bound_ms is None for obs in observations))
        self.assertEqual(len(self.records("counted")), 8)

    def test_dump_interval_rounds_outward_or_leaves_observations_unplaced(self):
        self.collector.cycle()
        for delay, expected in ((250_000_001, 262), (SECOND + 1, None)):
            with self.subTest(delay=delay):
                def delay_snapshot():
                    self.readers.ns += delay
                    self.readers.wall += delay // 1_000_000

                self.readers.on_stats = delay_snapshot
                self.cycle_after()
                rows = store.load_observations(
                    self.conn, batch_id=f"01234567:{self.readers.ns}")
                self.assertEqual([obs.utc_bound_ms for obs in rows],
                                 [expected] * 4)
        self.assertEqual(len(self.records("counted")), 8)

    def test_oversize_read_fails_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "oversized-stats"
            source.write_bytes(IP.encode("utf-8"))
            self.readers.links = lambda: read_text(source, encoding="utf-8", limit=64)
            with self.assertLogs("netsigint.collector", level="WARNING") as logs:
                self.assertIsNone(self.collector.cycle())
        self.assertTrue(any("exceeds the 64-byte read limit" in line for line in logs.output))
        self.assertEqual(self.conn.execute("SELECT count(*) FROM observations").fetchone(), (0,))
        self.assertEqual(self.conn.execute(
            "SELECT outcome FROM collector_health"
        ).fetchall(), [("read_failed",)])

    def test_recreated_container_has_new_baseline_and_old_series_stops(self):
        self.collector.cycle()
        veth = self.readers.rows[-1]
        veth.update(ifindex=39, ifname="vethnew")
        self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 39)])
        self.cycle_after()
        self.assertFalse(self.veth_records())
        self.assertEqual({
            r.series for r in self.records("baseline") if r.to_at.boottime_ns == 10 * SECOND
        }, {"if:vethnew:39:rx", "if:vethnew:39:tx"})
        self.cycle_after()
        self.assertEqual({r.series for r in self.veth_records()},
                         {"if:vethnew:39:rx", "if:vethnew:39:tx"})

    def test_shared_namespace_is_attributed_once_and_sum_rejects_alias_duplication(self):
        self.readers.owner_map = {18: (OWNER, ALIAS)}
        self.collector.cycle()
        self.cycle_after(30)
        self.cycle_after(30)
        records = [record for record in self.veth_records() if record.series.endswith(":rx")]
        self.assertEqual(len(records), 2)
        self.assertEqual(self.readers.scans, 2)
        self.assertEqual(collector_store.owners_for(self.conn, records[0]), (OWNER, ALIAS))
        self.assertEqual(collector_store.attribute_record(self.conn, records[0]), OWNER)
        self.assertEqual(
            collector_store.sum_attributed(
                self.conn, self.collector.registry, [(OWNER_ID, r) for r in records],
            ),
            (Domain.CONTAINER_INTERFACE, "rx", 20),
        )
        with self.assertRaises(CrossDomainSum):
            collector_store.sum_attributed(
                self.conn, self.collector.registry, [(OWNER_ID, records[0]), (ALIAS_ID, records[0])]
            )

    def owner_rows(self, ifindex=18):
        return self.conn.execute(
            "SELECT first_seen_boottime, last_seen_boottime FROM veth_owner "
            "WHERE ifindex = ? ORDER BY rowid", (ifindex,)
        ).fetchall()

    def test_two_primary_owners_leave_record_unattributed(self):
        second_primary = replace(ALIAS, primary=True)
        self.readers.owner_map = {18: (OWNER, second_primary)}
        self.collector.cycle()
        self.cycle_after(30)
        self.cycle_after(30)
        records = self.veth_records()
        self.assertTrue(records)
        for record in records:
            self.assertEqual(collector_store.owners_for(self.conn, record), ())
            self.assertIsNone(collector_store.attribute_record(self.conn, record))

    def test_event_during_owner_scan_records_no_window_for_that_veth(self):
        self.readers.owner_map = {18: (OWNER,)}
        real = self.readers.owners

        def owners_with_event(links, host_inode):
            self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 18)])
            return real(links, host_inode)

        self.readers.owners = owners_with_event
        self.collector.cycle()
        self.assertEqual(self.owner_rows(), [])

    def test_recreate_between_scans_does_not_extend_owner_window(self):
        self.readers.owner_map = {18: (OWNER,)}
        self.collector.cycle()
        self.assertEqual(self.owner_rows(), [(5 * SECOND, 5 * SECOND)])
        self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 18)])
        self.cycle_after()
        self.assertEqual(self.owner_rows(), [
            (5 * SECOND, 5 * SECOND), (10 * SECOND, 10 * SECOND),
        ])

    def test_alias_started_at_change_breaks_window_on_same_veth(self):
        self.readers.owner_map = {18: (OWNER, ALIAS)}
        self.collector.cycle()
        # Isolate the StartedAt component so omitting it would extend the window.
        restarted = replace(ALIAS, incarnation="102/started-b2/5102")
        self.readers.owner_map = {18: (OWNER, restarted)}
        self.cycle_after(60)
        self.cycle_after(60)
        self.assertEqual(self.conn.execute(
            "SELECT first_seen_boottime, last_seen_boottime, incarnation FROM veth_owner "
            "WHERE container_id = ? ORDER BY rowid", (ALIAS_ID,),
        ).fetchall(), [
            (5 * SECOND, 5 * SECOND, ALIAS.incarnation),
            (65 * SECOND, 65 * SECOND, restarted.incarnation),
            (65 * SECOND, 125 * SECOND, restarted.incarnation),
        ])
        rx = [record for record in self.veth_records() if record.series.endswith(":rx")]
        self.assertEqual([collector_store.owners_for(self.conn, record) for record in rx],
                         [(), (OWNER, restarted)])

    def test_series_absent_for_one_cycle_gaps_when_it_returns(self):
        # Absence in a successful cycle breaks continuity even though _last_cut advances.
        self.collector.cycle()
        veth = self.readers.rows.pop()
        self.watch.events.extend([LinkEvent("del", 18), LinkEvent("new", 18)])
        self.cycle_after()
        self.readers.rows.append(veth)
        self.cycle_after()
        self.assertFalse(self.veth_records())

    def test_churn_keeps_active_state_bounded_and_return_fetches_old_baseline(self):
        self.collector.cycle()
        key = "if:veth1c2e2ca:18:rx"
        original_id = self.collector._last_ids[key]
        original = copy.deepcopy(self.readers.rows[-1])
        for step in range(1, 13):
            self.readers.rows[-1].update(ifname=f"veth{step}", ifindex=18 + step)
            self.cycle_after()
            self.assertEqual(len(self.collector._last_ids), 4)
            self.assertEqual(set(self.collector._last_ids), self.collector._active)
            self.assertNotIn(key, self.collector._last_ids)

        with self.assertRaises(KeyError):
            self.registry.get(key)
        self.assertEqual(self.collector.registry.get(key).domain, Domain.CONTAINER_INTERFACE)
        self.readers.rows[-1] = original
        self.cycle_after()
        observation = store.load_observations(self.conn, series=key)[-1]
        self.assertEqual(observation.watch_from_obs_id, original_id)
        self.assertFalse(observation.lifecycle_watch_unbroken)
        self.assertTrue(any(r.series == key for r in self.records("gap")))
        self.assertFalse(self.veth_records())

    def test_retry_is_exactly_once_after_rollback_and_ambiguous_commit(self):
        for fault in ("before_commit", "after_commit"):
            with self.subTest(fault=fault):
                calls = []

                def ingest(*args):
                    calls.append(args)
                    if len(calls) == 1:
                        if fault == "before_commit":
                            return store.ingest_batch(*args, fail_at=fault)
                        store.ingest_batch(*args)
                        raise RuntimeError("simulated exception after commit")
                    return store.ingest_batch(*args)

                self.collector = self.make_collector(ingest=ingest)
                with self.assertLogs("netsigint.collector", level="ERROR"):
                    result = self.collector.cycle()
                self.assertEqual(len(calls), 2)
                self.assertIs(calls[0][4], calls[1][4])
                self.assertEqual(calls[0][2:], calls[1][2:])
                self.assertEqual(result.status, "committed" if fault == "before_commit"
                                 else "already_committed")
                batch = calls[0][2]
                # The second subtest starts a fresh collector over the same DB.
                records = 4 if fault == "before_commit" else 8
                # Store schema v3 links rows to batches through their frames.
                queries = {
                    "batches": "SELECT count(*) FROM batches WHERE batch_id = ?",
                    "observations": """SELECT count(*) FROM observations o
                        JOIN obs_frames f ON f.id = o.frame_id
                        JOIN batches b ON b.id = f.batch_id WHERE b.batch_id = ?""",
                    "records": """SELECT count(*) FROM records r
                        JOIN record_frames f ON f.id = r.frame_id
                        JOIN batches b ON b.id = f.batch_id WHERE b.batch_id = ?""",
                    "collector_health": "SELECT count(*) FROM collector_health WHERE batch_id = ?",
                }
                for table, count in (("batches", 1), ("observations", 4), ("records", records),
                                     ("collector_health", 1)):
                    self.assertEqual(self.conn.execute(queries[table], (batch,)).fetchone()[0],
                                     count)
                self.readers.advance()

    def test_retry_exhaustion_does_not_claim_continuity_from_failed_batch(self):
        self.collector.cycle()
        original = self.collector._ingest

        def fail(*_args):
            raise RuntimeError("store unavailable")

        self.collector._ingest = fail
        with self.assertLogs("netsigint.collector", level="ERROR"):
            self.cycle_after()
        self.collector._ingest = original
        self.cycle_after()
        self.assertEqual(len(self.records("gap")), 4)
        self.assertEqual(self.conn.execute("SELECT count(*) FROM batches").fetchone()[0], 2)

    def test_reboot_gaps_all_series(self):
        self.collector.cycle()
        self.readers.advance()
        self.readers.boot = BOOT2
        self.readers.ns = SECOND
        self.collector.cycle()
        self.assertEqual(len(self.records("gap")), 4)
        self.assertEqual({r.reason for r in self.records("gap")}, {"reboot"})
        self.assertFalse(self.records("counted"))

    def test_counted_record_spanning_owner_change_is_unattributed(self):
        self.readers.owner_map = {18: (OWNER,)}
        self.collector.cycle()
        self.cycle_after(60)
        self.readers.owner_map = {18: (OTHER,)}
        self.cycle_after(60)
        self.cycle_after(60)
        rx = [record for record in self.veth_records() if record.series.endswith(":rx")]
        self.assertEqual(
            [collector_store.attribute_record(self.conn, record) for record in rx],
            [OWNER, None, OTHER],
        )
        self.assertEqual(self.conn.execute(
            "SELECT count(*) FROM veth_owner WHERE first_seen_boottime = last_seen_boottime"
        ).fetchone()[0], 2)

    def test_owner_scan_failure_is_durable_and_breaks_coverage(self):
        self.readers.owner_map = {18: (OWNER,)}
        self.collector.cycle()
        self.readers.owner_error = OSError("Docker socket unavailable")
        self.cycle_after(60)
        self.readers.owner_error = None
        self.cycle_after(60)
        self.cycle_after(60)
        rx = [record for record in self.veth_records() if record.series.endswith(":rx")]
        self.assertEqual(
            [collector_store.attribute_record(self.conn, record) for record in rx],
            [None, None, OWNER],
        )
        self.assertEqual(self.conn.execute(
            "SELECT reason FROM veth_owner_failure"
        ).fetchall(), [("Docker socket unavailable",)])


class FakePipe:
    def __init__(self):
        self.lines = queue.Queue()

    def readline(self, _limit):
        return self.lines.get()

    def close(self):
        pass


class FakeProcess:
    pid = 456

    def __init__(self):
        self.stdout = FakePipe()
        self.stderr = FakePipe()
        self.returncode = None

    def poll(self):
        return self.returncode

    def terminate(self):
        self.returncode = -15
        self.stdout.lines.put(b"")
        self.stderr.lines.put(b"")

    def wait(self, timeout=None):
        return self.returncode


class WatchTests(unittest.TestCase):
    def make_watch(self, *, subscribed=True):
        process = FakeProcess()
        ready = patch("netsigint.watch._subscribed", return_value=subscribed)
        popen = patch("netsigint.watch.subprocess.Popen", return_value=process)
        guard = patch("netsigint.watch._RouteFence")
        for mock in (ready, popen):
            mock.start()
            self.addCleanup(mock.stop)
        guard.start().return_value.close.return_value = None
        self.addCleanup(guard.stop)
        wake = threading.Event()
        watch = LinkWatch(wake.set, ready_timeout=0)
        self.addCleanup(watch.close)
        return watch, process, wake

    def test_ready_monitor_events_and_exit(self):
        watch, process, wake = self.make_watch()
        watch.prepare()
        before = watch.checkpoint()
        self.assertTrue(before.ready)
        process.stdout.lines.put(b"Deleted 45: vethabc@if2: <UP> mtu 1500\n")
        self.assertTrue(wake.wait(1))
        watch._guard.read.side_effect = lambda append: append(LinkEvent("del", 45))
        after = watch.checkpoint()
        self.assertEqual(watch.events_since(before, after), (LinkEvent("del", 45),))
        process.terminate()
        self.assertFalse(watch.checkpoint().ready)
        self.assertNotEqual(watch.watch_id, before.watch_id)

    def test_no_readiness_fails_closed(self):
        watch, _, _ = self.make_watch(subscribed=False)
        with self.assertLogs("netsigint.watch", level="WARNING"):
            watch.prepare()
        self.assertFalse(watch.checkpoint().ready)

    def test_stderr_overrun_invalidates_generation(self):
        watch, process, _ = self.make_watch()
        watch.prepare()
        before = watch.checkpoint()
        broken = threading.Event()
        real_break = watch._break

        def mark_broken(proc, reason):
            real_break(proc, reason)
            broken.set()

        with patch.object(watch, "_break", side_effect=mark_broken):
            process.stderr.lines.put(b"ENOBUFS: netlink overrun\n")
            self.assertTrue(broken.wait(1))
        after = watch.checkpoint()
        self.assertFalse(after.ready)
        self.assertNotEqual(before.watch_id, after.watch_id)
        self.assertIsNone(watch.events_since(before, after))

    def test_unrecognized_stdout_invalidates_generation(self):
        watch, process, _ = self.make_watch()
        watch.prepare()
        before = watch.checkpoint()
        broken = threading.Event()
        real_break = watch._break

        def mark_broken(proc, reason):
            real_break(proc, reason)
            broken.set()

        with patch.object(watch, "_break", side_effect=mark_broken):
            process.stdout.lines.put(b"garbage that is not a link event\n")
            self.assertTrue(broken.wait(1))
        after = watch.checkpoint()
        self.assertFalse(after.ready)
        self.assertIsNone(watch.events_since(before, after))


if __name__ == "__main__":
    unittest.main()
