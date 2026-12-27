"""Tests for the victim level limit: when it triggers, how big the cap is, and
the firewall rules it installs and removes. subprocess.run is replaced so no
test touches the host firewall."""

import subprocess
import unittest
from unittest import mock

import _support  # noqa: F401  (puts stage2 on the path)

import config
import enforcement
import ipc_receiver


def cfg():
    return dict(config.DEFAULT_ENFORCEMENT_CONFIG)


class NextUnblockedCountTests(unittest.TestCase):
    def test_a_ddos_window_with_no_block_extends_the_run(self):
        self.assertEqual(ipc_receiver.next_unblocked_count(2, 2, 3), 3)

    def test_a_ddos_window_with_a_source_block_ends_the_run(self):
        self.assertEqual(ipc_receiver.next_unblocked_count(2, 2, 1), 0)
        self.assertEqual(ipc_receiver.next_unblocked_count(2, 2, 2), 0)

    def test_a_window_with_no_attributable_source_extends_the_run(self):
        self.assertEqual(ipc_receiver.next_unblocked_count(0, 2, 0), 1)
        self.assertEqual(ipc_receiver.next_unblocked_count(1, 2, 4), 2)

    def test_a_normal_or_flash_crowd_window_ends_the_run(self):
        self.assertEqual(ipc_receiver.next_unblocked_count(5, 0, 0), 0)
        self.assertEqual(ipc_receiver.next_unblocked_count(5, 1, 0), 0)


class VictimLimitDueTests(unittest.TestCase):
    def test_the_limit_waits_for_the_configured_run(self):
        c = cfg()
        c["victim_limit_windows"] = 3
        self.assertFalse(ipc_receiver.victim_limit_due(c, 2))
        self.assertTrue(ipc_receiver.victim_limit_due(c, 3))

    def test_zero_windows_turns_the_limit_off(self):
        c = cfg()
        c["victim_limit_windows"] = 0
        self.assertFalse(ipc_receiver.victim_limit_due(c, 1000))


class AggregateFallbackTests(unittest.TestCase):
    RATES = {"198.51.100.5": 12.0}

    def test_the_fallback_runs_for_an_unattributable_flood_with_no_victim_limit(self):
        self.assertTrue(ipc_receiver.aggregate_fallback_needed("192.0.2.10", set(), self.RATES, {}))

    def test_the_fallback_stands_down_while_a_victim_limit_covers_the_victim(self):
        limits = {"192.0.2.10": {"pps": 500, "remaining_seconds": 90}}
        self.assertFalse(ipc_receiver.aggregate_fallback_needed("192.0.2.10", set(), self.RATES, limits))

    def test_a_limit_on_another_victim_does_not_stop_the_fallback(self):
        limits = {"192.0.2.99": {"pps": 500, "remaining_seconds": 90}}
        self.assertTrue(ipc_receiver.aggregate_fallback_needed("192.0.2.10", set(), self.RATES, limits))

    def test_the_fallback_is_not_needed_when_a_source_was_already_actioned(self):
        self.assertFalse(ipc_receiver.aggregate_fallback_needed("192.0.2.10", {"198.51.100.5"}, self.RATES, {}))


class VictimLimitPpsTests(unittest.TestCase):
    def test_the_cap_follows_the_calm_rate(self):
        c = cfg()
        self.assertEqual(enforcement.victim_limit_pps(c, 400.0), int(c["victim_limit_multiplier"] * 400.0))

    def test_the_floor_holds_for_a_quiet_victim(self):
        c = cfg()
        self.assertEqual(enforcement.victim_limit_pps(c, 5.0), int(c["victim_limit_floor_pps"]))

    def test_the_floor_applies_before_a_calm_rate_exists(self):
        c = cfg()
        self.assertEqual(enforcement.victim_limit_pps(c, None), int(c["victim_limit_floor_pps"]))


class VictimLimitRuleTests(unittest.TestCase):
    def setUp(self):
        enforcement._victim_limits.clear()
        self.calls = []

        def fake_run(argv, **kwargs):
            self.calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

        patcher = mock.patch("enforcement.subprocess.run", side_effect=fake_run)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(enforcement._victim_limits.clear)

    def test_a_limit_installs_one_rule_per_chain_for_the_victim(self):
        self.assertTrue(enforcement.limit_victim("192.0.2.10", 800, 120, now=1000.0))
        inserts = [c for c in self.calls if c[1] == "-I"]
        self.assertEqual([c[2] for c in inserts], ["INPUT", "FORWARD"])
        self.assertTrue(all("192.0.2.10" in c and "800/sec" in c for c in inserts))

    def test_renewing_a_limit_adds_no_second_rule(self):
        enforcement.limit_victim("192.0.2.10", 800, 120, now=1000.0)
        before = len(self.calls)
        enforcement.limit_victim("192.0.2.10", 900, 120, now=1050.0)
        self.assertEqual(len(self.calls), before)
        self.assertEqual(enforcement.active_victim_limits()["192.0.2.10"]["pps"], 800)

    def test_an_expired_limit_is_removed(self):
        enforcement.limit_victim("192.0.2.10", 800, 120, now=1000.0)
        enforcement.release_expired_victim_limits(now=1121.0)
        deletes = [c for c in self.calls if c[1] == "-D"]
        self.assertEqual(len(deletes), 2)
        self.assertEqual(enforcement.active_victim_limits(), {})

    def test_a_limit_that_has_not_expired_stays(self):
        enforcement.limit_victim("192.0.2.10", 800, 120, now=1000.0)
        enforcement.release_expired_victim_limits(now=1100.0)
        self.assertIn("192.0.2.10", enforcement._victim_limits)

    def test_something_that_is_not_an_address_is_refused(self):
        self.assertFalse(enforcement.limit_victim("192.0.2.10; reboot", 800, 120))
        self.assertEqual(self.calls, [])


LISTING = (
    "Chain {chain} (policy ACCEPT 0 packets, 0 bytes)\n"
    "    pkts      bytes target     prot opt in     out     source               destination\n"
    "  {a:>6} {b:>10} DROP       0    --  *      *       0.0.0.0/0            192.0.2.10"
    "           #  flod-victim-limit\n"
    "     900      54000 DROP       0    --  *      *       0.0.0.0/0            192.0.2.99"
    "           #  flod-victim-limit\n"
)


class VictimLimitDroppedTests(unittest.TestCase):
    def setUp(self):
        enforcement._victim_limits.clear()
        self.addCleanup(enforcement._victim_limits.clear)

        def fake_run(argv, **kwargs):
            out = LISTING.format(chain=argv[-1], a=1200, b=72000) if "-nvxL" in argv else ""
            return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

        patcher = mock.patch("enforcement.subprocess.run", side_effect=fake_run)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_drops_are_summed_over_both_chains_for_that_victim_only(self):
        self.assertEqual(enforcement.victim_limit_dropped("192.0.2.10"), 2400)

    def test_releasing_a_limit_logs_how_many_packets_it_dropped(self):
        enforcement.limit_victim("192.0.2.10", 800, 120, now=1000.0)
        with self.assertLogs(level="INFO") as captured:
            enforcement.release_victim_limit("192.0.2.10")
        self.assertIn("released after dropping 2400 packets", "\n".join(captured.output))


if __name__ == "__main__":
    unittest.main()
