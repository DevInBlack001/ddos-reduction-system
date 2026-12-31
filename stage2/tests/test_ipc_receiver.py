"""Tests for ipc_receiver.py's Anomalous capture writer."""

import csv
import os
import socket
import unittest

import _support
from _support import temp_path, unlink

import config
import ipc_receiver
from ipc_receiver import apply_safety_overrides

FEATURES = dict(
    entropy=0.98, ewma_rate=24.5, mean_h=0.97, mean_r=20.1,
    sigma_h=0.09, sigma_r=7.5, proto_ratio=1.0,
    dominant_ip_ratio=0.15, source_port_entropy=0.99,
    ttl_variance=0.0, fingerprint_diversity=0.0,
    timestamp=1787740000.123,
)

CFG = config.DEFAULT_ENFORCEMENT_CONFIG


class ApplySafetyOverridesTests(unittest.TestCase):
    """apply_safety_overrides must never be gated on is_warmup: it takes no
    such argument, by construction, so a caller cannot silently disable it
    the way the pre-fix inline block was accidentally disabled during
    Stage 1's warm-up period."""

    def test_ordinary_traffic_under_the_rate_boundary_stays_normal(self):
        result, _boundary = apply_safety_overrides(
            pred_class=0, ewma_rate=20.0, mean_r=20.0, sigma_r=7.1,
            mean_h=0.98, sigma_h=0.05, dominant_rate=3.0, entropy=0.98,
            dominant_ip_ratio=0.1, k_multiplier=2.0, cfg=CFG,
        )
        self.assertEqual(result, 0)

    def test_an_extreme_single_source_rate_forces_ddos_regardless_of_the_models_own_verdict(self):
        # Mirrors a real warm-up window: raw, unclamped, noisy sigma_r, the
        # exact shape of the data the pre-fix code stopped evaluating.
        result, _boundary = apply_safety_overrides(
            pred_class=0, ewma_rate=5000.0, mean_r=20.0, sigma_r=1.0,
            mean_h=0.5, sigma_h=0.05, dominant_rate=4800.0, entropy=0.9,
            dominant_ip_ratio=0.2, k_multiplier=2.0, cfg=CFG,
        )
        self.assertEqual(result, 2)

    def test_concentrated_traffic_above_the_rate_boundary_forces_ddos_on_entropy_alone(self):
        result, _boundary = apply_safety_overrides(
            pred_class=0, ewma_rate=500.0, mean_r=20.0, sigma_r=7.1,
            mean_h=0.98, sigma_h=0.05, dominant_rate=100.0, entropy=0.1,
            dominant_ip_ratio=0.3, k_multiplier=2.0, cfg=CFG,
        )
        self.assertEqual(result, 2)

    def test_a_diverse_surge_above_the_rate_boundary_is_flash_crowd_not_ddos(self):
        result, _boundary = apply_safety_overrides(
            pred_class=0, ewma_rate=500.0, mean_r=20.0, sigma_r=7.1,
            mean_h=0.98, sigma_h=0.05, dominant_rate=10.0, entropy=0.97,
            dominant_ip_ratio=0.05, k_multiplier=2.0, cfg=CFG,
        )
        self.assertEqual(result, 1)

    def test_the_returned_boundary_matches_tier_2s_own_block_bar_formula(self):
        # ipc_receiver.py's Tier 2 enforcement reuses this exact return
        # value as its per-source block_threshold, rather than
        # recomputing it, specifically so the two can never drift apart.
        # This pins the contract: a caller unpacking only the first value
        # (as a bare `pred_class = apply_safety_overrides(...)` once did)
        # is a regression this test catches, not just a runtime NameError
        # three hundred lines away the next time Tier 2 actually fires.
        mean_r, sigma_r = 20.0, 7.1
        _result, boundary = apply_safety_overrides(
            pred_class=0, ewma_rate=20.0, mean_r=mean_r, sigma_r=sigma_r,
            mean_h=0.98, sigma_h=0.05, dominant_rate=3.0, entropy=0.98,
            dominant_ip_ratio=0.1, k_multiplier=2.0, cfg=CFG,
        )
        expected = max(CFG["block_rate_floor_pps"], mean_r + CFG["block_sigma_multiplier"] * sigma_r)
        self.assertEqual(boundary, expected)

    def test_a_baseline_learned_from_an_attack_cannot_lift_the_block_bar_past_the_ceiling(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5000.0, sigma_r=2000.0)
        self.assertEqual(bar, CFG["block_rate_ceiling_pps"])

    def test_a_quiet_baseline_keeps_the_block_bar_at_the_floor(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5.0, sigma_r=1.0)
        self.assertEqual(bar, CFG["block_rate_floor_pps"])

    def test_the_ceiling_is_a_multiple_of_the_victims_calm_rate(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=50000.0, sigma_r=2000.0, calm_rate=100.0)
        self.assertEqual(bar, CFG["block_rate_ceiling_multiplier"] * 100.0)

    def test_a_small_calm_rate_cannot_pull_the_ceiling_below_the_floor(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=50000.0, sigma_r=2000.0, calm_rate=2.0)
        self.assertEqual(bar, CFG["block_rate_floor_pps"])

    def test_a_victim_without_a_calm_rate_uses_the_fixed_ceiling(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=50000.0, sigma_r=2000.0, calm_rate=None)
        self.assertEqual(bar, CFG["block_rate_ceiling_pps"])

    def test_a_zero_multiplier_turns_the_relative_ceiling_off(self):
        cfg = {**CFG, "block_rate_ceiling_multiplier": 0.0}
        bar = ipc_receiver.block_rate_bar(cfg, mean_r=50000.0, sigma_r=2000.0, calm_rate=100.0)
        self.assertEqual(bar, cfg["block_rate_ceiling_pps"])

    def test_the_bar_rises_by_at_most_the_configured_ratio_per_window(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5000.0, sigma_r=800.0, calm_rate=1000.0,
                                          previous_bar=400.0, flagged=True)
        self.assertAlmostEqual(bar, 400.0 * CFG["block_bar_max_rise_ratio"])

    def test_a_calm_target_follows_the_learned_bar_freely(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5000.0, sigma_r=800.0, calm_rate=1000.0,
                                          previous_bar=400.0, flagged=False)
        self.assertEqual(bar, 13000.0)

    def test_the_default_holds_the_bar_while_flagged(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5000.0, sigma_r=800.0, calm_rate=1000.0,
                                          previous_bar=400.0, flagged=True)
        self.assertEqual(bar, 400.0)

    def test_the_bar_falls_at_once(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=10.0, sigma_r=1.0, calm_rate=1000.0,
                                          previous_bar=9000.0, flagged=True)
        self.assertEqual(bar, CFG["block_rate_floor_pps"])

    def test_a_victim_with_no_previous_bar_gets_the_learned_bar(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=500.0, sigma_r=50.0, calm_rate=1000.0)
        self.assertEqual(bar, 1000.0)

    def test_a_very_large_rise_ratio_switches_the_limit_off(self):
        cfg = {**CFG, "block_bar_max_rise_ratio": 1000.0}
        bar = ipc_receiver.block_rate_bar(cfg, mean_r=5000.0, sigma_r=800.0, calm_rate=1000.0,
                                          previous_bar=400.0, flagged=True)
        self.assertEqual(bar, 13000.0)

    def test_the_rise_limit_never_pulls_the_bar_below_the_floor(self):
        bar = ipc_receiver.block_rate_bar(CFG, mean_r=5000.0, sigma_r=800.0, calm_rate=1000.0,
                                          previous_bar=10.0, flagged=True)
        self.assertEqual(bar, CFG["block_rate_floor_pps"])

    def test_the_first_normal_window_sets_the_calm_rate(self):
        calm = {}
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 40.0, CFG)
        self.assertEqual(calm["192.0.2.10"], 40.0)

    def test_a_normal_window_moves_the_calm_rate_by_the_weight(self):
        calm = {"192.0.2.10": 40.0}
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 50.0, CFG)
        w = CFG["calm_rate_weight"]
        self.assertAlmostEqual(calm["192.0.2.10"], 40.0 * (1 - w) + 50.0 * w)

    def test_a_window_far_above_the_calm_rate_does_not_raise_it(self):
        calm = {"192.0.2.10": 40.0}
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 40.0 * CFG["calm_rate_update_ratio"] + 1.0, CFG)
        self.assertEqual(calm["192.0.2.10"], 40.0)

    def test_an_idle_window_does_not_set_the_calm_rate(self):
        calm = {}
        ipc_receiver.update_calm_rate(calm, "192.0.2.10", 0.0, CFG)
        self.assertNotIn("192.0.2.10", calm)

    def test_the_class2_line_names_the_block_bar(self):
        line = ipc_receiver.class2_window_message(3, 2, "192.0.2.10", True, 1000.0)
        self.assertIn("Per-source block bar 1000.0 pps", line)

    def test_an_existing_ddos_verdict_from_the_model_is_left_untouched(self):
        # pred_class == 2 is excluded from the "in (0, 1)" gate on purpose:
        # an override cannot downgrade a verdict the model already escalated.
        result, _boundary = apply_safety_overrides(
            pred_class=2, ewma_rate=20.0, mean_r=20.0, sigma_r=7.1,
            mean_h=0.98, sigma_h=0.05, dominant_rate=3.0, entropy=0.98,
            dominant_ip_ratio=0.1, k_multiplier=2.0, cfg=CFG,
        )
        self.assertEqual(result, 2)


class WriteAnomalousRowTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path(".csv")
        os.unlink(self.path)  # start from "file does not exist"
        self.original_path = config.ANOMALOUS_CSV_PATH
        config.ANOMALOUS_CSV_PATH = self.path

    def tearDown(self):
        config.ANOMALOUS_CSV_PATH = self.original_path
        unlink(self.path)

    def _rows(self):
        with open(self.path) as handle:
            return list(csv.reader(handle))

    def test_creates_the_file_on_the_first_flagged_window(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        self.assertTrue(os.path.exists(self.path))

    def test_the_first_twelve_columns_match_trainingcsvs_own_order(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        header = self._rows()[0]
        self.assertEqual(header[:12], [
            "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
            "proto_ratio", "dominant_ip_ratio", "source_port_entropy",
            "ttl_variance", "fingerprint_diversity", "timestamp",
        ])

    def test_the_label_is_the_last_column_and_left_blank_for_a_human_to_fill_in(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        rows = self._rows()
        self.assertEqual(rows[0][-1], "label")
        self.assertEqual(rows[1][-1], "")

    def test_context_columns_carry_the_victim_score_and_rf_verdict(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.0421, "Flash Crowd", **FEATURES)
        row = self._rows()[1]
        self.assertEqual(row[12], "192.0.2.10")
        self.assertEqual(row[13], "-0.0421")
        self.assertEqual(row[14], "Flash Crowd")

    def test_the_header_is_written_once_not_on_every_row(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        ipc_receiver._write_anomalous_row("192.0.2.11", -0.06, "Flash Crowd", **FEATURES)
        rows = self._rows()
        self.assertEqual(len(rows), 3)  # header + two data rows
        self.assertNotEqual(rows[1][12], "entropy")

    def test_a_file_in_the_older_column_order_is_reordered_before_the_next_row(self):
        old_header = ipc_receiver.ANOMALOUS_CSV_HEADER[:11] + ["timestamp", "label", "victim_ip", "if_score", "rf_verdict"]
        old_row = ["0.9", "20.0", "0.9", "20.0", "0.1", "7.1", "1.0", "0.1", "0.9", "0.1", "0.1",
                   "1000.0", "2", "192.0.2.9", "-0.1000", "Normal"]
        with open(self.path, "w", newline="") as handle:
            writer = csv.writer(handle)
            writer.writerow(old_header)
            writer.writerow(old_row)
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        rows = self._rows()
        self.assertEqual(rows[0], ipc_receiver.ANOMALOUS_CSV_HEADER)
        self.assertEqual(rows[1][11:], ["1000.0", "192.0.2.9", "-0.1000", "Normal", "2"])
        self.assertEqual(rows[2][12], "192.0.2.10")

    def test_a_zero_traffic_window_is_not_captured(self):
        idle = dict(FEATURES, entropy=0.0, proto_ratio=0.0, dominant_ip_ratio=0.0,
                    source_port_entropy=0.0, ttl_variance=0.0, fingerprint_diversity=0.0)
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **idle)
        self.assertFalse(os.path.exists(self.path))

    def test_a_window_with_any_traffic_signal_is_still_captured(self):
        quiet = dict(FEATURES, entropy=0.0, proto_ratio=0.0, dominant_ip_ratio=0.0,
                     source_port_entropy=0.0, ttl_variance=0.0, fingerprint_diversity=0.0)
        quiet["proto_ratio"] = 1.0
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **quiet)
        self.assertTrue(os.path.exists(self.path))

    def test_a_second_flagged_window_appends_rather_than_overwriting(self):
        ipc_receiver._write_anomalous_row("192.0.2.10", -0.05, "Normal", **FEATURES)
        ipc_receiver._write_anomalous_row("192.0.2.11", -0.06, "Flash Crowd", **FEATURES)
        rows = self._rows()
        self.assertEqual(rows[1][12], "192.0.2.10")
        self.assertEqual(rows[2][12], "192.0.2.11")


class WritePretrainingRowTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path(".csv")
        os.unlink(self.path)  # start from "file does not exist"
        self.original_path = config.PRETRAINING_CSV_PATH
        config.PRETRAINING_CSV_PATH = self.path

    def tearDown(self):
        config.PRETRAINING_CSV_PATH = self.original_path
        unlink(self.path)

    def _rows(self):
        with open(self.path) as handle:
            return list(csv.reader(handle))

    def test_creates_the_file_on_the_first_cold_start_window(self):
        ipc_receiver._write_pretraining_row(**FEATURES)
        self.assertTrue(os.path.exists(self.path))

    def test_the_thirteen_columns_match_trainingcsvs_own_order(self):
        ipc_receiver._write_pretraining_row(**FEATURES)
        header = self._rows()[0]
        self.assertEqual(header, [
            "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
            "proto_ratio", "dominant_ip_ratio", "source_port_entropy",
            "ttl_variance", "fingerprint_diversity", "timestamp", "label",
        ])

    def test_the_label_column_is_left_blank(self):
        ipc_receiver._write_pretraining_row(**FEATURES)
        row = self._rows()[1]
        self.assertEqual(row[12], "")

    def test_a_second_cold_start_window_appends_rather_than_overwriting(self):
        ipc_receiver._write_pretraining_row(**FEATURES)
        ipc_receiver._write_pretraining_row(**FEATURES)
        rows = self._rows()
        self.assertEqual(len(rows), 3)  # header + two data rows


class WriteDdosCaptureRowTests(unittest.TestCase):
    def setUp(self):
        self.path = temp_path(".csv")
        os.unlink(self.path)  # start from "file does not exist"
        self.original_path = config.DDOS_CAPTURE_CSV_PATH
        config.DDOS_CAPTURE_CSV_PATH = self.path

    def tearDown(self):
        config.DDOS_CAPTURE_CSV_PATH = self.original_path
        unlink(self.path)

    def _rows(self):
        with open(self.path) as handle:
            return list(csv.reader(handle))

    def test_creates_the_file_on_the_first_confident_ddos_window(self):
        ipc_receiver._write_ddos_capture_row(**FEATURES)
        self.assertTrue(os.path.exists(self.path))

    def test_the_thirteen_columns_match_trainingcsvs_own_order(self):
        ipc_receiver._write_ddos_capture_row(**FEATURES)
        header = self._rows()[0]
        self.assertEqual(header, [
            "entropy", "ewma_rate", "mean_h", "mean_r", "sigma_h", "sigma_r",
            "proto_ratio", "dominant_ip_ratio", "source_port_entropy",
            "ttl_variance", "fingerprint_diversity", "timestamp", "label",
        ])

    def test_the_label_column_is_left_blank(self):
        ipc_receiver._write_ddos_capture_row(**FEATURES)
        row = self._rows()[1]
        self.assertEqual(row[12], "")

    def test_a_second_confident_ddos_window_appends_rather_than_overwriting(self):
        ipc_receiver._write_ddos_capture_row(**FEATURES)
        ipc_receiver._write_ddos_capture_row(**FEATURES)
        rows = self._rows()
        self.assertEqual(len(rows), 3)  # header + two data rows


class ShouldCapturePretrainingRowTests(unittest.TestCase):
    def test_true_when_no_random_forest_model_is_loaded_and_not_warming_up(self):
        self.assertTrue(ipc_receiver._should_capture_pretraining_row(clf=None, is_warmup=False))

    def test_false_during_warmup_even_with_no_model(self):
        self.assertFalse(ipc_receiver._should_capture_pretraining_row(clf=None, is_warmup=True))

    def test_false_once_a_random_forest_model_is_loaded(self):
        self.assertFalse(ipc_receiver._should_capture_pretraining_row(clf=object(), is_warmup=False))


class SharedCsvAppendHelperTests(unittest.TestCase):
    """The refactor must not change _write_anomalous_row's own behaviour;
    WriteAnomalousRowTests above already pins its output format, this
    class only pins that all three writers now share one low-level append,
    including the DDoS capture point added to close confidence gated
    automatic labeling's DDoS gap, so a fourth capture point still would
    not need its own copy of it."""

    def test_write_anomalous_row_and_write_pretraining_row_share_the_append_helper(self):
        self.assertIs(ipc_receiver._write_anomalous_row.__globals__["_append_csv_row"],
                       ipc_receiver._write_pretraining_row.__globals__["_append_csv_row"])

    def test_write_ddos_capture_row_shares_the_same_append_helper_too(self):
        self.assertIs(ipc_receiver._write_ddos_capture_row.__globals__["_append_csv_row"],
                       ipc_receiver._write_pretraining_row.__globals__["_append_csv_row"])


class PeerUidTests(unittest.TestCase):
    """The IPC socket's defence in depth against a connection from an
    unexpected local account: SO_PEERCRED reports the real, kernel
    verified UID of whoever is on the other end of the socket, not
    something a connecting process can spoof by claiming to be someone
    else."""

    def test_reports_this_processes_own_uid_over_a_real_socket_pair(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.assertEqual(ipc_receiver._peer_uid(a), os.getuid())
            self.assertEqual(ipc_receiver._peer_uid(b), os.getuid())
        finally:
            a.close()
            b.close()

    def test_returns_none_on_a_closed_socket_rather_than_raising(self):
        a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        a.close()
        b.close()
        self.assertIsNone(ipc_receiver._peer_uid(a))


class AppendCsvRowSizeConstraintTests(unittest.TestCase):
    """_append_csv_row enforces PRETRAINING_MAX_BYTES: appends are skipped
    once the file reaches the cap, preventing unbounded growth of cold-start
    capture files."""

    def setUp(self):
        self.path = temp_path(".csv")
        os.unlink(self.path)
        self.original_max_bytes = config.PRETRAINING_MAX_BYTES
        # Use a tiny limit so we can hit it without creating megabyte files
        config.PRETRAINING_MAX_BYTES = 100

    def tearDown(self):
        config.PRETRAINING_MAX_BYTES = self.original_max_bytes
        unlink(self.path)

    def test_skips_append_when_file_is_at_the_size_cap(self):
        # Write a file that exactly matches the cap
        with open(self.path, "w") as f:
            f.write("x" * config.PRETRAINING_MAX_BYTES)

        row_count_before = os.path.getsize(self.path)
        ipc_receiver._append_csv_row(self.path, ipc_receiver.PRETRAINING_CSV_HEADER, ["field1", "field2"])
        row_count_after = os.path.getsize(self.path)

        # File size should not have changed
        self.assertEqual(row_count_before, row_count_after)

    def test_skips_append_when_file_exceeds_the_size_cap(self):
        # Write a file larger than the cap
        with open(self.path, "w") as f:
            f.write("x" * (config.PRETRAINING_MAX_BYTES + 50))

        row_count_before = os.path.getsize(self.path)
        ipc_receiver._append_csv_row(self.path, ipc_receiver.PRETRAINING_CSV_HEADER, ["field1", "field2"])
        row_count_after = os.path.getsize(self.path)

        # File size should not have changed
        self.assertEqual(row_count_before, row_count_after)

    def test_appends_normally_when_file_is_under_the_size_cap(self):
        # Write a small file
        with open(self.path, "w") as f:
            f.write("x" * 50)

        ipc_receiver._append_csv_row(self.path, ipc_receiver.PRETRAINING_CSV_HEADER, ["field1", "field2"])

        # File should have grown
        self.assertGreater(os.path.getsize(self.path), 50)


class LatencyLoggingTests(unittest.TestCase):
    def setUp(self):
        self._interval = config.LATENCY_LOG_INTERVAL_SECS
        self._last = ipc_receiver._latency_log_state["last"]
        ipc_receiver.latency_stats = ipc_receiver.LatencyStats()
        config.LATENCY_LOG_INTERVAL_SECS = 30.0
        ipc_receiver._latency_log_state["last"] = 1000.0

    def tearDown(self):
        config.LATENCY_LOG_INTERVAL_SECS = self._interval
        ipc_receiver._latency_log_state["last"] = self._last

    def test_a_timed_enforcement_call_returns_the_actions_result(self):
        result = ipc_receiver._timed_enforcement(1.0, lambda a, b=0: a + b, 2, b=3)
        self.assertEqual(result, 5)

    def test_a_timed_enforcement_call_records_both_latency_kinds(self):
        ipc_receiver._timed_enforcement(1.0, lambda: None)
        line = ipc_receiver.latency_stats.summary_line(30)
        self.assertIn("enforcement_n=1", line)
        self.assertIn("window_to_rule_n=1", line)

    def test_no_summary_is_logged_before_the_interval_has_passed(self):
        ipc_receiver.latency_stats.record("inference", 1.0)
        with self.assertNoLogs(level="INFO"):
            ipc_receiver._log_latency_if_due(now=1010.0)

    def test_a_summary_is_logged_once_the_interval_has_passed(self):
        ipc_receiver.latency_stats.record("inference", 1.0)
        with self.assertLogs(level="INFO") as captured:
            ipc_receiver._log_latency_if_due(now=1031.0)
        self.assertIn("Latency: summary", captured.output[0])

    def test_an_interval_with_no_windows_logs_nothing(self):
        with self.assertNoLogs(level="INFO"):
            ipc_receiver._log_latency_if_due(now=1031.0)

    def test_an_interval_of_zero_turns_the_summary_off(self):
        config.LATENCY_LOG_INTERVAL_SECS = 0.0
        ipc_receiver.latency_stats.record("inference", 1.0)
        with self.assertNoLogs(level="INFO"):
            ipc_receiver._log_latency_if_due(now=5000.0)


class LoadVictimFlowRatesTests(unittest.TestCase):
    """The flow snapshot covers every protected host and is rewritten about
    every 10 seconds, so enforcement must keep only flows to the window's
    victim and ignore a snapshot that is no longer current."""

    def setUp(self):
        self.path = temp_path(".json")
        self.old_path = config.FLOWS_PATH
        config.FLOWS_PATH = self.path
        self.now = 1_000_000.0

    def tearDown(self):
        config.FLOWS_PATH = self.old_path
        unlink(self.path)

    def _write(self, flows, timestamp):
        import json
        with open(self.path, "w") as f:
            json.dump({"timestamp": timestamp, "active_ips": flows}, f)

    def test_only_flows_to_the_victim_are_counted(self):
        self._write([
            {"ip": "198.51.100.7", "dst": "192.0.2.10", "port": 80, "proto": "TCP", "rate": 30.0},
            {"ip": "198.51.100.8", "dst": "192.0.2.11", "port": 80, "proto": "TCP", "rate": 90.0},
        ], self.now - 2)
        rates = ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now)
        self.assertEqual(rates, {"198.51.100.7": 30.0})

    def test_a_source_with_several_flows_to_the_victim_is_summed(self):
        self._write([
            {"ip": "198.51.100.7", "dst": "192.0.2.10", "port": 80, "proto": "TCP", "rate": 30.0},
            {"ip": "198.51.100.7", "dst": "192.0.2.10", "port": 443, "proto": "TCP", "rate": 12.5},
        ], self.now - 2)
        rates = ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now)
        self.assertEqual(rates, {"198.51.100.7": 42.5})

    def test_a_snapshot_older_than_the_limit_is_ignored(self):
        self._write([
            {"ip": "198.51.100.7", "dst": "192.0.2.10", "port": 80, "proto": "TCP", "rate": 30.0},
        ], self.now - config.FLOWS_MAX_AGE_SECS - 1)
        self.assertEqual(ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now), {})

    def test_a_snapshot_without_a_timestamp_is_ignored(self):
        import json
        with open(self.path, "w") as f:
            json.dump({"active_ips": [
                {"ip": "198.51.100.7", "dst": "192.0.2.10", "port": 80, "proto": "TCP", "rate": 30.0},
            ]}, f)
        self.assertEqual(ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now), {})

    def test_a_missing_or_unreadable_file_gives_no_flows(self):
        unlink(self.path)
        self.assertEqual(ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now), {})
        with open(self.path, "w") as f:
            f.write("not json")
        self.assertEqual(ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now), {})

    def test_placeholder_sources_are_left_out(self):
        self._write([
            {"ip": "0.0.0.0", "dst": "192.0.2.10", "port": 80, "proto": "TCP", "rate": 30.0},
        ], self.now - 2)
        self.assertEqual(ipc_receiver._load_victim_flow_rates("192.0.2.10", now=self.now), {})


class PrivateSocketTests(unittest.TestCase):
    """The socket must never exist with a wider mode than its final one."""

    def test_the_socket_is_private_from_the_moment_it_exists(self):
        import stat
        import tempfile
        old_umask = os.umask(0o000)
        try:
            with tempfile.TemporaryDirectory() as d:
                path = os.path.join(d, "s.sock")
                server = ipc_receiver._bind_private_socket(path, None)
                try:
                    mode = stat.S_IMODE(os.stat(path).st_mode)
                    self.assertEqual(mode, 0o600)
                finally:
                    server.close()
        finally:
            os.umask(old_umask)

    def test_the_process_umask_is_restored_after_binding(self):
        import tempfile
        old_umask = os.umask(0o022)
        try:
            with tempfile.TemporaryDirectory() as d:
                ipc_receiver._bind_private_socket(os.path.join(d, "s.sock"), None).close()
            self.assertEqual(os.umask(0o022), 0o022)
        finally:
            os.umask(old_umask)

    def test_a_group_gets_read_and_write_once_ownership_is_set(self):
        import stat
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "s.sock")
            server = ipc_receiver._bind_private_socket(path, os.getgid())
            try:
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o660)
            finally:
                server.close()


class WindowSanityTests(unittest.TestCase):
    """A window with a non finite or absurd value is dropped, not processed."""

    def _vector(self):
        return [0.5] * 23

    def test_an_ordinary_window_is_accepted(self):
        self.assertTrue(ipc_receiver.window_is_sane(self._vector()))

    def test_a_nan_anywhere_rejects_the_window(self):
        for index in (0, 5, 22):
            values = self._vector()
            values[index] = float("nan")
            self.assertFalse(ipc_receiver.window_is_sane(values), index)

    def test_an_infinity_rejects_the_window(self):
        values = self._vector()
        values[1] = float("inf")
        self.assertFalse(ipc_receiver.window_is_sane(values))

    def test_a_huge_finite_value_rejects_the_window(self):
        values = self._vector()
        values[1] = 1e300
        self.assertFalse(ipc_receiver.window_is_sane(values))

    def test_a_negative_egress_sentinel_is_still_accepted(self):
        values = self._vector()
        values[17] = -1.0
        values[18] = -1.0
        self.assertTrue(ipc_receiver.window_is_sane(values))




class Class2WindowMessageTests(unittest.TestCase):
    def test_a_window_held_by_hysteresis_says_so(self):
        line = ipc_receiver.class2_window_message(1, 3, "192.0.2.10", False)
        self.assertIn("Class-2 window 1/3 for victim 192.0.2.10", line)
        self.assertIn("held pending hysteresis", line)

    def test_a_window_with_blocks_enabled_is_still_logged_as_a_verdict(self):
        line = ipc_receiver.class2_window_message(7, 3, "192.0.2.10", True)
        self.assertIn("Class-2 window 7/3 for victim 192.0.2.10", line)
        self.assertIn("block actions enabled", line)

    def test_the_line_names_where_the_verdict_came_from_when_it_is_given(self):
        line = ipc_receiver.class2_window_message(2, 3, "192.0.2.10", True, 300.0, "model")
        self.assertIn("Verdict from the model.", line)

    def test_a_model_verdict_of_ddos_is_attributed_to_the_model(self):
        self.assertEqual(ipc_receiver.verdict_origin(2, 2, 10.0, 300.0), "model")

    def test_a_flash_crowd_raised_by_a_fast_dominant_source_names_that_rule(self):
        self.assertEqual(ipc_receiver.verdict_origin(1, 2, 400.0, 300.0), "dominant source rate rule")

    def test_a_flash_crowd_raised_without_a_fast_source_names_the_entropy_rule(self):
        self.assertEqual(ipc_receiver.verdict_origin(0, 2, 20.0, 300.0), "entropy or dominance rule")

    def test_a_window_that_is_not_ddos_has_no_verdict_origin(self):
        self.assertIsNone(ipc_receiver.verdict_origin(1, 1, 400.0, 300.0))


class WindowErrorTests(unittest.TestCase):
    def test_an_error_after_a_full_frame_keeps_the_connection(self):
        self.assertTrue(ipc_receiver.error_keeps_connection(True, object()))

    def test_an_error_while_reading_a_frame_closes_the_connection(self):
        self.assertFalse(ipc_receiver.error_keeps_connection(False, object()))

    def test_an_error_with_no_connection_has_nothing_to_keep(self):
        self.assertFalse(ipc_receiver.error_keeps_connection(True, None))


class FrameHeaderTests(unittest.TestCase):
    def header(self, magic=b"FLOD", version=4, length=272):
        import struct
        return struct.pack(config.FRAME_HEADER_FORMAT, magic, version, length)

    def test_a_correct_header_has_no_problem(self):
        self.assertIsNone(ipc_receiver.frame_header_problem(self.header()))

    def test_a_wrong_marker_is_named(self):
        problem = ipc_receiver.frame_header_problem(self.header(magic=b"NOPE"))
        self.assertIn("FLOD marker", problem)

    def test_a_different_version_names_both_versions(self):
        problem = ipc_receiver.frame_header_problem(self.header(version=99))
        self.assertIn("99", problem)
        self.assertIn(str(config.WIRE_VERSION), problem)

    def test_a_wrong_length_is_named(self):
        problem = ipc_receiver.frame_header_problem(self.header(length=100))
        self.assertIn("100", problem)

    def test_the_header_is_eight_bytes_and_the_payload_unchanged(self):
        self.assertEqual(config.FRAME_HEADER_SIZE, 8)
        self.assertEqual(config.PAYLOAD_SIZE, 272)

    def test_reading_exactly_waits_for_split_chunks(self):
        class Chunky:
            def __init__(self, parts):
                self.parts = list(parts)

            def recv(self, n):
                return self.parts.pop(0) if self.parts else b""

        self.assertEqual(ipc_receiver.read_exact(Chunky([b"ab", b"cd"]), 4), b"abcd")

    def test_reading_exactly_returns_none_when_the_peer_closes_early(self):
        class Short:
            def __init__(self):
                self.sent = False

            def recv(self, n):
                if self.sent:
                    return b""
                self.sent = True
                return b"ab"

        self.assertIsNone(ipc_receiver.read_exact(Short(), 4))


class FlowStateWireTests(unittest.TestCase):
    def frame(self, values):
        import struct
        return struct.pack(config.FEATURE_VECTOR_FORMAT, *values, b"\0" * 16, b"\0" * 16)

    def test_the_payload_is_272_bytes_with_thirty_numbers_before_the_addresses(self):
        import struct
        self.assertEqual(config.PAYLOAD_SIZE, 272)
        self.assertEqual(config.FEATURE_VECTOR_FORMAT, "<30d16s16s")
        self.assertEqual(config.WIRE_VERSION, 4)
        self.assertEqual(struct.calcsize("<30d"), 240)

    def test_the_flow_state_fields_come_after_loss_ratio_in_wire_order(self):
        import struct
        values = [float(i) for i in range(30)]
        values[23] = 0.07
        values[24:30] = [0.3, 0.02, 812.0, 0.48, 0.85, 0.12]
        unpacked = struct.unpack(config.FEATURE_VECTOR_FORMAT, self.frame(values))
        self.assertEqual(unpacked[23], 0.07)
        self.assertEqual(ipc_receiver.flow_state_fields(unpacked),
                         (0.3, 0.02, 812.0, 0.48, 0.85, 0.12))

    def test_both_addresses_are_read_from_after_the_thirty_numbers(self):
        import struct
        import ipaddress
        dominant = ipaddress.IPv4Address("198.51.100.7").packed
        victim = ipaddress.IPv4Address("192.0.2.10").packed
        frame = struct.pack(config.FEATURE_VECTOR_FORMAT, *([0.25] * 30),
                            b"\0" * 10 + b"\xff\xff" + dominant, b"\0" * 10 + b"\xff\xff" + victim)
        unpacked = struct.unpack(config.FEATURE_VECTOR_FORMAT, frame)
        self.assertEqual(ipc_receiver.window_addresses(unpacked), ("198.51.100.7", "192.0.2.10"))

    def test_out_of_range_shares_are_held_to_zero_and_one(self):
        unpacked = [0.0] * 24 + [1.5, -0.2, -3.0, 2.0, -1.0, 9.0]
        self.assertEqual(ipc_receiver.flow_state_fields(unpacked),
                         (1.0, 0.0, 0.0, 1.0, 0.0, 1.0))

    def test_a_window_with_a_non_finite_flow_value_is_dropped(self):
        values = [0.5] * 30
        values[26] = float("nan")
        self.assertFalse(ipc_receiver.window_is_sane(values))
        self.assertTrue(ipc_receiver.window_is_sane([0.5] * 30))

    def test_the_stage_2_capture_files_keep_their_thirteen_base_columns(self):
        self.assertEqual(len(ipc_receiver.PRETRAINING_CSV_HEADER), 13)
        self.assertEqual(ipc_receiver.DDOS_CAPTURE_CSV_HEADER[-1], "label")


class ModelInputFrameTests(unittest.TestCase):
    VALUES = {"a": 1.0, "b": 2.0, "c": 3.0}

    class Fitted:
        feature_names_in_ = ["c", "a"]

    def test_a_model_gets_the_columns_it_was_trained_on_in_its_order(self):
        frame = ipc_receiver.model_input_frame(self.Fitted(), self.VALUES, ["a", "b"])
        self.assertEqual(list(frame.columns), ["c", "a"])
        self.assertEqual(frame.iloc[0].tolist(), [3.0, 1.0])

    def test_a_model_without_recorded_columns_gets_the_defaults(self):
        frame = ipc_receiver.model_input_frame(object(), self.VALUES, ["a", "b"])
        self.assertEqual(list(frame.columns), ["a", "b"])

    def test_a_model_needing_an_unavailable_column_gets_no_frame(self):
        class Wants:
            feature_names_in_ = ["a", "z"]
        self.assertIsNone(ipc_receiver.model_input_frame(Wants(), self.VALUES, ["a"]))


if __name__ == "__main__":
    unittest.main()
