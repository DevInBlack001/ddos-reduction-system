"""Tests for report_data.py, the PDF incident report's data aggregation."""

import time
import unittest

import _support
from _support import RecordingRun, make_logs_db, reset_db_module, unlink

import config
import db
import enforcement
import report_data
import state


class BucketSecondsTests(unittest.TestCase):
    def test_uses_one_minute_buckets_for_a_short_window(self):
        self.assertEqual(report_data._pick_bucket_seconds(1.0), 60)

    def test_widens_the_bucket_for_a_much_longer_window(self):
        self.assertGreater(report_data._pick_bucket_seconds(168.0), 60)

    def test_never_returns_more_than_the_configured_ceiling(self):
        self.assertLessEqual(report_data._pick_bucket_seconds(168.0), report_data.BUCKET_STEPS_SECONDS[-1])


class EntropyThresholdTests(unittest.TestCase):
    def test_the_floor_never_goes_below_zero_when_sigma_is_wide(self):
        self.assertEqual(report_data._entropy_threshold(0.55, 0.3263, 3.5), 0.0)

    def test_the_floor_is_the_mean_minus_k_sigma_when_that_is_positive(self):
        self.assertAlmostEqual(report_data._entropy_threshold(0.95, 0.05, 2.0), 0.85)


class NiceCeilingTests(unittest.TestCase):
    def test_rounds_a_value_up_rather_than_down(self):
        self.assertGreaterEqual(report_data._nice_ceiling(437), 437)

    def test_a_value_already_at_a_clean_number_stays_there(self):
        self.assertEqual(report_data._nice_ceiling(200), 200)

    def test_zero_still_returns_a_positive_axis_maximum(self):
        self.assertGreater(report_data._nice_ceiling(0), 0)


class BuildContextTests(unittest.TestCase):
    """Exercises build_context() against a real, throwaway schema-backed
    database, the same way db.py's own tests do, since the aggregation
    logic is one SQL query away from db.log_incident's own writes."""

    def setUp(self):
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()

        self._metrics = dict(state.last_metrics)
        state.last_metrics.update({
            "mean_r": 5.0, "sigma_r": 2.0, "mean_h": 0.9, "sigma_h": 0.05, "k_multiplier": 2.0,
        })

        self._real_run = enforcement.subprocess.run
        enforcement.subprocess.run = RecordingRun(returncode=1)

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        state.last_metrics.clear()
        state.last_metrics.update(self._metrics)
        enforcement.subprocess.run = self._real_run
        unlink(self.path)

    def test_an_empty_window_has_no_columns(self):
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["cols"], [])

    def test_counts_every_record_logged_in_the_window(self):
        now = time.time()
        db.log_incident(now - 120, "198.51.100.9", "Normal", victim_ip="192.0.2.3")
        db.log_incident(now - 60, "198.51.100.10", "Blocked", victim_ip="192.0.2.3")
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["total_records"], "2")

    def test_released_events_are_not_counted_as_traffic(self):
        db.log_incident(time.time() - 60, "198.51.100.9", "Released", victim_ip="192.0.2.3")
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["total_records"], "0")

    def test_flags_the_unattributed_source_placeholder(self):
        now = time.time()
        for _ in range(3):
            db.log_incident(now - 60, "0.0.0.0", "Blocked", victim_ip="192.0.2.3")
        ctx = report_data.build_context(1.0)
        self.assertTrue(ctx["unattributed_source"])
        self.assertEqual(ctx["unattributed_source"]["ip"], "0.0.0.0")

    def test_a_named_source_is_not_flagged_as_unattributed(self):
        db.log_incident(time.time() - 60, "198.51.100.9", "Normal", victim_ip="192.0.2.3")
        ctx = report_data.build_context(1.0)
        self.assertIsNone(ctx["unattributed_source"])

    def test_a_bar_with_no_learned_baseline_yet_is_not_painted_as_anomalous(self):
        # sigma_r/mean_r are both 0.0 until a baseline has been learned, so
        # the threshold is 0: there is nothing yet to call anomalous.
        state.last_metrics.update({"mean_r": 0.0, "sigma_r": 0.0})
        db.log_incident(time.time() - 60, "198.51.100.9", "Normal", victim_ip="192.0.2.3", src_rate=50.0)
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["cols"][-1]["rate_color"], report_data.COLORS["Normal"])

    def test_a_short_severe_phase_is_kept_over_a_longer_quiet_one(self):
        # Eight quiet minutes, then one minute of a hard block: the block
        # matters more to a reader than the seven-minute head start it
        # loses on raw duration, so phase selection must not just pick the
        # longest runs.
        base = time.time() - 9 * 60
        for minute in range(8):
            db.log_incident(base + minute * 60, "198.51.100.9", "Normal", victim_ip="192.0.2.3")
        db.log_incident(base + 8 * 60, "198.51.100.20", "Blocked", victim_ip="192.0.2.3", src_rate=999.0)

        ctx = report_data.build_context(1.0)
        titles = [p["title"] for p in ctx["phases"]]
        self.assertIn("Blocked", titles)

    def test_an_empty_window_has_no_source_detail_or_timeline(self):
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["source_detail"], [])
        self.assertEqual(ctx["timeline"], [])

    def test_source_detail_carries_first_and_last_seen_and_peak_rate(self):
        now = time.time()
        db.log_incident(now - 120, "198.51.100.9", "Normal", victim_ip="192.0.2.3", src_rate=40.0)
        db.log_incident(now - 60, "198.51.100.9", "Blocked", victim_ip="192.0.2.3", src_rate=900.0)
        ctx = report_data.build_context(1.0)
        self.assertEqual(len(ctx["source_detail"]), 1)
        row = ctx["source_detail"][0]
        self.assertEqual(row["ip"], "198.51.100.9")
        self.assertEqual(row["n"], "2")
        self.assertEqual(row["peak_rate"], "900.0")

    def test_source_detail_reflects_current_block_status(self):
        # get_blocked_ips() shells out to read the real ipset, which the
        # RecordingRun stub does not actually maintain, so the "currently
        # blocked" list is mocked directly here rather than driven through
        # a real block_ip() call, the same way the block/ratelimit lists
        # themselves are unit-testable independent of enforcement.py.
        real_get_blocked = enforcement.get_blocked_ips
        enforcement.get_blocked_ips = lambda: [{"ip": "198.51.100.9", "remaining_seconds": 600}]
        try:
            db.log_incident(time.time() - 60, "198.51.100.9", "Blocked", victim_ip="192.0.2.3", src_rate=900.0)
            ctx = report_data.build_context(1.0)
            self.assertEqual(ctx["source_detail"][0]["status"], "Blocked")
        finally:
            enforcement.get_blocked_ips = real_get_blocked

    def test_source_detail_status_is_none_when_never_actioned(self):
        db.log_incident(time.time() - 60, "198.51.100.9", "Normal", victim_ip="192.0.2.3", src_rate=40.0)
        ctx = report_data.build_context(1.0)
        self.assertEqual(ctx["source_detail"][0]["status"], "None")

    def test_timeline_includes_a_playbook_event_inside_the_window(self):
        now = time.time()
        playbook_id = db.create_playbook(
            "test playbook", "host", "192.0.2.3", True,
            '{"triggers":[{"type":"tier_reached","min_tier":1}],"stages":[{"type":"notify"}]}',
            now,
        )
        run_id = db.start_playbook_run(playbook_id, "192.0.2.3", "198.51.100.9", "tier=1", now - 30)
        db.record_playbook_event(run_id, 0, "notify", "198.51.100.9", "notified (all)", now - 20)

        ctx = report_data.build_context(1.0)
        self.assertEqual(len(ctx["timeline"]), 1)
        entry = ctx["timeline"][0]
        self.assertEqual(entry["stage_type"], "notify")
        self.assertEqual(entry["target_host"], "192.0.2.3")
        self.assertEqual(entry["playbook_name"], "test playbook")

    def test_timeline_excludes_an_event_outside_the_window(self):
        now = time.time()
        playbook_id = db.create_playbook(
            "old playbook", "host", "192.0.2.3", True,
            '{"triggers":[{"type":"tier_reached","min_tier":1}],"stages":[{"type":"notify"}]}',
            now,
        )
        run_id = db.start_playbook_run(playbook_id, "192.0.2.3", "198.51.100.9", "tier=1", now - 7200)
        db.record_playbook_event(run_id, 0, "notify", "198.51.100.9", "notified (all)", now - 7200)

        ctx = report_data.build_context(1.0)  # a 1 hour window
        self.assertEqual(ctx["timeline"], [])


class InterfaceRowsTests(unittest.TestCase):
    def setUp(self):
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()
        self.now = time.time()

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        unlink(self.path)

    def _tick(self, offset, readings):
        db.log_system_sample(self.now - offset, {}, [
            {"name": n, "direction": d, "rate": r, "packets": p, "loss": loss}
            for n, d, r, p, loss in readings])

    def test_each_interface_is_summarised_over_every_sample_in_the_window(self):
        self._tick(30, [("enp2s0", "ingress", 20.0, 1000, None), ("enp8s0", "ingress", 10.0, 500, None)])
        self._tick(20, [("enp2s0", "ingress", 40.0, 1400, None), ("enp8s0", "ingress", 10.0, 600, None)])
        rows, merged = report_data._interface_rows(self.now - 60, self.now)
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(by_name["enp2s0"]["avg_rate"], "30.0")
        self.assertEqual(by_name["enp2s0"]["peak_rate"], "40.0")
        self.assertEqual(by_name["enp2s0"]["share"], "75%")
        self.assertEqual(by_name["enp2s0"]["packets"], "400")
        self.assertEqual(by_name["enp2s0"]["avg_loss"], "Not measured")
        self.assertEqual(merged[0]["avg_rate"], "40.0")
        self.assertEqual(merged[0]["peak_rate"], "50.0")
        self.assertEqual(merged[0]["interfaces"], 2)

    def test_a_sample_outside_the_window_is_left_out(self):
        self._tick(99999, [("enp2s0", "ingress", 500.0, 1, None)])
        self._tick(10, [("enp2s0", "ingress", 5.0, 2, None)])
        rows, _ = report_data._interface_rows(self.now - 60, self.now)
        self.assertEqual(rows[0]["peak_rate"], "5.0")

    def test_a_sensor_restart_counts_the_new_packets_from_zero(self):
        self._tick(30, [("enp2s0", "ingress", 1.0, 5000, None)])
        self._tick(20, [("enp2s0", "ingress", 1.0, 5100, None)])
        self._tick(10, [("enp2s0", "ingress", 1.0, 40, None)])
        rows, _ = report_data._interface_rows(self.now - 60, self.now)
        self.assertEqual(rows[0]["packets"], "140")

    def test_merged_loss_uses_the_capture_loss_for_ingress_and_the_interfaces_for_egress(self):
        self._tick(10, [("enp2s0", "ingress", 10.0, 1, None),
                        ("enp3s0", "egress", 30.0, 1, 0.10), ("enp9s0", "egress", 10.0, 1, 0.50)])
        _, merged = report_data._interface_rows(self.now - 60, self.now, (0.02, 0.04))
        by_side = {m["side"]: m for m in merged}
        self.assertEqual(by_side["Ingress"]["avg_loss"], "2.00%")
        self.assertEqual(by_side["Ingress"]["peak_loss"], "4.00%")
        self.assertEqual(by_side["Egress"]["avg_loss"], "20.00%")

    def test_merged_loss_is_not_measured_when_an_interface_has_no_figure(self):
        self._tick(10, [("enp3s0", "egress", 30.0, 1, None), ("enp9s0", "egress", 10.0, 1, 0.5)])
        _, merged = report_data._interface_rows(self.now - 60, self.now)
        self.assertEqual(merged[0]["avg_loss"], "Not measured")

    def test_a_window_without_samples_gives_no_rows(self):
        self.assertEqual(report_data._interface_rows(self.now - 60, self.now), ([], []))

    def test_interfaces_are_listed_in_natural_order(self):
        self._tick(10, [("enp10s0", "egress", 1.0, 1, None), ("enp2s0", "egress", 1.0, 1, None),
                        ("enp9s0", "egress", 1.0, 1, None)])
        rows, _ = report_data._interface_rows(self.now - 60, self.now)
        self.assertEqual([r["name"] for r in rows], ["enp2s0", "enp9s0", "enp10s0"])


if __name__ == "__main__":
    unittest.main()
