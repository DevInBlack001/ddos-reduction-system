"""Tests for interface_readings.py: the sensor's per interface reports."""

import struct
import unittest

import _support  # noqa: F401

import config
import state
import interface_readings


def record(name, direction, packets, rate, loss, flags=0, mean=0.0, boundary=0.0):
    return struct.pack(config.READINGS_RECORD_FORMAT, name.encode(), direction, flags, packets, rate, loss, mean, boundary)


def header(length, version=None, magic=None):
    return struct.pack(
        config.FRAME_HEADER_FORMAT,
        magic or config.READINGS_MAGIC,
        config.READINGS_VERSION if version is None else version,
        length,
    )


class ParseReportTests(unittest.TestCase):
    def test_a_record_is_sixty_four_bytes(self):
        self.assertEqual(config.READINGS_RECORD_SIZE, 64)

    def test_the_flag_bits_and_baseline_rates_are_read_from_a_record(self):
        reading = interface_readings.parse_report(record("enp2s0", 0, 5, 900.0, 0.0, flags=3, mean=100.0, boundary=400.0))[0]
        self.assertTrue(reading["unusual"])
        self.assertTrue(reading["baseline_ready"])
        self.assertEqual((reading["baseline_mean"], reading["baseline_boundary"]), (100.0, 400.0))

    def test_a_record_with_no_flags_is_neither_unusual_nor_ready(self):
        reading = interface_readings.parse_report(record("enp2s0", 0, 5, 1.0, 0.0))[0]
        self.assertFalse(reading["unusual"])
        self.assertFalse(reading["baseline_ready"])

    def test_a_negative_baseline_is_refused(self):
        with self.assertRaises(ValueError):
            interface_readings.parse_report(record("a", 0, 1, 1.0, 0.0, mean=-1.0))

    def test_an_interface_name_with_markup_or_control_bytes_is_stored_without_them(self):
        readings = interface_readings.parse_report(record("<b>\x1b[1mx", 0, 1, 1.0, 0.0))
        self.assertEqual(readings[0]["name"], "?b???1mx")

    def test_a_packet_count_above_the_database_limit_is_clamped(self):
        readings = interface_readings.parse_report(record("eth0", 0, 2 ** 64 - 1, 1.0, 0.0))
        self.assertEqual(readings[0]["packets"], 2 ** 63 - 1)

    def test_one_record_gives_one_reading_with_its_fields_in_order(self):
        readings = interface_readings.parse_report(record("enp8s0", 0, 1234, 55.5, 0.25))
        self.assertEqual(readings, [{
            "name": "enp8s0", "direction": "ingress", "packets": 1234, "rate": 55.5, "loss": 0.25,
            "unusual": False, "baseline_ready": False, "baseline_mean": 0.0, "baseline_boundary": 0.0,
        }])

    def test_direction_one_is_egress(self):
        self.assertEqual(interface_readings.parse_report(record("enp3s0", 1, 1, 1.0, 0.0))[0]["direction"], "egress")

    def test_the_unknown_loss_marker_becomes_none(self):
        self.assertIsNone(interface_readings.parse_report(record("enp2s0", 0, 1, 1.0, -1.0))[0]["loss"])

    def test_two_records_give_two_readings(self):
        payload = record("a", 0, 1, 1.0, 0.0) + record("b", 1, 2, 2.0, 0.0)
        self.assertEqual([r["name"] for r in interface_readings.parse_report(payload)], ["a", "b"])

    def test_a_payload_that_is_not_whole_records_is_refused(self):
        with self.assertRaises(ValueError):
            interface_readings.parse_report(record("a", 0, 1, 1.0, 0.0)[:-1])

    def test_an_unknown_direction_is_refused(self):
        with self.assertRaises(ValueError):
            interface_readings.parse_report(record("a", 7, 1, 1.0, 0.0))

    def test_a_rate_that_is_not_a_number_is_refused(self):
        with self.assertRaises(ValueError):
            interface_readings.parse_report(record("a", 0, 1, float("nan"), 0.0))

    def test_a_negative_rate_is_refused(self):
        with self.assertRaises(ValueError):
            interface_readings.parse_report(record("a", 0, 1, -5.0, 0.0))


class HeaderProblemTests(unittest.TestCase):
    def test_a_well_formed_header_has_no_problem(self):
        self.assertIsNone(interface_readings.header_problem(header(64)))

    def test_an_empty_report_is_accepted(self):
        self.assertIsNone(interface_readings.header_problem(header(0)))

    def test_another_report_version_is_named_in_the_problem(self):
        self.assertIn("version 9", interface_readings.header_problem(header(64, version=9)))

    def test_a_length_that_is_not_whole_records_is_a_problem(self):
        self.assertIn("whole number", interface_readings.header_problem(header(50)))

    def test_too_many_interfaces_is_a_problem(self):
        too_many = (config.READINGS_MAX_RECORDS + 1) * config.READINGS_RECORD_SIZE
        self.assertIn("more than", interface_readings.header_problem(header(too_many)))


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        state.interface_readings = {}
        state.interface_readings_updated = 0.0

    def test_before_any_report_the_snapshot_is_empty_and_stale(self):
        snap = interface_readings.snapshot(now=100.0)
        self.assertEqual(snap["interfaces"], [])
        self.assertTrue(snap["stale"])

    def test_each_interfaces_share_is_its_part_of_its_own_sides_rate(self):
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 100, 300.0, 0.0) + record("enp8s0", 0, 100, 100.0, 0.0)
            + record("enp3s0", 1, 100, 200.0, 0.0)), now=100.0)
        snap = interface_readings.snapshot(now=101.0)
        shares = {r["name"]: r["share"] for r in snap["interfaces"]}
        self.assertAlmostEqual(shares["enp2s0"], 0.75)
        self.assertAlmostEqual(shares["enp8s0"], 0.25)
        self.assertAlmostEqual(shares["enp3s0"], 1.0)

    def test_the_merged_reading_adds_up_every_interface_on_a_side(self):
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 100, 300.0, 0.0) + record("enp8s0", 0, 50, 100.0, 0.0)), now=100.0)
        merged = interface_readings.snapshot(now=100.5)["merged"]
        self.assertEqual(merged["ingress"], {"interfaces": 2, "rate": 400.0, "packets": 150, "loss": 0.0, "unusual": 0})
        self.assertEqual(merged["egress"], {"interfaces": 0, "rate": 0.0, "packets": 0, "loss": None, "unusual": 0})

    def test_the_merged_reading_counts_the_interfaces_above_their_own_boundary(self):
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 1, 900.0, 0.0, flags=3, mean=100.0, boundary=400.0)
            + record("enp8s0", 0, 1, 100.0, 0.0, flags=2, mean=100.0, boundary=400.0)), now=100.0)
        self.assertEqual(interface_readings.snapshot(now=100.5)["merged"]["ingress"]["unusual"], 1)

    def test_a_side_with_no_traffic_gives_every_interface_a_zero_share(self):
        interface_readings.store(interface_readings.parse_report(record("enp2s0", 0, 0, 0.0, 0.0)), now=100.0)
        self.assertEqual(interface_readings.snapshot(now=100.5)["interfaces"][0]["share"], 0.0)

    def test_a_report_older_than_the_limit_is_stale(self):
        interface_readings.store(interface_readings.parse_report(record("a", 0, 1, 1.0, 0.0)), now=100.0)
        self.assertFalse(interface_readings.snapshot(now=102.0)["stale"])
        self.assertTrue(interface_readings.snapshot(now=100.0 + config.READINGS_STALE_SECS + 1)["stale"])

    def test_a_new_report_replaces_every_interface_of_the_old_one(self):
        interface_readings.store(interface_readings.parse_report(record("old0", 0, 1, 1.0, 0.0)), now=100.0)
        interface_readings.store(interface_readings.parse_report(record("new0", 0, 1, 1.0, 0.0)), now=101.0)
        self.assertEqual([r["name"] for r in interface_readings.snapshot(now=101.0)["interfaces"]], ["new0"])

    def test_ingress_interfaces_are_listed_before_egress_ones(self):
        interface_readings.store(interface_readings.parse_report(
            record("enp3s0", 1, 1, 1.0, 0.0) + record("enp2s0", 0, 1, 1.0, 0.0)), now=100.0)
        self.assertEqual([r["name"] for r in interface_readings.snapshot(now=100.0)["interfaces"]], ["enp2s0", "enp3s0"])

    def _with_capture_loss(self, value):
        saved = dict(state.last_metrics)
        self.addCleanup(lambda: (state.last_metrics.clear(), state.last_metrics.update(saved)))
        state.last_metrics.pop("loss_ratio", None)
        if value is not None:
            state.last_metrics["loss_ratio"] = value

    def test_merged_ingress_loss_comes_from_the_capture_when_interfaces_report_none(self):
        self._with_capture_loss(0.02)
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 1, 10.0, -1.0) + record("enp8s0", 0, 1, 10.0, -1.0)), now=100.0)
        merged = interface_readings.snapshot(now=100.0)["merged"]
        self.assertEqual(merged["ingress"]["loss"], 0.02)

    def test_merged_loss_combines_the_interface_figures_weighted_by_rate(self):
        self._with_capture_loss(None)
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 1, 30.0, 0.10) + record("enp8s0", 0, 1, 10.0, 0.50)), now=100.0)
        merged = interface_readings.snapshot(now=100.0)["merged"]
        self.assertAlmostEqual(merged["ingress"]["loss"], 0.2)

    def test_merged_egress_loss_is_unknown_when_an_interface_does_not_measure_it(self):
        self._with_capture_loss(0.02)
        interface_readings.store(interface_readings.parse_report(
            record("enp3s0", 1, 1, 10.0, -1.0) + record("enp9s0", 1, 1, 10.0, 0.1)), now=100.0)
        self.assertIsNone(interface_readings.snapshot(now=100.0)["merged"]["egress"]["loss"])

    def test_an_interface_the_sensor_reports_is_added_to_the_configured_lists(self):
        interface_readings.store(interface_readings.parse_report(
            record("enp2s0", 0, 1, 1.0, 0.0) + record("enp8s0", 0, 1, 1.0, 0.0)
            + record("enp3s0", 1, 1, 1.0, 0.0)), now=100.0)
        snap = interface_readings.snapshot(now=100.5)
        ingress, egress = interface_readings.merge_reported(["enp2s0"], ["enp3s0"], snap)
        self.assertEqual(ingress, ["enp2s0", "enp8s0"])
        self.assertEqual(egress, ["enp3s0"])

    def test_a_stale_report_adds_nothing_to_the_configured_lists(self):
        interface_readings.store(interface_readings.parse_report(record("enp8s0", 0, 1, 1.0, 0.0)), now=100.0)
        snap = interface_readings.snapshot(now=100.0 + config.READINGS_STALE_SECS + 1)
        self.assertEqual(interface_readings.merge_reported(["enp2s0"], [], snap), (["enp2s0"], []))


if __name__ == "__main__":
    unittest.main()
