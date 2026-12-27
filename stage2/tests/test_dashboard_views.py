"""Tests for the heat map and feature correlation endpoints."""

import csv
import time
import unittest

import _support
from _support import make_logs_db, reset_db_module, temp_path, unlink

import api
import auto_label_review
import config
import db


class HeatmapTests(unittest.TestCase):
    def setUp(self):
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()
        now = time.time()
        conn = db.connect()
        rows = [
            (now - 10, "198.51.100.1", "192.0.2.10", "TCP", 5.0, 0.9, "Normal"),
            (now - 9, "198.51.100.1", "192.0.2.10", "TCP", 5.0, 0.9, "Normal"),
            (now - 8, "198.51.100.1", "192.0.2.11", "TCP", 5.0, 0.9, "Normal"),
            (now - 7, "198.51.100.2", "192.0.2.10", "TCP", 5.0, 0.9, "Normal"),
            (now - 7200, "198.51.100.3", "192.0.2.10", "TCP", 5.0, 0.9, "Normal"),
        ]
        conn.executemany(
            "INSERT INTO logs (timestamp, src_ip, dst_ip, proto, rate, entropy, classification)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)", rows)
        conn.commit()

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        unlink(self.path)

    def test_counts_windows_per_source_and_host(self):
        data = api.get_heatmap(minutes=60, sources=12)
        i = data["sources"].index("198.51.100.1")
        self.assertEqual(data["counts"][i][data["targets"].index("192.0.2.10")], 2)
        self.assertEqual(data["counts"][i][data["targets"].index("192.0.2.11")], 1)

    def test_leaves_out_rows_older_than_the_window(self):
        data = api.get_heatmap(minutes=60, sources=12)
        self.assertNotIn("198.51.100.3", data["sources"])

    def test_lists_the_busiest_source_first(self):
        data = api.get_heatmap(minutes=60, sources=12)
        self.assertEqual(data["sources"][0], "198.51.100.1")

    def test_caps_the_number_of_sources(self):
        data = api.get_heatmap(minutes=60, sources=1)
        self.assertEqual(data["sources"], ["198.51.100.1"])


class CorrelationTests(unittest.TestCase):
    def setUp(self):
        self._csv = config.TRAINING_CSV_PATH
        self.path = temp_path(".csv")
        with open(self.path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["entropy", "ewma_rate", "flat", "timestamp", "label"])
            w.writerow([1, 10, 3, 1, 0])
            w.writerow([2, 20, 3, 2, 0])
            w.writerow([3, 30, 3, 3, 2])
            w.writerow([4, 40, 3, 4, 2])
        config.TRAINING_CSV_PATH = self.path

    def tearDown(self):
        config.TRAINING_CSV_PATH = self._csv
        unlink(self.path)

    def test_perfectly_related_features_read_one(self):
        data = auto_label_review.training_correlation()
        self.assertEqual(data["features"], ["entropy", "ewma_rate", "flat"])
        self.assertEqual(data["matrix"][0][1], 1.0)

    def test_a_feature_with_no_spread_correlates_with_nothing(self):
        data = auto_label_review.training_correlation()
        self.assertIsNone(data["matrix"][0][2])

    def test_one_label_uses_only_its_rows(self):
        data = auto_label_review.training_correlation(label=2)
        self.assertEqual(data["rows"], 2)

    def test_reports_not_configured_when_no_path_is_set(self):
        config.TRAINING_CSV_PATH = ""
        data = auto_label_review.training_correlation()
        self.assertFalse(data["configured"])


if __name__ == "__main__":
    unittest.main()
