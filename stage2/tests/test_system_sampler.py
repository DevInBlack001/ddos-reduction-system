"""Tests for system_sampler.py and the report's system performance summary."""

import os
import time
import unittest

import _support
from _support import make_logs_db, reset_db_module, unlink

import config
import db
import report_data
import system_sampler


class ReadingTests(unittest.TestCase):
    def test_memory_use_is_a_percentage(self):
        value = system_sampler.read_memory_pct()
        self.assertIsNotNone(value)
        self.assertTrue(0.0 <= value <= 100.0)

    def test_this_process_has_a_resident_size(self):
        reading = system_sampler.read_process(os.getpid())
        self.assertIsNotNone(reading)
        self.assertGreater(reading[1], 0)

    def test_a_missing_process_reads_as_none(self):
        self.assertIsNone(system_sampler.read_process(2 ** 22 + 12345))

    def test_the_second_sample_carries_a_cpu_figure(self):
        sampler = system_sampler.Sampler()
        first = sampler.sample(1000.0)
        second = sampler.sample(1001.0)
        self.assertNotIn("cpu_pct", first)
        self.assertIn("stage2_cpu_pct", second)


class SummaryTests(unittest.TestCase):
    def setUp(self):
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        unlink(self.path)

    def test_a_window_without_samples_reports_none(self):
        summary = report_data._system_summary(0, time.time())
        self.assertEqual(summary["samples"], 0)
        self.assertEqual(summary["rows"], [])

    def test_average_and_peak_cover_the_samples_in_the_window(self):
        now = time.time()
        db.log_system_sample(now - 20, {"cpu_pct": 10.0, "loss_ratio": 0.01})
        db.log_system_sample(now - 10, {"cpu_pct": 30.0, "loss_ratio": 0.03})
        db.log_system_sample(now - 99999, {"cpu_pct": 99.0})
        summary = report_data._system_summary(now - 60, now)
        self.assertEqual(summary["samples"], 2)
        self.assertEqual(summary["rows"][0]["avg"], "20.0 %")
        self.assertEqual(summary["rows"][0]["peak"], "30.0 %")
        self.assertEqual(summary["loss"], {"avg": "2.00%", "peak": "3.00%"})

    def test_a_column_that_was_never_read_shows_n_a(self):
        now = time.time()
        db.log_system_sample(now - 5, {"cpu_pct": 10.0})
        summary = report_data._system_summary(now - 60, now)
        self.assertEqual(summary["rows"][3]["avg"], "n/a")
        self.assertIsNone(summary["loss"])


if __name__ == "__main__":
    unittest.main()
