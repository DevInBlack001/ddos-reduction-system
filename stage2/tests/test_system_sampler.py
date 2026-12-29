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


class LargeIncidentReportTests(unittest.TestCase):
    """A busy window with many records, sources and interfaces still renders a
    report of a reasonable length."""

    def setUp(self):
        import sqlite3
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()
        self._metrics = dict(__import__("state").last_metrics)
        now = time.time()
        conn = sqlite3.connect(self.path)
        conn.executemany(
            "INSERT INTO logs (timestamp, src_ip, dst_ip, proto, rate, entropy, classification) VALUES (?,?,?,?,?,?,?)",
            [(now - (i % 3000), f"198.51.{(i % 5000) // 250}.{(i % 5000) % 250 + 1}", "192.0.2.3", "TCP",
              float(i % 900), 0.5, ("Normal", "Blocked", "Rate Limited", "Flash Crowd")[i % 4])
             for i in range(30000)])
        conn.executemany(
            "INSERT INTO interface_samples (timestamp, name, direction, rate, packets, loss) VALUES (?,?,?,?,?,?)",
            [(now - t * 10, f"enp{i}s0", "ingress" if i < 6 else "egress", 100.0, t * 5, None)
             for t in range(300) for i in range(12)])
        conn.commit()
        conn.close()

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        unlink(self.path)

    def test_thirty_thousand_records_and_twelve_interfaces_fit_in_a_short_report(self):
        import report_pdf
        ctx = report_data.build_context(1.0)
        self.assertEqual(len(ctx["interface_rows"]), 12)
        started = time.time()
        document = report_pdf.render_document(ctx)
        pdf = document.write_pdf()
        self.assertLess(time.time() - started, 60.0)
        self.assertTrue(pdf.startswith(b"%PDF"))
        self.assertGreaterEqual(len(document.pages), 1)
        self.assertLessEqual(len(document.pages), 8)


class SustainedLoadTests(unittest.TestCase):
    """Long running sampling: retention trims old rows and the report query
    stays fast over a large table."""

    def setUp(self):
        self._db = config.DB_PATH
        self.path = make_logs_db()
        config.DB_PATH = self.path
        reset_db_module()

    def tearDown(self):
        reset_db_module()
        config.DB_PATH = self._db
        unlink(self.path)

    def _bulk(self, start, count, step):
        import sqlite3
        conn = sqlite3.connect(self.path)
        conn.executemany(
            "INSERT INTO system_samples (timestamp, cpu_pct, mem_pct) VALUES (?, ?, ?)",
            [(start + i * step, 10.0 + (i % 50), 40.0) for i in range(count)])
        conn.executemany(
            "INSERT INTO interface_samples (timestamp, name, direction, rate, packets, loss) VALUES (?, ?, ?, ?, ?, ?)",
            [(start + i * step, name, d, 100.0, i * 10, None)
             for i in range(count) for name, d in (("enp2s0", "ingress"), ("enp8s0", "ingress"),
                                                    ("enp3s0", "egress"), ("enp9s0", "egress"))])
        conn.commit()
        conn.close()

    def test_old_samples_are_removed_when_a_new_one_is_stored(self):
        now = time.time()
        self._bulk(now - 200 * 86400, 20, 10)
        db.log_system_sample(now, {"cpu_pct": 1.0}, [
            {"name": "enp2s0", "direction": "ingress", "rate": 1.0, "packets": 1, "loss": None}])
        import sqlite3
        conn = sqlite3.connect(self.path)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM system_samples").fetchone()[0], 1)
        self.assertEqual(conn.execute("SELECT COUNT(*) FROM interface_samples").fetchone()[0], 1)
        conn.close()

    def test_the_unusual_flag_of_an_interface_is_stored_and_shown_as_a_share_in_the_report(self):
        now = time.time()
        for n in range(4):
            db.log_system_sample(now - 40 + n * 10, {"cpu_pct": 1.0}, [
                {"name": "enp2s0", "direction": "ingress", "rate": 9.0, "packets": n, "loss": None,
                 "unusual": n < 1},
                {"name": "enp3s0", "direction": "egress", "rate": 9.0, "packets": n, "loss": None}])
        rows, _ = report_data._interface_rows(now - 100, now + 1)
        by_name = {r["name"]: r for r in rows}
        self.assertEqual(by_name["enp2s0"]["above_normal"], "25.00%")
        self.assertEqual(by_name["enp3s0"]["above_normal"], "-")

    def test_a_week_of_ten_second_samples_summarises_quickly(self):
        now = time.time()
        week_ticks = 7 * 86400 // 10
        self._bulk(now - 7 * 86400, week_ticks, 10)
        started = time.time()
        summary = report_data._system_summary(now - 7 * 86400, now)
        rows, merged = report_data._interface_rows(now - 7 * 86400, now)
        elapsed = time.time() - started
        self.assertEqual(summary["samples"], week_ticks)
        self.assertEqual(len(rows), 4)
        self.assertEqual(len(merged), 2)
        self.assertLess(elapsed, 20.0)

    def test_a_single_store_stays_fast_with_a_large_table(self):
        now = time.time()
        self._bulk(now - 86400, 8640, 10)
        started = time.time()
        for i in range(20):
            db.log_system_sample(now + i, {"cpu_pct": 1.0}, [
                {"name": "enp2s0", "direction": "ingress", "rate": 1.0, "packets": i, "loss": None}])
        self.assertLess((time.time() - started) / 20, 0.25)


if __name__ == "__main__":
    unittest.main()
