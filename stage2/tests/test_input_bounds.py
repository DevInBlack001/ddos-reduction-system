"""Bounds on enforcement and playbook numbers, the CSV export cap, and the ratelimit ipset warning."""

import json
import sqlite3
import time
import unittest
from unittest import mock

from fastapi import HTTPException

import _support
from _support import FakeCompleted, make_logs_db, reset_db_module, temp_path, unlink

import api
import config
import enforcement
import playbooks
import reports
from models import EnforcementConfigPayload


class EnforcementBoundsTests(unittest.TestCase):
    def setUp(self):
        self._path = config.ENFORCEMENT_CONFIG_PATH
        config.ENFORCEMENT_CONFIG_PATH = temp_path()
        with open(config.ENFORCEMENT_CONFIG_PATH, "w") as f:
            json.dump(config.DEFAULT_ENFORCEMENT_CONFIG, f)

    def tearDown(self):
        unlink(config.ENFORCEMENT_CONFIG_PATH)
        config.ENFORCEMENT_CONFIG_PATH = self._path

    def status_of(self, **fields):
        try:
            api.update_enforcement_config(EnforcementConfigPayload(**fields))
        except HTTPException as e:
            return e.status_code
        return 200

    def test_a_ratio_above_one_is_a_400(self):
        self.assertEqual(self.status_of(dominant_ip_ratio_block_threshold=1.5), 400)

    def test_a_negative_floor_is_a_400(self):
        self.assertEqual(self.status_of(block_rate_floor_pps=-1.0), 400)

    def test_an_absurdly_high_floor_is_a_400(self):
        self.assertEqual(self.status_of(block_rate_floor_pps=1e12), 400)

    def test_a_block_duration_beyond_the_ceiling_is_a_400(self):
        self.assertEqual(self.status_of(block_duration_seconds=10 ** 9), 400)

    def test_a_zero_block_duration_is_a_400(self):
        self.assertEqual(self.status_of(block_duration_seconds=0), 400)

    def test_a_hashlimit_beyond_the_ceiling_is_a_400(self):
        self.assertEqual(self.status_of(ratelimit_hashlimit_pps=10 ** 9), 400)

    def test_a_hysteresis_beyond_the_ceiling_is_a_400(self):
        self.assertEqual(self.status_of(block_hysteresis_windows=10 ** 6), 400)

    def test_a_sigma_multiplier_beyond_the_ceiling_is_a_400(self):
        self.assertEqual(self.status_of(block_sigma_multiplier=1e6), 400)

    def test_a_nan_value_is_a_400(self):
        self.assertEqual(self.status_of(block_rate_floor_pps=float("nan")), 400)

    def test_a_value_inside_the_bounds_is_saved(self):
        self.assertEqual(self.status_of(block_duration_seconds=900), 200)


class PlaybookBoundsTests(unittest.TestCase):
    def definition(self, trigger=None, stage=None):
        return {
            "triggers": [trigger or {"type": "tier_reached", "min_tier": 1}],
            "stages": [stage or {"type": "report", "delay_seconds": 0}],
        }

    def rejects(self, **kw):
        with self.assertRaises(playbooks.DefinitionError):
            playbooks.validate_definition(self.definition(**kw))

    def test_a_tier_above_four_is_rejected(self):
        self.rejects(trigger={"type": "tier_reached", "min_tier": 9})

    def test_a_tier_of_zero_is_rejected(self):
        self.rejects(trigger={"type": "tier_reached", "min_tier": 0})

    def test_a_huge_window_count_is_rejected(self):
        self.rejects(trigger={"type": "persistence", "consecutive_windows": 10 ** 9})

    def test_a_huge_host_count_is_rejected(self):
        self.rejects(trigger={"type": "scale", "min_hosts_simultaneously": 10 ** 9})

    def test_a_huge_delay_is_rejected(self):
        self.rejects(stage={"type": "report", "delay_seconds": 10 ** 9})

    def test_an_escalate_target_tier_out_of_range_is_rejected(self):
        self.rejects(stage={"type": "escalate", "target_tier": 7})

    def test_a_string_where_a_number_belongs_is_rejected(self):
        self.rejects(trigger={"type": "persistence", "consecutive_windows": "5"})

    def test_a_boolean_where_a_number_belongs_is_rejected(self):
        self.rejects(trigger={"type": "persistence", "consecutive_windows": True})

    def test_values_inside_the_bounds_are_accepted(self):
        d = self.definition(trigger={"type": "persistence", "consecutive_windows": 5},
                            stage={"type": "escalate", "target_tier": 2, "delay_seconds": 30})
        self.assertEqual(playbooks.validate_definition(d), d)


class CsvExportTests(unittest.TestCase):
    def setUp(self):
        self._db = config.DB_PATH
        self._cap = config.CSV_EXPORT_MAX_ROWS
        self.db_path = make_logs_db()
        config.DB_PATH = self.db_path
        reset_db_module()
        conn = sqlite3.connect(self.db_path)
        for i in range(10):
            conn.execute(
                "INSERT INTO logs (timestamp, src_ip, dst_ip, proto, rate, entropy, classification) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (time.time() + i, "198.51.100.%d" % i, "192.0.2.10", "TCP", 10.0, 1.0, "Normal"))
        conn.commit()
        conn.close()

    def tearDown(self):
        config.CSV_EXPORT_MAX_ROWS = self._cap
        reset_db_module()
        unlink(self.db_path)
        config.DB_PATH = self._db

    def body(self):
        import asyncio
        response = reports.export_csv()

        async def collect():
            return [c async for c in response.body_iterator]

        return "".join(c if isinstance(c, str) else c.decode() for c in asyncio.run(collect()))

    def test_the_export_is_capped_at_the_configured_row_count(self):
        config.CSV_EXPORT_MAX_ROWS = 4
        self.assertEqual(len(self.body().strip().splitlines()), 1 + 4)

    def test_the_export_keeps_the_newest_rows_when_capped(self):
        config.CSV_EXPORT_MAX_ROWS = 2
        text = self.body()
        self.assertIn("198.51.100.9", text)
        self.assertNotIn("198.51.100.0,", text)

    def test_the_export_reads_the_table_in_batches(self):
        with mock.patch("reports.CSV_BATCH_ROWS", 3), \
             mock.patch("reports.db.connect", wraps=reports.db.connect) as connect:
            text = self.body()
        self.assertEqual(len(text.strip().splitlines()), 1 + 10)
        self.assertGreaterEqual(connect.call_count, 4)

    def test_the_default_cap_is_one_hundred_thousand_rows(self):
        self.assertEqual(config.CSV_EXPORT_MAX_ROWS, 100000)


class RatelimitCapacityTests(unittest.TestCase):
    LISTING = "Name: {name}\nType: hash:ip\nHeader: family inet hashsize 1024 maxelem {maxelem}\nNumber of entries: {entries}\n"

    def run_with(self, entries, maxelem=1000):
        def fake_run(argv, **kw):
            return FakeCompleted(0, self.LISTING.format(name=argv[-1], maxelem=maxelem, entries=entries))
        with mock.patch("enforcement.subprocess.run", side_effect=fake_run), \
             mock.patch("enforcement.logging.critical") as critical:
            enforcement.check_ipset_capacity()
        return critical

    def test_a_ratelimit_set_above_eighty_percent_logs_a_warning(self):
        critical = self.run_with(entries=900)
        self.assertTrue(any("ddos_ratelimit" in c.args[0] for c in critical.call_args_list))

    def test_a_ratelimit_set_below_eighty_percent_logs_no_warning(self):
        self.assertFalse(self.run_with(entries=100).called)


if __name__ == "__main__":
    unittest.main()
