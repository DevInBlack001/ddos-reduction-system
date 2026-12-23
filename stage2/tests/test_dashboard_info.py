"""The audit trail and the limits the dashboard shows."""

import unittest

import _support  # noqa: F401

import auth
import config
import dashboard_info


class AuditTrailTests(unittest.TestCase):
    def setUp(self):
        auth.AUDIT_TRAIL.clear()

    def test_an_audit_call_is_kept_for_the_dashboard(self):
        token = auth.current_actor.set("operator1")
        try:
            auth.audit("block", "198.51.100.7")
        finally:
            auth.current_actor.reset(token)
        entry = dashboard_info.audit_trail()["entries"][0]
        self.assertEqual(entry["user"], "operator1")
        self.assertEqual(entry["action"], "block")
        self.assertEqual(entry["target"], "198.51.100.7")
        self.assertIsInstance(entry["timestamp"], float)

    def test_the_newest_entry_comes_first(self):
        auth.audit("block", "198.51.100.1")
        auth.audit("unblock", "198.51.100.1")
        actions = [e["action"] for e in dashboard_info.audit_trail()["entries"]]
        self.assertEqual(actions, ["unblock", "block"])

    def test_the_trail_keeps_only_the_most_recent_entries(self):
        for i in range(auth.AUDIT_TRAIL_MAX + 25):
            auth.audit("block", f"198.51.100.{i % 250}")
        self.assertEqual(len(dashboard_info.audit_trail()["entries"]), auth.AUDIT_TRAIL_MAX)

    def test_a_long_target_is_clipped(self):
        auth.audit("config", "x" * 5000)
        self.assertLessEqual(len(dashboard_info.audit_trail()["entries"][0]["target"]), 200)


class LimitsTests(unittest.TestCase):
    def test_the_limits_report_the_values_in_force(self):
        limits = dashboard_info.limits()
        self.assertEqual(limits["csv_export_max_rows"], config.CSV_EXPORT_MAX_ROWS)
        self.assertEqual(limits["session_max_age_hours"], config.SESSION_MAX_AGE_SECS // 3600)
        self.assertEqual(limits["bind_host"], config.BIND_HOST)
        self.assertIn("logs_retention_days", limits)
        self.assertIn("private_alert_targets_allowed", limits)
        self.assertEqual(limits["sensor_protocol_version"], 3)


if __name__ == "__main__":
    unittest.main()
