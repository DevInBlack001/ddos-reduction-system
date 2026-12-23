"""Audit lines carry the acting user, and a broken whitelist is not an empty one."""

import json
import unittest
from unittest import mock

import _support
from _support import temp_path, unlink

import api
import auth
import config
import enforcement
from models import IpPayload, VictimPayload, EnforcementConfigPayload


class AuditCase(unittest.TestCase):
    def setUp(self):
        self._saved = (config.WHITELIST_PATH, config.SHARED_IPS_PATH, config.VICTIMS_PATH,
                       config.ENFORCEMENT_CONFIG_PATH)
        self.paths = [temp_path() for _ in range(4)]
        config.WHITELIST_PATH, config.SHARED_IPS_PATH, config.VICTIMS_PATH, \
            config.ENFORCEMENT_CONFIG_PATH = self.paths
        for p in self.paths[:3]:
            with open(p, "w") as f:
                json.dump([], f)
        with open(self.paths[3], "w") as f:
            json.dump(config.DEFAULT_ENFORCEMENT_CONFIG, f)
        enforcement._whitelist_last_good = []
        enforcement._whitelist_failure_logged = False
        self._token = auth.current_actor.set("alice")

    def tearDown(self):
        auth.current_actor.reset(self._token)
        (config.WHITELIST_PATH, config.SHARED_IPS_PATH, config.VICTIMS_PATH,
         config.ENFORCEMENT_CONFIG_PATH) = self._saved
        unlink(*self.paths)

    def audit_lines(self, log):
        return [c.args[0] for c in log.call_args_list if "[AUDIT]" in c.args[0]]


class AuditTests(AuditCase):
    def test_a_manual_block_records_the_actor_action_and_target(self):
        with mock.patch("api.enforcement.block_ip"), mock.patch("auth.logging.warning") as log:
            api.manual_block(IpPayload(ip="198.51.100.9"))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=block target=198.51.100.9"])

    def test_a_manual_unblock_records_the_actor(self):
        with mock.patch("api.enforcement.unblock_ip", return_value=True), \
             mock.patch("auth.logging.warning") as log:
            api.manual_unblock(IpPayload(ip="198.51.100.9"))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=unblock target=198.51.100.9"])

    def test_adding_to_the_whitelist_records_the_actor(self):
        with mock.patch("auth.logging.warning") as log:
            api.add_whitelist(IpPayload(ip="203.0.113.5"))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=whitelist_add target=203.0.113.5"])

    def test_removing_from_the_whitelist_records_the_actor(self):
        api.add_whitelist(IpPayload(ip="203.0.113.5"))
        with mock.patch("auth.logging.warning") as log:
            api.delete_whitelist("203.0.113.5")
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=whitelist_remove target=203.0.113.5"])

    def test_an_enforcement_config_change_records_the_actor_and_keys(self):
        with mock.patch("auth.logging.warning") as log:
            api.update_enforcement_config(EnforcementConfigPayload(block_duration_seconds=900))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=enforcement_config_update target=block_duration_seconds"])

    def test_an_alerts_config_change_records_the_actor_and_keys(self):
        import alerts
        with mock.patch("alerts.config.get_alerts_config", return_value=dict(config.DEFAULT_ALERTS_CONFIG)), \
             mock.patch("alerts.save_json_file"), mock.patch("auth.logging.warning") as log:
            alerts.update_alerts_config(alerts.AlertsConfigPayload(email_enabled=True))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=alerts_config_update target=email_enabled"])

    def test_a_victim_change_records_the_actor(self):
        with mock.patch("auth.logging.warning") as log:
            api.add_victim(VictimPayload(ip="192.0.2.10", description="web"))
        self.assertEqual(self.audit_lines(log),
                         ["[AUDIT] user=alice action=victim_add target=192.0.2.10"])

    def test_an_action_outside_a_session_records_an_unknown_actor(self):
        auth.current_actor.reset(self._token)
        self._token = auth.current_actor.set("unknown")
        with mock.patch("api.enforcement.block_ip"), mock.patch("auth.logging.warning") as log:
            api.manual_block(IpPayload(ip="198.51.100.9"))
        self.assertIn("user=unknown", self.audit_lines(log)[0])


class WhitelistRobustnessTests(AuditCase):
    def write_whitelist(self, text):
        with open(config.WHITELIST_PATH, "w") as f:
            f.write(text)

    def test_a_valid_whitelist_is_loaded(self):
        self.write_whitelist('["203.0.113.5"]')
        self.assertEqual(enforcement.load_whitelist(), ["203.0.113.5"])

    def test_a_corrupt_whitelist_keeps_the_last_good_list(self):
        self.write_whitelist('["203.0.113.5"]')
        enforcement.load_whitelist()
        self.write_whitelist("{not json")
        self.assertEqual(enforcement.load_whitelist(), ["203.0.113.5"])

    def test_a_corrupt_whitelist_logs_an_error(self):
        self.write_whitelist("{not json")
        with mock.patch("enforcement.logging.error") as log:
            enforcement.load_whitelist()
        self.assertTrue(log.called)

    def test_a_whitelist_that_is_not_a_list_keeps_the_last_good_list(self):
        self.write_whitelist('["203.0.113.5"]')
        enforcement.load_whitelist()
        self.write_whitelist('{"a": 1}')
        self.assertEqual(enforcement.load_whitelist(), ["203.0.113.5"])

    def test_a_whitelisted_address_stays_protected_after_the_file_is_corrupted(self):
        self.write_whitelist('["198.51.100.77"]')
        enforcement.load_whitelist()
        self.write_whitelist("garbage")
        self.assertEqual(enforcement.never_enforce_reason("198.51.100.77"), "whitelisted")

    def test_adding_an_address_after_corruption_does_not_drop_the_old_entries(self):
        self.write_whitelist('["203.0.113.5"]')
        enforcement.load_whitelist()
        self.write_whitelist("garbage")
        api.add_whitelist(IpPayload(ip="203.0.113.6"))
        with open(config.WHITELIST_PATH) as f:
            self.assertEqual(json.load(f), ["203.0.113.5", "203.0.113.6"])

    def test_the_failure_is_logged_once_until_the_file_recovers(self):
        self.write_whitelist("garbage")
        with mock.patch("enforcement.logging.error") as log:
            enforcement.load_whitelist()
            enforcement.load_whitelist()
        self.assertEqual(log.call_count, 1)


if __name__ == "__main__":
    unittest.main()
