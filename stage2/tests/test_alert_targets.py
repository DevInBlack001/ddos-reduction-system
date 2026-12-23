"""Alert webhook and SMTP targets, and the generic error responses."""

import os
import unittest
from unittest import mock

from fastapi import HTTPException

import _support  # noqa: F401

import alerts
import config
from models import AlertsConfigPayload


def resolves_to(*addresses):
    return mock.patch("alerts._resolve_host", return_value=list(addresses))


class UrlCheckTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("FLOD_ALLOW_PRIVATE_ALERT_TARGETS", None)

    def test_a_plain_http_webhook_is_refused(self):
        with resolves_to("198.51.100.7"):
            self.assertIsNotNone(alerts.webhook_url_error("http://hooks.example/x"))

    def test_a_url_with_no_host_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https:///x"))

    def test_a_loopback_literal_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https://127.0.0.1/x"))

    def test_the_cloud_metadata_address_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https://169.254.169.254/latest"))

    def test_a_private_range_literal_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https://10.0.0.5/x"))

    def test_an_ipv6_loopback_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https://[::1]/x"))

    def test_a_mapped_ipv4_loopback_is_refused(self):
        self.assertIsNotNone(alerts.webhook_url_error("https://[::ffff:127.0.0.1]/x"))

    def test_a_name_that_resolves_to_a_private_address_is_refused(self):
        with resolves_to("10.1.2.3"):
            self.assertIsNotNone(alerts.webhook_url_error("https://hooks.example/x"))

    def test_a_name_with_one_private_answer_among_several_is_refused(self):
        with resolves_to("198.51.100.7", "127.0.0.1"):
            self.assertIsNotNone(alerts.webhook_url_error("https://hooks.example/x"))

    def test_a_name_that_does_not_resolve_is_refused(self):
        with resolves_to():
            self.assertIsNotNone(alerts.webhook_url_error("https://hooks.example/x"))

    def test_the_override_allows_a_private_target(self):
        os.environ["FLOD_ALLOW_PRIVATE_ALERT_TARGETS"] = "1"
        try:
            self.assertIsNone(alerts.webhook_url_error("https://10.0.0.5/x"))
        finally:
            os.environ.pop("FLOD_ALLOW_PRIVATE_ALERT_TARGETS")

    def test_the_override_does_not_allow_plain_http(self):
        os.environ["FLOD_ALLOW_PRIVATE_ALERT_TARGETS"] = "1"
        try:
            self.assertIsNotNone(alerts.webhook_url_error("http://10.0.0.5/x"))
        finally:
            os.environ.pop("FLOD_ALLOW_PRIVATE_ALERT_TARGETS")

    def test_an_smtp_host_on_loopback_is_refused(self):
        self.assertIsNotNone(alerts.smtp_host_error("127.0.0.1"))

    def test_an_smtp_host_resolving_to_a_private_address_is_refused(self):
        with resolves_to("192.0.2.9"):
            self.assertIsNotNone(alerts.smtp_host_error("mail.example"))


class SaveTimeTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("FLOD_ALLOW_PRIVATE_ALERT_TARGETS", None)

    def test_saving_a_private_webhook_url_is_a_400(self):
        with self.assertRaises(HTTPException) as ctx:
            alerts.update_alerts_config(AlertsConfigPayload(webhook_url="https://10.0.0.5/x"))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_saving_a_plain_http_discord_url_is_a_400(self):
        with self.assertRaises(HTTPException) as ctx:
            alerts.update_alerts_config(AlertsConfigPayload(discord_webhook_url="http://198.51.100.7/x"))
        self.assertEqual(ctx.exception.status_code, 400)

    def test_saving_a_loopback_smtp_host_is_a_400(self):
        with self.assertRaises(HTTPException) as ctx:
            alerts.update_alerts_config(AlertsConfigPayload(smtp_host="127.0.0.1"))
        self.assertEqual(ctx.exception.status_code, 400)


class SendTimeTests(unittest.TestCase):
    def setUp(self):
        os.environ.pop("FLOD_ALLOW_PRIVATE_ALERT_TARGETS", None)
        self._real = alerts.config.get_alerts_config

    def tearDown(self):
        alerts.config.get_alerts_config = self._real

    def test_a_webhook_stored_with_a_private_target_is_not_posted_to(self):
        alerts.config.get_alerts_config = lambda: {
            "webhook_enabled": True, "webhook_url": "https://10.0.0.5/x", "webhook_headers": {}}
        with mock.patch("alerts.requests.post") as post:
            ok, _ = alerts.send_webhook_alert("s", "m")
        self.assertFalse(ok)
        post.assert_not_called()

    def test_a_discord_url_stored_with_a_loopback_target_is_not_posted_to(self):
        alerts.config.get_alerts_config = lambda: {
            "discord_enabled": True, "discord_webhook_url": "https://127.0.0.1/x"}
        with mock.patch("alerts.requests.post") as post:
            ok, _ = alerts.send_discord_alert("m")
        self.assertFalse(ok)
        post.assert_not_called()

    def test_an_smtp_host_stored_on_loopback_is_not_connected_to(self):
        alerts.config.get_alerts_config = lambda: {
            "email_enabled": True, "smtp_username": "ops@example.org", "smtp_app_password": "pw",
            "email_recipients": ["noc@example.org"], "smtp_host": "127.0.0.1", "smtp_port": 25}
        with mock.patch("alerts.smtplib.SMTP") as smtp:
            ok, _ = alerts.send_email_alert("s", "b")
        self.assertFalse(ok)
        smtp.assert_not_called()


class GenericErrorTests(unittest.TestCase):
    def test_the_test_endpoint_does_not_return_exception_text(self):
        cfg = {"discord_enabled": True, "discord_webhook_url": "https://x", "email_enabled": False,
               "telegram_enabled": False, "webhook_enabled": False}
        with mock.patch("alerts.config.get_alerts_config", return_value=cfg), \
             mock.patch("alerts.send_discord_alert", return_value=(False, "connect to 10.9.9.9:443 refused")):
            result = alerts.send_test_alert(channel="discord")
        self.assertNotIn("10.9.9.9", str(result))

    def test_the_test_endpoint_reports_ok_for_a_working_channel(self):
        cfg = {"discord_enabled": True, "discord_webhook_url": "https://x", "email_enabled": False,
               "telegram_enabled": False, "webhook_enabled": False}
        with mock.patch("alerts.config.get_alerts_config", return_value=cfg), \
             mock.patch("alerts.send_discord_alert", return_value=(True, "")):
            self.assertEqual(alerts.send_test_alert(channel="discord"), {"discord": "ok"})

    def test_a_history_failure_returns_a_generic_message(self):
        import api
        with mock.patch("api.db.connect", side_effect=RuntimeError("no such table: secret_name")):
            with self.assertRaises(HTTPException) as ctx:
                api.get_history()
        self.assertEqual(ctx.exception.status_code, 500)
        self.assertNotIn("secret_name", ctx.exception.detail)

    def test_a_logs_failure_returns_a_generic_message(self):
        import api
        with mock.patch("api.db.connect", side_effect=RuntimeError("no such table: secret_name")):
            with self.assertRaises(HTTPException) as ctx:
                api.get_logs()
        self.assertNotIn("secret_name", ctx.exception.detail)

    def test_an_iptables_failure_on_save_returns_a_generic_message(self):
        import api
        from models import EnforcementConfigPayload
        saved = {}
        with mock.patch("api.config.get_enforcement_config", return_value=dict(config.DEFAULT_ENFORCEMENT_CONFIG)), \
             mock.patch("api.save_json_file", side_effect=lambda p, d: saved.update(d)), \
             mock.patch("api.enforcement.update_ratelimit_hashlimit", side_effect=OSError("iptables: /sbin/secret")):
            with self.assertRaises(HTTPException) as ctx:
                api.update_enforcement_config(EnforcementConfigPayload(ratelimit_hashlimit_pps=99))
        self.assertNotIn("/sbin/secret", ctx.exception.detail)


if __name__ == "__main__":
    unittest.main()
