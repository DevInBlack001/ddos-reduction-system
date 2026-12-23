"""CSRF checks, the absolute session lifetime, and the audit actor."""

import time
import unittest

import _support
from _support import FakeRequest, run_middleware

import auth
import config
import state


class WebHardeningCase(unittest.TestCase):
    def setUp(self):
        state.active_sessions.clear()
        self.token = "token-for-admin"
        state.active_sessions[self.token] = {
            "username": "admin", "last_active": time.time(), "created": time.time()}

    def tearDown(self):
        state.active_sessions.clear()

    def post(self, headers=None, path="/api/firewall/block"):
        request = FakeRequest(path, cookies={"session_id": self.token},
                              headers=dict({"host": "gw.example:8000"}, **(headers or {})),
                              method="POST")
        return run_middleware(auth.auth_middleware, request)


class CsrfTests(WebHardeningCase):
    def test_a_post_with_a_same_origin_origin_header_is_allowed(self):
        self.assertEqual(self.post({"origin": "https://gw.example:8000"}), "passed through")

    def test_a_post_with_a_same_origin_referer_is_allowed(self):
        self.assertEqual(self.post({"referer": "https://gw.example:8000/static/index.html"}), "passed through")

    def test_a_post_with_a_cross_origin_origin_is_refused(self):
        self.assertEqual(self.post({"origin": "https://evil.example"}).status_code, 403)

    def test_a_post_with_a_cross_origin_referer_is_refused(self):
        self.assertEqual(self.post({"referer": "https://evil.example/page"}).status_code, 403)

    def test_a_post_with_no_origin_and_no_custom_header_is_refused(self):
        self.assertEqual(self.post().status_code, 403)

    def test_a_post_with_the_custom_header_is_allowed(self):
        self.assertEqual(self.post({"x-flod-request": "1"}), "passed through")

    def test_a_delete_is_checked_like_a_post(self):
        request = FakeRequest("/api/whitelist", cookies={"session_id": self.token},
                              headers={"host": "gw.example:8000"}, method="DELETE")
        self.assertEqual(run_middleware(auth.auth_middleware, request).status_code, 403)

    def test_a_get_needs_no_origin_header(self):
        request = FakeRequest("/api/state", cookies={"session_id": self.token},
                              headers={"host": "gw.example:8000"})
        self.assertEqual(run_middleware(auth.auth_middleware, request), "passed through")

    def test_an_unauthenticated_post_still_gets_a_401(self):
        request = FakeRequest("/api/firewall/block", headers={"host": "gw.example:8000"}, method="POST")
        self.assertEqual(run_middleware(auth.auth_middleware, request).status_code, 401)

    def test_the_login_post_is_not_blocked_by_the_origin_check(self):
        request = FakeRequest("/api/login", headers={"host": "gw.example:8000"}, method="POST")
        self.assertEqual(run_middleware(auth.auth_middleware, request), "passed through")


class SessionLifetimeTests(WebHardeningCase):
    def test_a_session_past_its_absolute_lifetime_is_refused_despite_activity(self):
        state.active_sessions[self.token]["created"] = time.time() - config.SESSION_MAX_AGE_SECS - 1
        request = FakeRequest("/api/state", cookies={"session_id": self.token})
        self.assertEqual(run_middleware(auth.auth_middleware, request).status_code, 401)

    def test_an_expired_absolute_session_is_discarded(self):
        state.active_sessions[self.token]["created"] = time.time() - config.SESSION_MAX_AGE_SECS - 1
        run_middleware(auth.auth_middleware, FakeRequest("/api/state", cookies={"session_id": self.token}))
        self.assertNotIn(self.token, state.active_sessions)

    def test_a_session_inside_its_lifetime_is_allowed(self):
        state.active_sessions[self.token]["created"] = time.time() - config.SESSION_MAX_AGE_SECS + 60
        request = FakeRequest("/api/state", cookies={"session_id": self.token})
        self.assertEqual(run_middleware(auth.auth_middleware, request), "passed through")

    def test_the_session_lifetime_default_is_twelve_hours(self):
        self.assertEqual(config.SESSION_MAX_AGE_SECS, 12 * 3600)

    def test_the_middleware_records_the_acting_username(self):
        seen = {}

        async def call_next(_request):
            seen["actor"] = auth.current_actor.get()
            return _support._PassedThroughResponse("ok")

        import asyncio
        request = FakeRequest("/api/state", cookies={"session_id": self.token})
        asyncio.run(auth.auth_middleware(request, call_next))
        self.assertEqual(seen["actor"], "admin")


if __name__ == "__main__":
    unittest.main()
