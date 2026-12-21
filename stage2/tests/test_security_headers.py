"""The dashboard sends browser hardening headers on every response."""

import unittest

import _support  # noqa: F401  (puts stage2 on the path)

try:
    from fastapi.testclient import TestClient
except Exception:  # httpx missing
    TestClient = None


@unittest.skipIf(TestClient is None, "fastapi test client needs httpx")
class SecurityHeadersTests(unittest.TestCase):
    def setUp(self):
        import stage2
        self.stage2 = stage2
        self.client = TestClient(stage2.app)

    def test_a_static_file_carries_every_header(self):
        response = self.client.get("/static/base.css")
        for name, value in self.stage2.SECURITY_HEADERS.items():
            self.assertEqual(response.headers.get(name), value)

    def test_an_unauthenticated_api_response_carries_every_header(self):
        response = self.client.get("/api/version")
        self.assertEqual(response.status_code, 401)
        for name, value in self.stage2.SECURITY_HEADERS.items():
            self.assertEqual(response.headers.get(name), value)

    def test_the_page_cannot_be_framed(self):
        response = self.client.get("/static/base.css")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])


if __name__ == "__main__":
    unittest.main()
