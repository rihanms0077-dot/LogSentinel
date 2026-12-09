"""Stage 7 tests: rate limiting."""

import os
import sys
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import test_app
from app import ratelimit

BAD = {"identity": "nobody", "password": "wrong-password-1"}


class RateLimitTests(test_app.AppTestCase):
    ratelimit_enabled = True

    def setUp(self):
        super().setUp()
        ratelimit.reset()

    def test_login_floods_get_429_with_retry_after(self):
        for _ in range(30):
            self.assertEqual(self.client.post("/login", data=BAD).status_code, 200)
        response = self.client.post("/login", data=BAD)
        self.assertEqual(response.status_code, 429)
        self.assertIn(b"Too many requests", response.data)
        self.assertGreater(int(response.headers["Retry-After"]), 0)

    def test_get_requests_are_never_counted(self):
        for _ in range(60):
            self.assertEqual(self.client.get("/login").status_code, 200)

    def test_limits_are_separate_per_action_and_per_visitor(self):
        for _ in range(30):
            self.client.post("/login", data=BAD)
        self.assertEqual(self.client.post("/login", data=BAD).status_code, 429)
        other = self.app.test_client()
        response = other.post("/login", data=BAD, environ_overrides={"REMOTE_ADDR": "10.9.9.9"})
        self.assertEqual(response.status_code, 200)               # another visitor is fine
        self.assertNotEqual(self.client.get("/register").status_code, 429)

    def test_window_expires(self):
        clock = [1000.0]
        with mock.patch("app.ratelimit.time.monotonic", lambda: clock[0]):
            for _ in range(30):
                self.client.post("/login", data=BAD)
            self.assertEqual(self.client.post("/login", data=BAD).status_code, 429)
            clock[0] += 601
            self.assertEqual(self.client.post("/login", data=BAD).status_code, 200)

    def test_upload_limit_applies_to_admin_too(self):
        admin = self.new_client("alice")
        for _ in range(12):
            self.assertNotEqual(self.upload(admin, self.sample_bytes()).status_code, 429)
        self.assertEqual(self.upload(admin, self.sample_bytes()).status_code, 429)

    def test_forged_forwarded_header_cannot_dodge_the_limit(self):
        for _ in range(30):
            self.client.post("/login", data=BAD, headers={"X-Forwarded-For": "1.2.3.4"})
        response = self.client.post("/login", data=BAD, headers={"X-Forwarded-For": "5.6.7.8"})
        self.assertEqual(response.status_code, 429)              # header ignored unless TRUST_PROXY

    def test_can_be_switched_off(self):
        self.app.config["RATELIMIT_ENABLED"] = False
        for _ in range(40):
            self.assertEqual(self.client.post("/login", data=BAD).status_code, 200)


class BehindProxyTests(test_app.AppTestCase):
    ratelimit_enabled = True

    def test_proxy_header_used_only_when_trusted(self):
        ratelimit.reset()
        self.app.config["TRUST_PROXY"] = True
        from app import create_app
        app = create_app({**self.app.config, "TRUST_PROXY": True})
        client = app.test_client()
        for _ in range(30):
            client.post("/login", data=BAD, headers={"X-Forwarded-For": "1.2.3.4"})
        self.assertEqual(client.post("/login", data=BAD, headers={"X-Forwarded-For": "1.2.3.4"}).status_code, 429)
        self.assertEqual(client.post("/login", data=BAD, headers={"X-Forwarded-For": "5.6.7.8"}).status_code, 200)


if __name__ == "__main__":
    unittest.main()
