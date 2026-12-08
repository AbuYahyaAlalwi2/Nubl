from __future__ import annotations

import math
import unittest
from datetime import datetime, timedelta, timezone

from nubl.core.scope import ScopeDenied, ScopeEnforcer


class FakeDatabase:
    def __init__(self, capability):
        self.capability = capability

    def get_capability(self, capability_id):
        return self.capability


def valid_capability(**overrides):
    now = datetime.now(timezone.utc)
    capability = {
        "id": "hardening-test",
        "status": "active",
        "approved": True,
        "category": "active-safe",
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=1)).isoformat(),
        "allowed_actions": ["http_get"],
        "allowed_hosts": ["*.example.test"],
        "source_url": "https://example.test/policy",
        "max_rps": 1.0,
        "max_concurrency": 1,
    }
    capability.update(overrides)
    return capability


class ScopeHardeningTests(unittest.TestCase):
    def assert_denied(self, capability, *, now=None):
        with self.assertRaises(ScopeDenied):
            ScopeEnforcer(FakeDatabase(capability)).require(
                "hardening-test", "api.example.test", "http_get", now=now
            )

    def test_naive_caller_time_is_denied_instead_of_using_local_timezone(self):
        self.assert_denied(valid_capability(), now=datetime.now())

    def test_malformed_capability_shape_is_fail_closed(self):
        for field, value in (
            ("allowed_actions", "http_get"),
            ("allowed_hosts", "*.example.test"),
            ("allowed_actions", ["http_get", None]),
            ("allowed_hosts", ["*.example.test", None]),
            ("source_url", None),
            ("category", None),
            ("starts_at", "not-a-time"),
            ("expires_at", "2026-01-01T00:00:00"),
        ):
            with self.subTest(field=field, value=value):
                self.assert_denied(valid_capability(**{field: value}))

    def test_reversed_capability_window_is_denied(self):
        now = datetime.now(timezone.utc)
        self.assert_denied(
            valid_capability(starts_at=(now + timedelta(minutes=1)).isoformat(),
                             expires_at=(now - timedelta(minutes=1)).isoformat()),
            now=now,
        )

    def test_nonfinite_or_nonpositive_rates_are_denied(self):
        for rate in (math.nan, math.inf, -math.inf, 0, -0.1):
            with self.subTest(max_rps=rate):
                self.assert_denied(valid_capability(max_rps=rate))

    def test_boolean_or_invalid_concurrency_is_denied(self):
        for concurrency in (True, False, 0, -1, 1.5, math.inf):
            with self.subTest(max_concurrency=concurrency):
                self.assert_denied(valid_capability(max_concurrency=concurrency))

    def test_valid_timezone_aware_capability_remains_allowed(self):
        now = datetime.now(timezone.utc)
        result = ScopeEnforcer(FakeDatabase(valid_capability())).require(
            "hardening-test", "api.example.test", "http_get", now=now
        )
        self.assertEqual(result["id"], "hardening-test")

    def test_database_decode_failure_is_denied(self):
        class BrokenDatabase:
            def get_capability(self, capability_id):
                raise ValueError("malformed JSON")

        with self.assertRaises(ScopeDenied):
            ScopeEnforcer(BrokenDatabase()).require(
                "hardening-test", "api.example.test", "http_get"
            )


if __name__ == "__main__":
    unittest.main()
