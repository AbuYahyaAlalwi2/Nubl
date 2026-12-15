import dataclasses
import unittest
from datetime import UTC, datetime, timedelta

from core.runner.capability import (
    CapabilityRefused,
    SlidingWindowRateLimiter,
    TechniqueClass,
    authorize_capability,
    issue_capability,
    require_capability,
)


class CapabilityTests(unittest.TestCase):
    def setUp(self):
        self.key = b"test-only-hmac-key-material-32-bytes!"
        self.now = datetime(2026, 12, 9, 18, 30, tzinfo=UTC)
        self.limiter = SlidingWindowRateLimiter()
        self.capability = self.make_capability()

    def make_capability(self, **overrides):
        values = {
            "program_id": "hackerone:sample",
            "asset_pattern": "*.target.example",
            "technique_class": TechniqueClass.ACTIVE_SAFE,
            "rate_limit": "5 req/s",
            "issued_by": "user:test",
            "policy_snapshot_hash": "sha256:" + "a" * 64,
            "signing_key": self.key,
            "issued_at": self.now - timedelta(seconds=1),
            "expires_at": self.now + timedelta(minutes=5),
        }
        values.update(overrides)
        return issue_capability(**values)

    def test_expired_capability_is_refused(self):
        capability = self.make_capability(
            issued_at=self.now - timedelta(minutes=2),
            expires_at=self.now - timedelta(seconds=1),
        )
        with self.assertRaises(CapabilityRefused) as caught:
            authorize_capability(
                capability,
                self.key,
                "api.target.example",
                TechniqueClass.ACTIVE_SAFE,
                self.limiter,
                now=self.now,
            )
        self.assertEqual(caught.exception.reason, "expired")

    def test_wrong_asset_is_refused(self):
        with self.assertRaises(CapabilityRefused) as caught:
            authorize_capability(
                self.capability,
                self.key,
                "outside.example",
                TechniqueClass.ACTIVE_SAFE,
                self.limiter,
                now=self.now,
            )
        self.assertEqual(caught.exception.reason, "asset_out_of_scope")

    def test_wrong_technique_class_is_refused(self):
        with self.assertRaises(CapabilityRefused) as caught:
            authorize_capability(
                self.capability,
                self.key,
                "api.target.example",
                TechniqueClass.TIER3,
                self.limiter,
                now=self.now,
            )
        self.assertEqual(caught.exception.reason, "wrong_technique_class")

    def test_tampered_signature_is_refused(self):
        tampered = dataclasses.replace(
            self.capability,
            asset_pattern="*.other.example",
        )
        with self.assertRaises(CapabilityRefused) as caught:
            authorize_capability(
                tampered,
                self.key,
                "api.other.example",
                TechniqueClass.ACTIVE_SAFE,
                self.limiter,
                now=self.now,
            )
        self.assertEqual(caught.exception.reason, "invalid_signature")

    def test_rate_limit_is_enforced_in_sliding_window(self):
        capability = self.make_capability(rate_limit="1 req/s")
        authorize_capability(
            capability,
            self.key,
            "api.target.example",
            TechniqueClass.ACTIVE_SAFE,
            self.limiter,
            now=self.now,
        )
        with self.assertRaises(CapabilityRefused) as caught:
            authorize_capability(
                capability,
                self.key,
                "api.target.example",
                TechniqueClass.ACTIVE_SAFE,
                self.limiter,
                now=self.now + timedelta(milliseconds=100),
            )
        self.assertEqual(caught.exception.reason, "rate_limit_exceeded")

    def test_valid_capability_accepts_in_scope_wildcard_host(self):
        authorize_capability(
            self.capability,
            self.key,
            "https://api.target.example/path",
            TechniqueClass.ACTIVE_SAFE,
            self.limiter,
            now=self.now,
        )

    def test_decorator_refuses_before_invoking_protected_function(self):
        invoked = []

        @require_capability(
            capability_provider=lambda: self.capability,
            signing_key_provider=lambda: self.key,
            technique=TechniqueClass.ACTIVE_SAFE,
            rate_limiter=self.limiter,
        )
        async def protected_request(asset):
            invoked.append(asset)

        with self.assertRaises(CapabilityRefused):
            import asyncio

            asyncio.run(protected_request("outside.example"))
        self.assertEqual(invoked, [])


if __name__ == "__main__":
    unittest.main()
