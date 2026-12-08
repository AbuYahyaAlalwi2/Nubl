from __future__ import annotations

import hashlib
import socket
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.request import urlopen

from nubl.core.database import Database
from nubl.core.hosts import normalize_scope_pattern
from nubl.core.policies import MAX_SCOPE_CANDIDATES, extract_scope_candidates
from nubl.core.scope import ScopeDenied, ScopeEnforcer, host_matches, normalize_host


class PolicyIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Local test", "https://example.test/policy")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def test_policy_snapshot_hashes_deduplicates_and_versions_content(self):
        content = "In scope: https://api.example.test\r\n"
        first = self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", content)
        duplicate = self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", content)
        revised = self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", content + "Updated\n")
        self.assertFalse(first["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(first["id"], duplicate["id"])
        self.assertEqual(first["content_sha256"], hashlib.sha256(content.encode("utf-8")).hexdigest())
        self.assertNotEqual(first["content_sha256"], revised["content_sha256"])
        self.assertEqual(len(self.db.list_policies(self.program_id)), 2)
        self.assertNotIn("content", self.db.list_policies(self.program_id)[0])

    def test_policy_review_flag_is_audited(self):
        snapshot = self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", "Scope text")
        self.assertTrue(self.db.mark_policy_reviewed(snapshot["id"]))
        self.assertTrue(self.db.mark_policy_reviewed(snapshot["id"], False))
        self.assertFalse(self.db.mark_policy_reviewed(999999))
        events = [r["event_type"] for r in self.db._conn.execute("SELECT event_type FROM audit_log")]
        self.assertIn("policy.reviewed", events)
        self.assertIn("policy.review_reopened", events)

    def test_policy_source_rejects_credentials_query_fragment_and_bad_content(self):
        for url in (
            "https://user:pass@example.test/policy",
            "https://example.test/policy?token=private",
            "https://example.test/policy#section",
            "file:///tmp/policy.txt",
        ):
            with self.subTest(url=url), self.assertRaises(ValueError):
                self.db.add_policy_snapshot(self.program_id, url, "Policy text")
        for content in ("", "  \n", "x" * 2_000_001):
            with self.subTest(size=len(content)), self.assertRaises(ValueError):
                self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", content)

    def test_policy_parser_extracts_candidates_with_line_numbers_and_dedupes(self):
        text = (
            "Scope: *.Example.test and https://api.example.test/v1\r\n"
            "Out of scope: legacy.example.org\n"
            "Example: *.example.test appears again.\n"
        )
        candidates = extract_scope_candidates(text)
        self.assertEqual([(c.host, c.line_number) for c in candidates], [
            ("*.example.test", 1),
            ("api.example.test", 1),
            ("legacy.example.org", 2),
        ])
        # The parser does not interpret policy language: excluded items are still candidates.
        self.assertFalse(hasattr(candidates[2], "scope_status"))

    def test_parser_enforces_size_and_candidate_limits(self):
        with self.assertRaises(ValueError):
            extract_scope_candidates("x" * 2_000_001)
        text = "\n".join(f"host{i}.example.test" for i in range(MAX_SCOPE_CANDIDATES + 1))
        with self.assertRaises(ValueError):
            extract_scope_candidates(text)
        with self.assertRaises(TypeError):
            extract_scope_candidates(b"not text")  # type: ignore[arg-type]

    def test_policy_parser_and_snapshot_use_no_network(self):
        blocked = AssertionError("network access is not allowed in policy import")
        with patch.object(socket, "getaddrinfo", side_effect=blocked), \
             patch.object(socket, "create_connection", side_effect=blocked), \
             patch("urllib.request.urlopen", side_effect=blocked):
            self.db.add_policy_snapshot(self.program_id, "https://example.test/policy", "api.example.test")
            self.assertEqual(extract_scope_candidates("api.example.test")[0].host, "api.example.test")

    def test_scope_pattern_validation_and_matching(self):
        self.assertEqual(normalize_scope_pattern("*.Example.test."), "*.example.test")
        self.assertTrue(host_matches("*.example.test", "api.example.test"))
        self.assertFalse(host_matches("*.example.test", "example.test"))
        self.assertFalse(host_matches("*.example.test", "example.test.attacker.invalid"))
        for bad in ("**.example.test", "https://example.test", "example.test:8080", "127.0.0.1", "localhost"):
            with self.subTest(pattern=bad), self.assertRaises(ScopeDenied):
                normalize_scope_pattern(bad)

    def test_target_validation_rejects_nonstandard_ports_credentials_and_ips(self):
        self.assertEqual(normalize_host("https://api.example.test:443/v1"), "api.example.test")
        self.assertEqual(normalize_host("http://api.example.test:80/v1"), "api.example.test")
        for target in (
            "https://api.example.test:8443/v1",
            "http://api.example.test:443/v1",
            "api.example.test:8443",
            "https://user:pass@api.example.test",
            "https://127.0.0.1/",
            "https://[::1]/",
            "localhost",
        ):
            with self.subTest(target=target), self.assertRaises(ScopeDenied):
                normalize_host(target)

    def test_assets_are_normalized_and_never_created_from_policy_as_in_scope(self):
        asset_id = self.db.add_asset(self.program_id, "*.Example.test.", "needs_review", "Needs human review")
        self.assertEqual(self.db.list_assets(self.program_id)[0]["id"], asset_id)
        item = self.db.list_assets(self.program_id)[0]
        self.assertEqual(item["host"], "*.example.test")
        self.assertEqual(item["scope_status"], "needs_review")
        with self.assertRaises(ScopeDenied):
            self.db.add_asset(self.program_id, "https://example.test", "in_scope")
        with self.assertRaises(ValueError):
            self.db.add_asset(self.program_id, "api.example.test", "approved")

    def test_scope_enforcer_denies_nonstandard_target_port(self):
        from datetime import datetime, timedelta, timezone
        import uuid

        now = datetime.now(timezone.utc)
        capability_id = f"policy-test-{uuid.uuid4()}"
        self.db.create_capability({
            "id": capability_id, "program_id": self.program_id,
            "allowed_hosts": ["*.example.test"], "allowed_actions": ["http_get"],
            "category": "active-safe", "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(hours=1)).isoformat(), "max_rps": 0.5,
            "max_concurrency": 1, "source_url": "https://example.test/policy",
            "approved": True, "approved_at": now.isoformat(),
        })
        with self.assertRaises(ScopeDenied):
            ScopeEnforcer(self.db).require(capability_id, "https://api.example.test:8443/", "http_get")


if __name__ == "__main__":
    unittest.main()
