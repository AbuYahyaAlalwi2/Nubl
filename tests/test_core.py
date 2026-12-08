from __future__ import annotations

import hashlib
import tempfile
import threading
import time
import uuid
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from nubl.core.database import Database
from nubl.core.evidence import EvidenceStore
from nubl.core.jobs import JobManager
from nubl.core.scope import ScopeDenied, ScopeEnforcer, host_matches, normalize_host


class NublCoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db = Database(self.root / "test.sqlite3")
        self.program_id = self.db.add_program("Example program", "https://example.test/policy")

    def tearDown(self):
        self.db.close()
        self.tmp.cleanup()

    def grant(self, *, approved=True, expires=None, hosts=None, actions=None, category="active-safe"):
        now = datetime.now(timezone.utc)
        capability_id = f"test-{uuid.uuid4()}"
        self.db.create_capability({
            "id": capability_id, "program_id": self.program_id,
            "allowed_hosts": hosts or ["*.example.test"], "allowed_actions": actions or ["http_get"],
            "category": category, "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (expires or now + timedelta(hours=1)).isoformat(),
            "max_rps": 0.5, "max_concurrency": 1, "source_url": "https://example.test/rules",
            "approved": approved, "approved_at": now.isoformat() if approved else None,
        })
        return capability_id

    def test_database_initializes_and_records_program(self):
        self.assertEqual(self.db.list_programs()[0]["name"], "Example program")

    def test_capability_accepts_matching_subdomain(self):
        cap = self.grant()
        result = ScopeEnforcer(self.db).require(cap, "https://api.example.test/v1", "http_get")
        self.assertEqual(result["id"], cap)

    def test_capability_rejects_apex_for_subdomain_wildcard(self):
        cap = self.grant()
        with self.assertRaises(ScopeDenied):
            ScopeEnforcer(self.db).require(cap, "example.test", "http_get")

    def test_capability_rejects_unapproved_expired_or_wrong_action(self):
        enforcer = ScopeEnforcer(self.db)
        cap = self.grant(approved=False)
        with self.assertRaises(ScopeDenied):
            enforcer.require(cap, "api.example.test", "http_get")
        cap2 = self.grant(expires=datetime.now(timezone.utc) - timedelta(seconds=1))
        with self.assertRaises(ScopeDenied):
            enforcer.require(cap2, "api.example.test", "http_get")
        cap3 = self.grant(actions=["http_get"])
        with self.assertRaises(ScopeDenied):
            enforcer.require(cap3, "api.example.test", "delete_record")

    def test_intrusive_and_state_changing_are_disabled(self):
        for category in ("intrusive", "state-changing"):
            cap = self.grant(category=category)
            with self.assertRaises(ScopeDenied):
                ScopeEnforcer(self.db).require(cap, "api.example.test", "http_get")

    def test_ip_and_embedded_credentials_are_rejected(self):
        with self.assertRaises(ScopeDenied):
            normalize_host("127.0.0.1")
        with self.assertRaises(ScopeDenied):
            normalize_host("https://user:pass@example.test")

    def test_wildcard_does_not_match_suffix_attack(self):
        self.assertTrue(host_matches("*.example.test", "a.example.test"))
        self.assertFalse(host_matches("*.example.test", "example.test"))
        self.assertFalse(host_matches("*.example.test", "example.test.attacker.invalid"))

    def test_evidence_is_content_addressed_and_verifiable(self):
        store = EvidenceStore(self.root / "evidence", self.db)
        content = b"public test evidence\n"
        item = store.save(content, kind="note", tool_name="unit-test", tool_version="1")
        self.assertEqual(item["sha256"], hashlib.sha256(content).hexdigest())
        self.assertTrue(store.verify(item))
        self.assertTrue(Path(item["file_path"]).exists())
        self.assertEqual(len(self.db.list_evidence()), 1)

    def test_evidence_rejects_invalid_sensitivity_and_non_bytes(self):
        store = EvidenceStore(self.root / "evidence", self.db)
        with self.assertRaises(ValueError):
            store.save(b"x", kind="note", tool_name="test", tool_version="1", sensitivity="secret")
        with self.assertRaises(TypeError):
            store.save("not bytes", kind="note", tool_name="test", tool_version="1")

    def test_emergency_stop_blocks_new_jobs_until_reset(self):
        manager = JobManager(self.db)
        try:
            started = threading.Event()
            def cooperative_worker(cancel):
                started.set()
                cancel.wait(2)
                return "stopped"

            run_id = manager.start_local("cooperative test", cooperative_worker)
            self.assertTrue(started.wait(1))
            self.assertEqual(manager.emergency_stop(), 1)
            with self.assertRaises(RuntimeError):
                manager.start_local("blocked", lambda cancel: None)
            deadline = time.time() + 2
            while time.time() < deadline and any(r["status"] == "running" for r in self.db.list_runs()):
                time.sleep(0.01)
            manager.reset_emergency_stop()
            self.assertFalse(manager.stopped)
            statuses = {run["id"]: run["status"] for run in self.db.list_runs()}
            self.assertEqual(statuses[run_id], "cancelled")
        finally:
            manager.close()

    def test_revoked_capability_is_rejected(self):
        cap = self.grant()
        self.assertTrue(self.db.revoke_capability(cap))
        with self.assertRaises(ScopeDenied):
            ScopeEnforcer(self.db).require(cap, "api.example.test", "http_get")


if __name__ == "__main__":
    unittest.main()
