from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

from nubl.core.database import Database
from nubl.core.scope import ScopeDenied, ScopeEnforcer


def capability_data(program_id: int, capability_id: str = "cap-exclusions", **overrides):
    now = datetime.now(timezone.utc)
    data = {
        "id": capability_id,
        "program_id": program_id,
        "allowed_hosts": ["*.example.test"],
        "excluded_hosts": ["blocked.example.test"],
        "allowed_actions": ["http_get"],
        "category": "active-safe",
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(hours=1)).isoformat(),
        "max_rps": 1.0,
        "max_concurrency": 1,
        "source_url": "https://example.test/policy",
        "approved": True,
    }
    data.update(overrides)
    return data


def test_exclusions_are_persisted_and_deny_before_allowed_wildcard(tmp_path):
    db = Database(tmp_path / "scope.sqlite3")
    try:
        program_id = db.add_program("Example")
        db.create_capability(capability_data(program_id))
        restored = db.get_capability("cap-exclusions")
        assert restored["excluded_hosts"] == ["blocked.example.test"]

        enforcer = ScopeEnforcer(db)
        assert enforcer.require("cap-exclusions", "api.example.test", "http_get")["id"] == "cap-exclusions"
        with pytest.raises(ScopeDenied, match="مستثنى"):
            enforcer.require("cap-exclusions", "blocked.example.test", "http_get")
    finally:
        db.close()


def test_wildcard_exclusion_also_has_priority(tmp_path):
    db = Database(tmp_path / "scope.sqlite3")
    try:
        program_id = db.add_program("Example")
        db.create_capability(
            capability_data(program_id, excluded_hosts=["*.blocked.example.test"])
        )
        enforcer = ScopeEnforcer(db)
        with pytest.raises(ScopeDenied, match="مستثنى"):
            enforcer.require("cap-exclusions", "api.blocked.example.test", "http_get")
        assert enforcer.require("cap-exclusions", "api.other.example.test", "http_get")["id"] == "cap-exclusions"
    finally:
        db.close()


def test_old_database_is_migrated_without_losing_existing_capability(tmp_path):
    path = tmp_path / "old.sqlite3"
    with sqlite3.connect(path) as conn:
        conn.executescript(
            """
            CREATE TABLE programs (id INTEGER PRIMARY KEY, name TEXT NOT NULL,
                platform_url TEXT, created_at TEXT NOT NULL);
            CREATE TABLE capabilities (
                id TEXT PRIMARY KEY, program_id INTEGER NOT NULL,
                allowed_hosts_json TEXT NOT NULL, allowed_actions_json TEXT NOT NULL,
                category TEXT NOT NULL, starts_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                max_rps REAL NOT NULL, max_concurrency INTEGER NOT NULL,
                source_url TEXT NOT NULL, approved INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL,
                approved_at TEXT, revoked_at TEXT
            );
            INSERT INTO programs VALUES (1, 'Existing', NULL, '2026-01-01T00:00:00+00:00');
            INSERT INTO capabilities VALUES
                ('old-cap', 1, '["*.example.test"]', '["http_get"]', 'active-safe',
                 '2026-01-01T00:00:00+00:00', '2030-01-01T00:00:00+00:00',
                 1.0, 1, 'https://example.test/policy', 1, 'active',
                 '2026-01-01T00:00:00+00:00', NULL, NULL);
            """
        )

    db = Database(path)
    try:
        assert db.list_programs()[0]["name"] == "Existing"
        restored = db.get_capability("old-cap")
        assert restored["allowed_hosts"] == ["*.example.test"]
        assert restored["excluded_hosts"] == []
        assert ScopeEnforcer(db).require("old-cap", "api.example.test", "http_get")["id"] == "old-cap"
        columns = {row[1] for row in db._conn.execute("PRAGMA table_info(capabilities)")}
        assert "excluded_hosts_json" in columns
    finally:
        db.close()


def test_corrupt_exclusion_json_is_denied_closed(tmp_path):
    db = Database(tmp_path / "scope.sqlite3")
    try:
        program_id = db.add_program("Example")
        db.create_capability(capability_data(program_id))
        with db.transaction() as conn:
            conn.execute(
                "UPDATE capabilities SET excluded_hosts_json=? WHERE id=?",
                ("{not-json", "cap-exclusions"),
            )
        with pytest.raises(ScopeDenied, match="تعذر التحقق"):
            ScopeEnforcer(db).require("cap-exclusions", "api.example.test", "http_get")
    finally:
        db.close()


def test_malformed_exclusion_shape_is_denied_closed():
    class FakeDatabase:
        def get_capability(self, _capability_id):
            now = datetime.now(timezone.utc)
            return capability_data(
                1,
                excluded_hosts={"not": "a list"},
                starts_at=(now - timedelta(minutes=1)).isoformat(),
                expires_at=(now + timedelta(minutes=1)).isoformat(),
            )

    with pytest.raises(ScopeDenied):
        ScopeEnforcer(FakeDatabase()).require("cap-exclusions", "api.example.test", "http_get")
