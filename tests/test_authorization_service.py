from __future__ import annotations

import socket
import threading
import time
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

import pytest

from nubl.core.authorization import AuthorizationService
from nubl.core.database import Database
from nubl.core.scope_errors import ScopeDenied


def capability(program_id: int, **overrides):
    now = datetime.now(timezone.utc)
    value = {
        "id": "authz-cap",
        "program_id": program_id,
        "allowed_hosts": ["*.example.test"],
        "excluded_hosts": ["blocked.example.test"],
        "allowed_actions": ["http_get"],
        "category": "active-safe",
        "starts_at": (now - timedelta(minutes=1)).isoformat(),
        "expires_at": (now + timedelta(minutes=1)).isoformat(),
        "max_rps": 1.0,
        "max_concurrency": 1,
        "source_url": "https://example.test/policy",
        "approved": True,
    }
    value.update(overrides)
    return value


@pytest.fixture
def db(tmp_path):
    database = Database(tmp_path / "authz.sqlite3")
    yield database
    database.close()


def setup(db, *, assets=(('api.example.test', 'in_scope'),), **overrides):
    program_id = db.add_program("Example")
    for host, status in assets:
        db.add_asset(program_id, host, status, "fixture")
    db.create_capability(capability(program_id, **overrides))
    return program_id


def test_allows_only_when_capability_and_real_asset_are_valid(db):
    setup(db)
    decision = AuthorizationService(db).decide(
        "authz-cap", "https://api.example.test/v1", "http_get", "active-safe"
    )
    assert decision.allowed is True
    assert decision.target_host == "api.example.test"
    assert decision.program_id == 1


def test_capability_flags_alone_do_not_authorize_missing_or_review_asset(db):
    setup(db, assets=())
    service = AuthorizationService(db)
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe").allowed

    db2 = Database(":memory:")
    try:
        setup(db2, assets=(("api.example.test", "needs_review"),))
        assert not AuthorizationService(db2).decide(
            "authz-cap", "api.example.test", "http_get", "active-safe"
        ).allowed
    finally:
        db2.close()


def test_out_of_scope_asset_and_program_are_denied(db):
    setup(db, assets=(("api.example.test", "out_of_scope"),))
    assert not AuthorizationService(db).decide(
        "authz-cap", "api.example.test", "http_get", "active-safe"
    ).allowed

    # The capability's allowed-host flag cannot authorize an asset recorded for
    # another program.
    other = db.add_program("Other")
    db.add_asset(other, "api.example.test", "in_scope", "other program")
    assert not AuthorizationService(db).decide(
        "authz-cap", "api.example.test", "http_get", "active-safe"
    ).allowed


def test_exclusion_wins_over_capability_and_asset(db):
    setup(db, assets=(("blocked.example.test", "in_scope"),))
    decision = AuthorizationService(db).decide(
        "authz-cap", "blocked.example.test", "http_get", "active-safe"
    )
    assert not decision.allowed
    assert "مستثنى" in decision.reason


def test_approval_status_expiry_revocation_and_action_are_live_data(db):
    setup(db)
    service = AuthorizationService(db)
    now = datetime.now(timezone.utc)
    assert service.decide("authz-cap", "api.example.test", "http_get", "active-safe", now=now).allowed

    with db.transaction() as conn:
        conn.execute("UPDATE capabilities SET approved=0 WHERE id='authz-cap'")
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe", now=now).allowed
    with db.transaction() as conn:
        conn.execute("UPDATE capabilities SET approved=1, status='revoked' WHERE id='authz-cap'")
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe", now=now).allowed

    with db.transaction() as conn:
        conn.execute("UPDATE capabilities SET status='active', expires_at=? WHERE id='authz-cap'", ((now - timedelta(seconds=1)).isoformat(),))
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe", now=now).allowed

    with db.transaction() as conn:
        conn.execute("UPDATE capabilities SET expires_at=? WHERE id='authz-cap'", ((now + timedelta(minutes=1)).isoformat(),))
    assert not service.decide("authz-cap", "api.example.test", "delete_record", "active-safe", now=now).allowed


def test_category_must_match_and_disabled_categories_fail_closed(db):
    setup(db, category="active-safe")
    service = AuthorizationService(db)
    assert not service.decide("authz-cap", "api.example.test", "http_get", "passive").allowed
    assert not service.decide("authz-cap", "api.example.test", "http_get", "intrusive").allowed
    assert not service.decide("authz-cap", "api.example.test", "http_get", "state-changing").allowed


def test_malformed_persisted_data_is_denied_and_require_raises(db):
    setup(db)
    with db.transaction() as conn:
        conn.execute("UPDATE capabilities SET allowed_hosts_json=? WHERE id='authz-cap'", ('["*.example.test", 7]',))
    service = AuthorizationService(db)
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe").allowed
    with pytest.raises(ScopeDenied):
        service.require("authz-cap", "api.example.test", "http_get", "active-safe")


def test_no_network_activity_is_needed(db):
    setup(db)
    with patch.object(socket, "getaddrinfo", side_effect=AssertionError("network")), \
         patch.object(socket, "create_connection", side_effect=AssertionError("network")):
        assert AuthorizationService(db).decide(
            "authz-cap", "api.example.test", "http_get", "active-safe"
        ).allowed


def test_naive_time_invalid_target_and_missing_capability_fail_closed(db):
    setup(db)
    service = AuthorizationService(db)
    now = datetime.now()
    assert not service.decide("authz-cap", "api.example.test", "http_get", "active-safe", now=now).allowed
    assert not service.decide("missing", "api.example.test", "http_get", "active-safe").allowed
    assert not service.decide("authz-cap", "https://api.example.test:8443", "http_get", "active-safe").allowed


@pytest.mark.parametrize(
    ("column", "value"),
    [
        ("allowed_actions_json", '["http_get", null]'),
        ("source_url", "not-a-url"),
        ("max_rps", "NaN"),
        ("max_concurrency", 0),
    ],
)
def test_corrupt_capability_fields_fail_closed(db, column, value):
    setup(db)
    with db.transaction() as conn:
        conn.execute(f"UPDATE capabilities SET {column}=? WHERE id='authz-cap'", (value,))
    assert not AuthorizationService(db).decide(
        "authz-cap", "api.example.test", "http_get", "active-safe"
    ).allowed


def test_malformed_asset_after_valid_matching_asset_is_not_hidden(db):
    program_id = setup(db, assets=(('api.example.test', 'in_scope'),))
    with db.transaction() as conn:
        conn.execute(
            "INSERT INTO assets(program_id,host,scope_status,notes,created_at) VALUES(?,?,?,?,?)",
            (program_id, "bad host", "in_scope", "corrupt", datetime.now(timezone.utc).isoformat()),
        )
    assert not AuthorizationService(db).decide(
        "authz-cap", "api.example.test", "http_get", "active-safe"
    ).allowed


def test_capability_and_assets_are_one_snapshot_against_second_connection(tmp_path, monkeypatch):
    path = tmp_path / "race.sqlite3"
    db = Database(path)
    writer_db = Database(path)
    try:
        setup(db)
        entered = threading.Event()
        release = threading.Event()
        original = AuthorizationService._validate_assets

        def paused(rows, program_id):
            entered.set()
            assert release.wait(2)
            return original(rows, program_id)

        monkeypatch.setattr(AuthorizationService, "_validate_assets", staticmethod(paused))
        result = {}
        decision_thread = threading.Thread(
            target=lambda: result.setdefault(
                "decision",
                AuthorizationService(db).decide(
                    "authz-cap", "api.example.test", "http_get", "active-safe"
                ),
            )
        )
        decision_thread.start()
        assert entered.wait(2)

        writer_done = threading.Event()

        def writer():
            with writer_db.transaction() as conn:
                conn.execute("UPDATE capabilities SET approved=0 WHERE id='authz-cap'")
            writer_done.set()

        writer_thread = threading.Thread(target=writer)
        writer_thread.start()
        time.sleep(0.1)
        assert not writer_done.is_set(), "writer must wait for the authorization snapshot"
        release.set()
        decision_thread.join(2)
        writer_thread.join(2)
        assert result["decision"].allowed
        assert writer_done.is_set()
    finally:
        db.close()
        writer_db.close()
