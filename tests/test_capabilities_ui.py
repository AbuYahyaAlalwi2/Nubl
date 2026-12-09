from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from nubl.core.database import Database

try:
    from PySide6.QtWidgets import QApplication, QMessageBox
    from nubl.ui.main_window import MainWindow
except ImportError:  # pragma: no cover - optional GUI dependency
    QApplication = None


def capability(program_id: int, **overrides):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    value = {
        "id": "local-test-cap",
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
        "approved": False,
        "status": "active",
    }
    value.update(overrides)
    return value


def test_capability_input_is_fail_closed_and_audit_is_transactional(tmp_path: Path):
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        program = db.add_program("Example")
        with pytest.raises(ValueError):
            db.create_capability(capability(program, allowed_hosts=["*.example.test", "not a host"]))
        assert db.list_capabilities() == []

        db.create_capability(capability(program))
        assert db.approve_capability("local-test-cap") is True
        assert db.approve_capability("local-test-cap") is False
        assert db.revoke_capability("local-test-cap") is True
        item = db.get_capability("local-test-cap")
        assert item["approved"] == 1
        assert item["status"] == "revoked"
        events = [row[0] for row in db._conn.execute("SELECT event_type FROM audit_log ORDER BY id").fetchall()]
        assert events[-3:] == ["capability.created", "capability.approved", "capability.revoked"]
    finally:
        db.close()


@pytest.mark.parametrize("source_url", [
    "https://example.test/policy%25ZZ",
    "https://example.test/policy%250a",
    "https://example.test/policy%255c",
    "https://example.test/policy%2520",
    "HTTPS://example.test/policy",
    "https://example.test/policy?",
    "https://bücher.example/policy",
    "https://example.test/" + "a" * 2028,
])
def test_database_create_capability_enforces_new_source_policy(tmp_path: Path, source_url: str):
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        program = db.add_program("Example")
        with pytest.raises(ValueError):
            db.create_capability(capability(program, source_url=source_url))
        assert db.list_capabilities() == []
    finally:
        db.close()


def test_database_create_capability_preserves_trimmed_valid_source_and_legacy_reads(tmp_path: Path):
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        program = db.add_program("Example")
        db.create_capability(capability(program, source_url="  https://example.test/policy  "))
        assert db.get_capability("local-test-cap")["source_url"] == "https://example.test/policy"

        # A pre-policy row is read verbatim and is not revalidated or rewritten.
        legacy = capability(program, id="legacy-cap", source_url="HTTPS://legacy.example/policy?")
        db._conn.execute(
            "INSERT INTO capabilities (id,program_id,allowed_hosts_json,excluded_hosts_json,allowed_actions_json,category,starts_at,expires_at,max_rps,max_concurrency,source_url,approved,status,created_at,approved_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (legacy["id"], program, '[]', '[]', '["http_get"]', legacy["category"], legacy["starts_at"], legacy["expires_at"], 1.0, 1, legacy["source_url"], 0, "active", legacy["created_at"] if "created_at" in legacy else datetime.now(timezone.utc).isoformat(), None),
        )
        db._conn.commit()
        assert db.get_capability("legacy-cap")["source_url"] == legacy["source_url"]
        assert any(row["source_url"] == legacy["source_url"] for row in db.list_capabilities())
    finally:
        db.close()


@pytest.mark.parametrize("approved", [2, -1, 3, "1", 1.0, object()])
def test_capability_rejects_non_boolean_or_binary_approval(tmp_path: Path, approved):
    db = Database(tmp_path / "nubl.sqlite3")
    try:
        program = db.add_program("Example")
        with pytest.raises(ValueError, match="اعتماد"):
            db.create_capability(capability(program, approved=approved))
        assert db.list_capabilities() == []
    finally:
        db.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_capability_table_is_local_and_approval_has_explicit_confirmation(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        program = window.db.add_program("Example")
        window.db.create_capability(capability(program))
        window._refresh_capabilities()
        assert window.capability_table.rowCount() == 1
        with patch.object(window, "_selected_capability_id", return_value="local-test-cap"), \
             patch("nubl.ui.main_window.QMessageBox.question", return_value=QMessageBox.StandardButton.No) as question:
            window._approve_capability()
        question.assert_called_once()
        assert window.db.get_capability("local-test-cap")["approved"] == 0
        assert app is not None
    finally:
        window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
@pytest.mark.parametrize("field_index,invalid_value,expected_text", [
    (7, "not-a-number", "القيمة المدخلة غير صالحة"),
    (8, "10**1000", "القيمة المدخلة غير صالحة"),
])
def test_capability_dialog_reports_invalid_numeric_input(tmp_path: Path, field_index, invalid_value, expected_text):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        program = window.db.add_program("Example", "https://example.test/policy")
        values = [
            f"Example (#{program})", "*.example.test", "", "http_get", "active-safe",
            datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
            (datetime.now(timezone.utc) + timedelta(hours=1)).replace(microsecond=0).isoformat(),
            "1", "1", "https://example.test/policy",
        ]
        values[field_index] = invalid_value
        with patch("nubl.ui.main_window.QInputDialog.getItem", side_effect=[(values[0], True), (values[4], True)]), \
             patch("nubl.ui.main_window.QInputDialog.getText", side_effect=[
                 (values[1], True), (values[2], True), (values[3], True), (values[5], True),
                 (values[6], True), (values[7], True), (values[8], True), (values[9], True),
             ]), \
             patch("nubl.ui.main_window.QMessageBox.warning") as warning:
            window._create_capability()
        warning.assert_called_once()
        assert expected_text in warning.call_args.args[2]
        assert window.db.list_capabilities() == []
        assert app is not None
    finally:
        window.close()
