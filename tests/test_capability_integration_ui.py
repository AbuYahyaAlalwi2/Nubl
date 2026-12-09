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
except ImportError:  # pragma: no cover
    QApplication = None


def _dialog_values(program_id: int, source: str):
    now = datetime.now(timezone.utc).replace(microsecond=0)
    return [
        f"Example (#{program_id})", "*.example.test", "", "http_get", "active-safe",
        now.isoformat(), (now + timedelta(hours=1)).isoformat(), "1", "1", source,
    ]


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_new_capability_source_is_validated_without_network_or_raw_value_exposure(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        program = window.db.add_program("Example", "https://example.test/policy")
        values = _dialog_values(program, "https://example.test/policy?")
        with patch("nubl.ui.main_window.QInputDialog.getItem", side_effect=[(values[0], True), (values[4], True)]), \
             patch("nubl.ui.main_window.QInputDialog.getText", side_effect=[(v, True) for v in values[1:4] + values[5:]]), \
             patch("nubl.ui.main_window.QMessageBox.warning") as warning, \
             patch("socket.getaddrinfo", side_effect=AssertionError("DNS call")):
            window._create_capability()
        warning.assert_called_once()
        message = warning.call_args.args[2]
        assert "example.test" not in message
        assert "?" not in message
        assert window.db.list_capabilities() == []
        assert app is not None
    finally:
        window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_nested_encoded_source_delimiter_is_rejected_without_echoing_source(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        program = window.db.add_program("Example", "https://example.test/policy")
        encoded = "https://secret.example/policy%253Ftoken=redacted"
        values = _dialog_values(program, encoded)
        with patch("nubl.ui.main_window.QInputDialog.getItem", side_effect=[(values[0], True), (values[4], True)]), \
             patch("nubl.ui.main_window.QInputDialog.getText", side_effect=[(v, True) for v in values[1:4] + values[5:]]), \
             patch("nubl.ui.main_window.QMessageBox.warning") as warning:
            window._create_capability()
        warning.assert_called_once()
        message = warning.call_args.args[2]
        assert encoded not in message
        assert "secret.example" not in message
        assert "token=redacted" not in message
        assert window.db.list_capabilities() == []
        assert app is not None
    finally:
        window.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_new_valid_source_is_saved_and_legacy_row_is_still_readable(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        program = window.db.add_program("Example")
        values = _dialog_values(program, "https://example.test/policy")
        with patch("nubl.ui.main_window.QInputDialog.getItem", side_effect=[(values[0], True), (values[4], True)]), \
             patch("nubl.ui.main_window.QInputDialog.getText", side_effect=[(v, True) for v in values[1:4] + values[5:]]), \
             patch("nubl.ui.main_window.QMessageBox.information"):
            window._create_capability()
        assert window.db.list_capabilities()[0]["source_url"] == values[-1]

        # Simulate a pre-policy persisted row: read-only listing must not apply
        # the stricter new-input validator or rewrite this legacy value.
        legacy = dict(window.db.list_capabilities()[0])
        legacy["id"] = "legacy-cap"
        legacy["source_url"] = "HTTPS://legacy.example/policy?"
        window.db._conn.execute(
            "INSERT INTO capabilities (id,program_id,allowed_hosts_json,excluded_hosts_json,allowed_actions_json,category,starts_at,expires_at,max_rps,max_concurrency,source_url,approved,status,created_at,approved_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (legacy["id"], program, '["*.example.test"]', '[]', '["http_get"]', legacy["category"], legacy["starts_at"], legacy["expires_at"], 1.0, 1, legacy["source_url"], 0, "active", legacy["created_at"], None),
        )
        window.db._conn.commit()
        rows = window.db.list_capabilities()
        assert any(row["id"] == "legacy-cap" and row["source_url"] == legacy["source_url"] for row in rows)
        window._refresh_capabilities()
        assert window.capability_table.rowCount() == 2
        assert app is not None
    finally:
        window.close()
