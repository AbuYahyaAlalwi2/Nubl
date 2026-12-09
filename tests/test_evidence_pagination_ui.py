from __future__ import annotations

import os
import sqlite3
import threading
import time
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import pytest

try:
    from PySide6.QtWidgets import QApplication
    from nubl.core.database import EvidencePage
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


pytestmark = pytest.mark.skipif(QApplication is None, reason="PySide6 is required")


def _insert(window: MainWindow, number: int) -> None:
    window.db.insert_evidence({
        "id": f"ui-evidence-{number:03d}",
        "kind": "local_note",
        "captured_at": f"2026-12-09T00:{number // 60:02d}:{number % 60:02d}+00:00",
        "tool_name": "test",
        "tool_version": "1",
        "sha256": f"{number:064x}"[-64:],
        "file_path": f"/tmp/ui-evidence-{number:03d}",
    })


def _finish_snapshot(window: MainWindow, app: QApplication) -> None:
    """Pump Qt until the daemon handoff is applied."""
    deadline = time.monotonic() + 3
    while window._evidence_snapshot_thread is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    assert window._evidence_snapshot_thread is None


def _finish_import(window: MainWindow, app: QApplication) -> None:
    deadline = time.monotonic() + 3
    while window._evidence_import_thread is not None and time.monotonic() < deadline:
        app.processEvents()
        time.sleep(0.01)
    app.processEvents()
    assert window._evidence_import_thread is None


def test_evidence_ui_pages_over_101_and_refreshes_after_data_change(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._refresh_evidence()
        assert window.evidence_table.rowCount() == 100
        assert "من 101 دليلاً" in window.evidence_count_label.text()
        assert "صفحة 1 من 2" in window.evidence_page_label.text()
        assert window.evidence_next_button.isEnabled()

        window._set_evidence_page(2)
        assert window.evidence_table.rowCount() == 1
        assert "عرض 101–101" in window.evidence_count_label.text()
        assert "صفحة 2 من 2" in window.evidence_page_label.text()
        assert not window.evidence_next_button.isEnabled()

        _insert(window, 101)
        window._refresh_evidence()
        assert "من 102 دليلاً" in window.evidence_count_label.text()
        assert window.evidence_table.rowCount() == 2

        window.db._conn.execute("DELETE FROM evidence WHERE id=?", ("ui-evidence-101",))
        window.db._conn.commit()
        window._refresh_evidence()
        assert "من 101 دليلاً" in window.evidence_count_label.text()
        assert window.evidence_table.rowCount() == 1
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_rejects_invalid_page_without_changing_state(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        original_page = window.evidence_page
        with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
            for invalid_page in (0, -1, True, 1.0, "2", 10_001):
                window._set_evidence_page(invalid_page)
                assert window.evidence_page == original_page
        assert warning.call_count == 6
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_refresh_handles_database_error_without_changing_state(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        original_page = window.evidence_page
        with patch.object(window.db, "list_evidence_page", side_effect=sqlite3.DatabaseError("locked")):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                window._refresh_evidence()
        assert window.evidence_page == original_page
        warning.assert_called_once()
        assert "locked" not in warning.call_args.args[2]
        assert "DatabaseError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_refresh_handles_corrupt_metadata_without_changing_state(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        original_page = window.evidence_page
        with patch.object(window.db, "list_evidence_page", side_effect=ValueError("invalid metadata_json")):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                assert window._refresh_evidence() is False
        assert window.evidence_page == original_page
        warning.assert_called_once()
        assert "invalid metadata_json" not in warning.call_args.args[2]
        assert "ValueError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_page_transition_read_failure_preserves_page_table_and_labels(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._refresh_evidence()
        original_page = window.evidence_page
        original_rows = [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ]
        original_page_label = window.evidence_page_label.text()
        original_count_label = window.evidence_count_label.text()
        with patch.object(window.db, "list_evidence_page", side_effect=sqlite3.DatabaseError("transition locked")):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                window._set_evidence_page(2)
        assert window.evidence_page == original_page
        assert window.evidence_page_label.text() == original_page_label
        assert window.evidence_count_label.text() == original_count_label
        assert window.evidence_table.rowCount() == len(original_rows)
        assert [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ] == original_rows
        warning.assert_called_once()
        assert "transition locked" not in warning.call_args.args[2]
        assert "DatabaseError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_page_transition_corrupt_metadata_preserves_page_table_and_labels(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._refresh_evidence()
        original_page = window.evidence_page
        original_rows = [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ]
        original_page_label = window.evidence_page_label.text()
        original_count_label = window.evidence_count_label.text()
        with patch.object(window.db, "list_evidence_page", side_effect=ValueError("corrupt metadata_json")):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                window._set_evidence_page(2)
        assert window.evidence_page == original_page
        assert window.evidence_page_label.text() == original_page_label
        assert window.evidence_count_label.text() == original_count_label
        assert window.evidence_table.rowCount() == len(original_rows)
        assert [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ] == original_rows
        warning.assert_called_once()
        assert "corrupt metadata_json" not in warning.call_args.args[2]
        assert "ValueError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_refresh_clamp_corrupt_metadata_preserves_page_table_and_labels(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._set_evidence_page(2)
        original_page = window.evidence_page
        original_rows = [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ]
        original_page_label = window.evidence_page_label.text()
        original_count_label = window.evidence_count_label.text()
        page_result = EvidencePage([], 0, 2, window.evidence_page_size)
        with patch.object(
            window.db,
            "list_evidence_page",
            side_effect=[page_result, ValueError("corrupt metadata_json")],
        ):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                assert window._refresh_evidence() is False
        assert window.evidence_page == original_page
        assert window.evidence_page_label.text() == original_page_label
        assert window.evidence_count_label.text() == original_count_label
        assert window.evidence_table.rowCount() == len(original_rows)
        assert [
            [window.evidence_table.item(row, column).text() for column in range(window.evidence_table.columnCount())]
            for row in range(window.evidence_table.rowCount())
        ] == original_rows
        warning.assert_called_once()
        assert "corrupt metadata_json" not in warning.call_args.args[2]
        assert "ValueError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_add_refreshes_current_page_and_labels(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(100):
            _insert(window, number)
        window._refresh_evidence()
        assert window.evidence_table.rowCount() == 100
        _insert(window, 100)
        window._refresh_evidence()
        assert window.evidence_table.rowCount() == 100
        assert "من 101 دليلاً" in window.evidence_count_label.text()
        assert "صفحة 1 من 2" in window.evidence_page_label.text()
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_delete_refreshes_current_page_and_labels(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._set_evidence_page(2)
        assert window.evidence_table.rowCount() == 1
        window.db._conn.execute("DELETE FROM evidence WHERE id=?", ("ui-evidence-100",))
        window.db._conn.commit()
        window._refresh_evidence()
        assert window.evidence_page == 1
        assert window.evidence_table.rowCount() == 100
        assert "من 100 دليلاً" in window.evidence_count_label.text()
        assert "صفحة 1 من 1" in window.evidence_page_label.text()
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_snapshot_keeps_pages_stable_until_cleared(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        for number in range(101):
            _insert(window, number)
        window._capture_evidence_snapshot()
        _finish_snapshot(window, app)
        assert window.evidence_catalog_snapshot is not None
        assert "لقطة ثابتة" in window.evidence_count_label.text()
        assert window.evidence_table.rowCount() == 100
        digest = window.evidence_catalog_snapshot.sha256

        _insert(window, 101)
        window._set_evidence_page(2)
        assert window.evidence_catalog_snapshot.sha256 == digest
        assert window.evidence_table.rowCount() == 1
        assert "من 101 دليلاً" in window.evidence_count_label.text()

        window._clear_evidence_snapshot()
        assert window.evidence_catalog_snapshot is None
        assert "من 102 دليلاً" in window.evidence_count_label.text()
    finally:
        window.close()
        app.processEvents()


def test_evidence_ui_snapshot_rejects_invalid_page_without_changing_state(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        _insert(window, 1)
        window._capture_evidence_snapshot()
        _finish_snapshot(window, app)
        original_page = window.evidence_page
        with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
            window._set_evidence_page(0)
        assert window.evidence_page == original_page
        warning.assert_called_once()
        assert "positive" not in warning.call_args.args[2]
        assert "ValueError" in warning.call_args.args[2]
    finally:
        window.close()
        app.processEvents()


def test_pending_snapshot_is_stale_after_returning_to_live_view(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    release = threading.Event()
    started = threading.Event()

    def blocked_worker(state, _path):
        started.set()
        release.wait(3)
        from nubl.core.evidence_catalog_snapshot import create_snapshot
        state.finish(create_snapshot([]))

    try:
        with patch("nubl.ui.main_window.run_snapshot_worker", blocked_worker):
            window._capture_evidence_snapshot()
            assert started.wait(1)
            window._clear_evidence_snapshot()
            assert window.evidence_catalog_snapshot is None
            release.set()
        _finish_snapshot(window, app)
        assert window.evidence_catalog_snapshot is None
        assert "حيّة" in window.evidence_count_label.text()
    finally:
        release.set()
        window.close()
        app.processEvents()


def test_snapshot_start_failure_restores_button_and_timer(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        with patch.object(threading.Thread, "start", side_effect=RuntimeError("start failed")):
            with patch("nubl.ui.main_window.QMessageBox.warning") as warning:
                window._capture_evidence_snapshot()
        assert window._evidence_snapshot_state is None
        assert window._evidence_snapshot_thread is None
        assert window._evidence_snapshot_pending_generation is None
        assert not window._evidence_snapshot_timer.isActive()
        assert window.evidence_snapshot_button.isEnabled()
        warning.assert_called_once()
    finally:
        window.close()
        app.processEvents()


def test_evidence_table_is_read_only(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        assert window.evidence_table.editTriggers() == window.evidence_table.EditTrigger.NoEditTriggers
    finally:
        window.close()
        app.processEvents()


@pytest.mark.parametrize("outcome", ["complete", "exception"])
def test_close_during_pending_snapshot_allows_worker_completion_or_exception(
    tmp_path: Path, outcome: str
) -> None:
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    release = threading.Event()
    started = threading.Event()

    def pending_worker(state, _path):
        started.set()
        release.wait(3)
        if outcome == "exception":
            state.finish(RuntimeError("worker failed after close"))
        else:
            from nubl.core.evidence_catalog_snapshot import create_snapshot
            state.finish(create_snapshot([]))

    with patch("nubl.ui.main_window.run_snapshot_worker", pending_worker):
        window._capture_evidence_snapshot()
        assert started.wait(1)
        worker_thread = window._evidence_snapshot_thread
        window.close()
        release.set()
        if worker_thread is not None:
            worker_thread.join(2)
    app.processEvents()
    assert window._evidence_snapshot_closed


def test_successful_import_invalidates_pending_snapshot_result(tmp_path: Path) -> None:
    app = QApplication.instance() or QApplication([])
    root = tmp_path / "data"
    evidence_file = tmp_path / "observation.txt"
    evidence_file.write_bytes(b"local observation")
    window = MainWindow(root)
    release = threading.Event()
    started = threading.Event()

    def blocked_worker(state, _path):
        started.set()
        release.wait(3)
        from nubl.core.evidence_catalog_snapshot import create_snapshot
        state.finish(create_snapshot([]))

    try:
        program = window.db.add_program("Import race program")
        with patch("nubl.ui.main_window.run_snapshot_worker", blocked_worker):
            window._capture_evidence_snapshot()
            assert started.wait(1)
            with patch(
                "nubl.ui.main_window.QInputDialog.getItem",
                return_value=(f"Import race program (#{program})", True),
            ), patch(
                "nubl.ui.main_window.QFileDialog.getOpenFileName",
                return_value=(str(evidence_file), ""),
                ), patch(
                    "nubl.ui.main_window.QInputDialog.getText",
                    return_value=("local_note", True),
                ), patch("nubl.ui.main_window.QMessageBox.information"):
                    window._import_evidence()
                    _finish_import(window, app)
            assert window.evidence_catalog_snapshot is None
            release.set()
            _finish_snapshot(window, app)
        assert window.evidence_catalog_snapshot is None
        assert window.db.list_evidence_page(1, 100).total == 1
    finally:
        release.set()
        window.close()
        app.processEvents()
