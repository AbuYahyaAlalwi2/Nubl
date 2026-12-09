from __future__ import annotations

import os
import sqlite3
import tempfile
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from nubl.core.database import Database
from nubl.ui.running_runs import MAX_PAGE_SIZE, RunningRunsPage, read_running_runs

try:
    from PySide6.QtWidgets import QApplication
    from nubl.ui.main_window import MainWindow
except ImportError:  # pragma: no cover - handled by skip below
    QApplication = None
    MainWindow = None


def test_reader_is_bounded_and_does_not_expose_sensitive_columns():
    with tempfile.TemporaryDirectory() as tmp:
        database = Database(Path(tmp) / "nubl.sqlite3")
        try:
            for index in range(MAX_PAGE_SIZE + 7):
                database.create_run(
                    f"run-{index}", f"job {index}", "secret-target.example", None
                )
            result = read_running_runs(database, page=1, page_size=MAX_PAGE_SIZE)
            assert len(result.items) == MAX_PAGE_SIZE
            assert result.total == MAX_PAGE_SIZE + 7
            assert result.page_count == 2
            assert all("secret-target" not in item.name for item in result.items)
            assert all(not hasattr(item, "target") for item in result.items)
            assert {row["status"] for row in database.list_runs()} == {"running"}
        finally:
            database.close()


def test_reader_marks_total_truncated_for_10001_running_rows():
    with tempfile.TemporaryDirectory() as tmp:
        database = Database(Path(tmp) / "nubl.sqlite3")
        try:
            for index in range(10_001):
                database.create_run(f"run-{index}", f"job {index}", "secret.example", None)
            result = read_running_runs(database, page=1, page_size=MAX_PAGE_SIZE)
            assert len(result.items) == MAX_PAGE_SIZE
            assert result.total == 10_000
            assert result.total_truncated is True
            assert result.has_more is True
            assert result.page_count == 200
        finally:
            database.close()


def test_reader_handles_missing_legacy_runs_table_without_raw_sqlite_error():
    class LegacyDatabase:
        def __init__(self):
            self._lock = __import__("threading").RLock()
            self._conn = sqlite3.connect(":memory:")

    result = read_running_runs(LegacyDatabase())
    assert result.error == "تعذر قراءة سجل التشغيل المحلي"
    assert result.items == ()


def test_reader_rejects_page_beyond_bounded_total_before_sqlite_offset():
    with tempfile.TemporaryDirectory() as tmp:
        database = Database(Path(tmp) / "nubl.sqlite3")
        try:
            with pytest.raises(ValueError, match="between 1 and"):
                read_running_runs(database, page=10**100, page_size=MAX_PAGE_SIZE)
        finally:
            database.close()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_loads_running_rows_and_refresh_is_read_only(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        window.db.create_run("ui-running", "UI local job", "private.example", None)
        window._refresh_running_runs()
        assert window.running_runs_table.rowCount() == 1
        assert window.running_runs_table.item(0, 0).text() == "ui-running"
        assert "private.example" not in window.running_runs_table.item(0, 1).text()
        assert window.running_runs_refresh_button.isEnabled()
        assert window.db.list_runs()[0]["status"] == "running"
        assert [window.running_runs_table.item(0, column).text() for column in range(3)] == [
            "ui-running", "UI local job", window.running_runs_table.item(0, 2).text()
        ]
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_survives_sqlite_read_error_without_displaying_exception(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        def broken_reader(*args, **kwargs):
            raise sqlite3.DatabaseError("raw secret path / private detail")

        monkeypatch.setattr("nubl.ui.main_window.read_running_runs", broken_reader)
        result = window._refresh_running_runs()
        assert result.error == "تعذر قراءة سجل التشغيل المحلي"
        text = window.running_runs_count_label.text()
        assert "raw secret" not in text
        assert "private detail" not in text
        assert "تعذر قراءة سجل التشغيل المحلي" in text
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_bounds_requested_page_and_rejects_invalid_page_types(tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        safe_last_page = (10_000 + window.running_runs_page_size - 1) // window.running_runs_page_size
        window._set_running_runs_page(10**100)
        assert 1 <= window.running_runs_page <= safe_last_page
        assert "10" + "0" * 99 not in window.running_runs_page_label.text()

        previous_page = window.running_runs_page
        window._set_running_runs_page("not-a-page")
        assert window.running_runs_page == previous_page
        window._set_running_runs_page(True)
        assert window.running_runs_page == previous_page
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_normalizes_corrupt_page_state_before_reader_error(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        window.running_runs_page = 10**100

        def broken_reader(*args, **kwargs):
            raise sqlite3.DatabaseError("raw secret path / private detail")

        monkeypatch.setattr("nubl.ui.main_window.read_running_runs", broken_reader)
        result = window._refresh_running_runs()
        assert result.page == 1
        assert window.running_runs_page == 1
        assert "10" + "0" * 99 not in window.running_runs_page_label.text()
        assert window.running_runs_page_label.text() == "التنقل غير متاح"
        assert not window.running_runs_previous_button.isEnabled()
        assert not window.running_runs_next_button.isEnabled()
        assert "raw secret" not in window.running_runs_count_label.text()
        assert "private detail" not in window.running_runs_count_label.text()
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_rereads_last_page_when_running_rows_shrink(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        window.running_runs_page = 2
        calls = []

        def shrinking_reader(database, *, page, page_size):
            calls.append(page)
            if page == 2:
                return RunningRunsPage((), 0, 2, page_size)
            return RunningRunsPage((), 0, 1, page_size)

        monkeypatch.setattr("nubl.ui.main_window.read_running_runs", shrinking_reader)
        result = window._refresh_running_runs()
        assert calls == [2, 1]
        assert result.page == 1
        assert window.running_runs_page == 1
        assert window.running_runs_page_label.text() == "صفحة 1 من 1"
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_normalizes_page_after_last_page_retry_error(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        window.running_runs_page = 400
        calls = []

        def retry_fails(database, *, page, page_size):
            calls.append(page)
            if page == 400:
                return RunningRunsPage((), 26, 400, page_size)
            raise sqlite3.DatabaseError("raw secret path / private detail")

        monkeypatch.setattr("nubl.ui.main_window.read_running_runs", retry_fails)
        result = window._refresh_running_runs()
        assert calls == [400, 2]
        assert result.error == "تعذر قراءة سجل التشغيل المحلي"
        assert result.page == 1
        assert window.running_runs_page == 1
        assert window.running_runs_page_label.text() == "التنقل غير متاح"
        assert not window.running_runs_previous_button.isEnabled()
        assert not window.running_runs_next_button.isEnabled()
        assert "raw secret" not in window.running_runs_count_label.text()
        assert "private detail" not in window.running_runs_count_label.text()
        assert "تعذر قراءة سجل التشغيل المحلي" in window.running_runs_count_label.text()
    finally:
        window.close()
        app.processEvents()


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required")
def test_ui_discloses_bounded_total_without_claiming_exact_count(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([])
    window = MainWindow(tmp_path / "data")
    try:
        page_size = window.running_runs_page_size
        monkeypatch.setattr(
            "nubl.ui.main_window.read_running_runs",
            lambda *args, **kwargs: RunningRunsPage(
                (), 10_000, kwargs.get("page", 1), page_size, total_truncated=True
            ),
        )
        result = window._refresh_running_runs()
        assert result.total_truncated is True
        assert "على الأقل 10000" in window.running_runs_count_label.text()
        assert "من أصل 10000" not in window.running_runs_count_label.text()
        assert "نتائج إضافية غير قابلة للتصفح" in window.running_runs_count_label.text()
        assert "العدد الكلي" not in window.running_runs_count_label.text()
    finally:
        window.close()
        app.processEvents()


def test_ui_can_require_refresh_when_data_changes_between_count_and_select(monkeypatch, tmp_path):
    app = QApplication.instance() or QApplication([]) if QApplication is not None else None
    if app is None:
        pytest.skip("PySide6 is required")
    window = MainWindow(tmp_path / "data")
    try:
        window.running_runs_page = 2
        calls = []

        def changed_reader(database, *, page, page_size):
            calls.append(page)
            if page == 2:
                return RunningRunsPage((), 0, 2, page_size)
            return RunningRunsPage((), 0, 1, page_size)

        monkeypatch.setattr("nubl.ui.main_window.read_running_runs", changed_reader)
        result = window._refresh_running_runs()
        assert calls == [2, 1]
        assert result.page == 1
        assert window.running_runs_page_label.text() == "صفحة 1 من 1"
    finally:
        window.close()
        app.processEvents()
