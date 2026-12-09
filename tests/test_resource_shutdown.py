"""Regression coverage for closing the GUI during a resource probe."""
from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from unittest.mock import patch

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

try:
    from PySide6.QtWidgets import QApplication
    from nubl.ui import main_window
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None


@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_close_during_resource_probe_is_bounded_and_worker_finishes(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    started = threading.Event()
    release = threading.Event()

    def blocked_snapshot(*, limit: int):
        started.set()
        assert release.wait(5), "test worker was not released"
        return None

    window = None
    pool = None
    with patch.object(main_window, "collect_snapshot", blocked_snapshot):
        window = MainWindow(tmp_path / "data")
        assert started.wait(1), "resource worker did not start"
        pool = window._resource_pool
        started_closing = time.monotonic()
        window.close()
        close_duration = time.monotonic() - started_closing

    try:
        assert close_duration < 1.5
        assert pool.activeThreadCount() == 1
    finally:
        release.set()
        assert pool.waitForDone(2000)
        app.processEvents()
        if pool in main_window._ORPHANED_RESOURCE_POOLS:
            main_window._ORPHANED_RESOURCE_POOLS.remove(pool)
        if window is not None:
            window.deleteLater()
