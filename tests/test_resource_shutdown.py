"""Regression coverage for closing the GUI during a resource probe."""
from __future__ import annotations

import gc
import os
import threading
import time
import weakref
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
def test_late_resource_worker_detaches_without_event_loop_and_releases_state(tmp_path: Path):
    app = QApplication.instance() or QApplication([])
    baseline = {thread.ident for thread in threading.enumerate() if thread.is_alive()}

    for iteration in range(3):
        started = threading.Event()
        release = threading.Event()

        def blocked_snapshot(*, limit: int):
            started.set()
            assert release.wait(5), "test worker was not released"
            return None

        with patch.object(main_window, "collect_snapshot", blocked_snapshot):
            window = MainWindow(tmp_path / f"data-{iteration}")
            assert started.wait(1), "resource worker did not start"
            state = window._resource_state
            worker = window._resource_thread
            assert state is not None
            assert worker is not None and worker.daemon
            state_ref = weakref.ref(state)
            started_closing = time.monotonic()
            window.close()
            close_duration = time.monotonic() - started_closing
            assert close_duration < 1.5
            assert window._resource_state is None
            assert window._resource_thread is None

            # Cleanup must not depend on QTimer/processEvents. The application
            # may already have stopped its event loop at this point.
            app.quit()
            release.set()
            worker.join(2)
            assert not worker.is_alive(), "daemon resource worker did not finish"

        del state
        del worker
        gc.collect()
        assert state_ref() is None, "resource state remained reachable after thread return"

        reopened = MainWindow(tmp_path / f"data-{iteration}")
        reopened_worker = reopened._resource_thread
        reopened.close()
        assert reopened_worker is not None
        reopened_worker.join(2)
        assert not reopened_worker.is_alive()
        assert not any(
            thread.is_alive()
            and thread.name == "nubl-resource-snapshot"
            and thread.ident not in baseline
            for thread in threading.enumerate()
        )

    # No Qt orphan pool/task or deferred event processing is part of shutdown.
    assert not hasattr(MainWindow, "_resource_pool")
    assert not hasattr(MainWindow, "_resource_task")
