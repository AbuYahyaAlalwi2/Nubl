from __future__ import annotations
import os, time
from pathlib import Path
from unittest.mock import patch
import pytest
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
try:
    from PySide6.QtWidgets import QApplication
    from nubl.ui.main_window import MainWindow
except ImportError:
    QApplication = None

def _wait_import(app, window):
    deadline=time.monotonic()+5
    state=window._evidence_import_state
    assert state is not None
    while not state.done and time.monotonic()<deadline:
        app.processEvents(); time.sleep(0.01)
    assert state.done
    # Drive the same UI polling handler explicitly; this avoids relying on
    # timer scheduling while the test runs in a headless Qt event loop.
    with patch("nubl.ui.main_window.QMessageBox.information"):
        window._poll_evidence_import()
    assert window._evidence_import_thread is None

@pytest.mark.skipif(QApplication is None, reason="PySide6 is required for this GUI test")
def test_same_ui_preserves_evidence_import_and_rejects_invalid_capability_source(tmp_path: Path):
    app=QApplication.instance() or QApplication([])
    source=tmp_path/'evidence.txt'; source.write_bytes(b'local evidence')
    window=MainWindow(tmp_path/'data')
    try:
        program_id=window.db.add_program('Combined UI')
        with patch('nubl.ui.main_window.QInputDialog.getItem', return_value=(f'Combined UI (#{program_id})', True)), patch('nubl.ui.main_window.QFileDialog.getOpenFileName', return_value=(str(source), '')), patch('nubl.ui.main_window.QInputDialog.getText', return_value=('local_note', True)), patch('nubl.ui.main_window.QMessageBox.information'):
            window._import_evidence()
        _wait_import(app, window)
        assert len(window.db.list_evidence()) == 1
        values=['*.example.test','','http_get','https://example.test/policy?']
        with patch('nubl.ui.main_window.QInputDialog.getItem', side_effect=[(f'Combined UI (#{program_id})', True), ('active-safe', True)]), patch('nubl.ui.main_window.QInputDialog.getText', side_effect=[(v, True) for v in values[:3]]+[("2026-01-01T00:00:00+00:00", True),("2027-01-01T00:00:00+00:00", True),('1', True),('1', True),(values[3], True)]), patch('nubl.ui.main_window.QMessageBox.warning') as warning:
            window._create_capability()
        warning.assert_called_once(); assert window.db.list_capabilities() == []; assert len(window.db.list_evidence()) == 1
    finally:
        window.close()
