"""Verify the opt-in smoke path enters Qt's event loop using temporary data."""
from __future__ import annotations

import os
from pathlib import Path
import subprocess
import sys


def test_application_smoke_enters_event_loop_and_exits(tmp_path: Path):
    root = Path(__file__).resolve().parents[1]
    data_dir = tmp_path / "data"
    marker = tmp_path / "ready.txt"
    env = os.environ.copy()
    env.update({
        "QT_QPA_PLATFORM": "offscreen",
        "NUBL_SMOKE_READY_FILE": str(marker),
        "NUBL_SMOKE_TIMEOUT_MS": "5000",
        "PYTHONPATH": os.pathsep.join(filter(None, [str(root / "src"), env.get("PYTHONPATH", "")])),
    })
    completed = subprocess.run(
        [sys.executable, "-m", "nubl", "--data-dir", str(data_dir)],
        cwd=root, env=env, capture_output=True, text=True, timeout=30, check=False,
    )
    assert completed.returncode == 0, completed.stderr
    assert marker.read_text(encoding="utf-8") == "nubl-windows-smoke: event-loop-ready\n"
    assert (data_dir / "nubl.sqlite3").is_file()
