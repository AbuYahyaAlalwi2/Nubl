from __future__ import annotations

import argparse
import os
import sys
import tempfile
from pathlib import Path


def default_data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "Nubl"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "nubl"


def _configure_smoke(app, window) -> None:
    """Configure the opt-in packaged-app smoke test, if requested.

    The marker is written from a zero-delay Qt callback, so it proves that the
    application constructed its main window and entered the event loop. No
    environment variable means the normal launch path is unchanged.
    """
    marker_name = os.environ.get("NUBL_SMOKE_READY_FILE")
    if not marker_name:
        return

    from PySide6.QtCore import QTimer

    marker = Path(marker_name).expanduser()
    timeout_ms = max(100, int(os.environ.get("NUBL_SMOKE_TIMEOUT_MS", "3000")))

    def finish(exit_code: int) -> None:
        try:
            window.close()
        finally:
            app.exit(exit_code)

    def signal_ready() -> None:
        marker.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=marker.parent, delete=False,
            prefix=f".{marker.name}.", suffix=".tmp",
        ) as handle:
            handle.write("nubl-windows-smoke: event-loop-ready\n")
            temporary = Path(handle.name)
        temporary.replace(marker)
        QTimer.singleShot(50, lambda: finish(0))

    def timed_out() -> None:
        finish(124)

    QTimer.singleShot(0, signal_ready)
    QTimer.singleShot(timeout_ms, timed_out)


def main() -> int:
    parser = argparse.ArgumentParser(description="Nubl local-first bounty research lab")
    parser.add_argument("--data-dir", type=Path, default=default_data_dir(), help="مجلد قاعدة البيانات والأدلة")
    args = parser.parse_args()
    try:
        from PySide6.QtWidgets import QApplication
        from nubl.ui.main_window import MainWindow
    except ImportError as exc:
        print("PySide6 غير مثبت. ثبّت اعتماديات المشروع باستخدام: pip install -e .", file=sys.stderr)
        print(f"التفصيل: {exc}", file=sys.stderr)
        return 2
    app = QApplication(sys.argv[:1])
    window = MainWindow(args.data_dir.expanduser())
    window.show()
    _configure_smoke(app, window)
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
