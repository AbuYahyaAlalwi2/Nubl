from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path


def default_data_dir() -> Path:
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "Nubl"
    return Path(os.environ.get("XDG_DATA_HOME", Path.home() / ".local" / "share")) / "nubl"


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
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
