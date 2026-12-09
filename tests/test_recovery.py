"""Process-level SQLite crash-recovery coverage for Nubl's WAL database."""
from __future__ import annotations

import os
import subprocess
import sys
import textwrap
import time
from pathlib import Path

from nubl.core.database import Database


_CHILD = r'''
from pathlib import Path
import sys
import time

from nubl.core.database import Database

path = Path(sys.argv[1])
ready = Path(sys.argv[2])
db = Database(path)
try:
    committed_id = db.add_program("committed-before-abrupt-stop", "https://committed.example")
    with db.transaction() as connection:
        connection.execute(
            "INSERT INTO programs(name, platform_url, created_at) VALUES (?, ?, ?)",
            ("uncommitted-before-abrupt-stop", "https://uncommitted.example", "test"),
        )
        ready.write_text(str(committed_id), encoding="ascii")
        while True:
            time.sleep(1)
finally:
    # The parent terminates this process while the transaction is open.  This
    # is only reached if the test's termination contract is not exercised.
    db.close()
'''


def _child_environment() -> dict[str, str]:
    environment = os.environ.copy()
    source_root = str(Path(__file__).resolve().parents[1] / "src")
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = os.pathsep.join(
        part for part in (source_root, existing) if part
    )
    return environment


def _wait_for_file(path: Path, process: subprocess.Popen[str], timeout: float = 10.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise AssertionError(
                "SQLite recovery child exited before opening its uncommitted transaction "
                f"(returncode={process.returncode}, stdout={stdout!r}, stderr={stderr!r})"
            )
        time.sleep(0.02)
    process.terminate()
    process.communicate(timeout=5)
    raise AssertionError("SQLite recovery child did not reach its open transaction")


def test_abrupt_child_termination_preserves_committed_data_and_discards_open_transaction(
    tmp_path: Path,
) -> None:
    """A real stopped process must not expose a transaction that never committed."""
    database_path = tmp_path / "recovery.sqlite3"
    ready_path = tmp_path / "transaction-open"
    process = subprocess.Popen(
        [sys.executable, "-c", textwrap.dedent(_CHILD), str(database_path), str(ready_path)],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=_child_environment(),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )

    try:
        _wait_for_file(ready_path, process)
        process.terminate()
        stdout, stderr = process.communicate(timeout=10)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)

    assert process.returncode is not None
    assert process.returncode != 0
    assert stdout == ""
    assert stderr == ""

    recovered = Database(database_path)
    try:
        programs = recovered.list_programs()
        assert [program["name"] for program in programs] == [
            "committed-before-abrupt-stop"
        ]
        assert recovered._conn.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert recovered._conn.execute(
            "SELECT COUNT(*) FROM audit_log WHERE event_type = 'program.created'"
        ).fetchone()[0] == 1
    finally:
        recovered.close()
