"""Portable subprocess coverage for SQLite and Nubl database recovery.

The first test exercises SQLite directly as a low-level WAL sanity check.  The
second test exercises Nubl's :class:`Database` and transaction wrapper, which
is the application-level crash-recovery contract.

Neither test is a power-loss test.  ``Popen.terminate()`` is an operating-system
process termination mechanism, not evidence about storage hardware or fsync
behaviour under sudden power removal.
"""
from __future__ import annotations

import os
import sqlite3
import subprocess
import sys
import textwrap
import time
from pathlib import Path


_SQLITE_CHILD = r'''
import sqlite3
import sys
import time
from pathlib import Path


database_path = Path(sys.argv[1])
ready_path = Path(sys.argv[2])
connection = sqlite3.connect(database_path)
try:
    connection.execute("PRAGMA journal_mode = WAL")
    connection.execute("CREATE TABLE records (id INTEGER PRIMARY KEY, value TEXT NOT NULL)")
    connection.commit()

    # This transaction is durable before the process is terminated.
    connection.execute("BEGIN IMMEDIATE")
    connection.execute("INSERT INTO records(value) VALUES (?)", ("committed",))
    connection.commit()

    # Leave this second transaction open. SQLite must discard it while
    # recovering the WAL after the parent terminates this process.
    connection.execute("BEGIN IMMEDIATE")
    connection.execute("INSERT INTO records(value) VALUES (?)", ("uncommitted",))
    ready_path.write_text("open", encoding="ascii")
    while True:
        time.sleep(1)
finally:
    connection.close()
'''


_NUBL_CHILD = r'''
import sys
import time
from pathlib import Path

from nubl.core.database import Database


database_path = Path(sys.argv[1])
ready_path = Path(sys.argv[2])
database = Database(database_path)
try:
    database.add_program("committed-before-abrupt-stop", "https://committed.example")

    # The marker is written only after the second program row exists inside an
    # open Database.transaction and immediately before the commit performed by
    # the context manager. The parent terminates us while this transaction is
    # still open, so this row must not survive recovery.
    with database.transaction() as connection:
        connection.execute(
            "INSERT INTO programs(name, platform_url, created_at) VALUES (?, ?, ?)",
            ("uncommitted-before-abrupt-stop", "https://uncommitted.example", "test"),
        )
        ready_path.write_text("written-before-commit", encoding="ascii")
        while True:
            time.sleep(1)
finally:
    database.close()
'''


def _child_environment() -> dict[str, str]:
    environment = os.environ.copy()
    source_root = str(Path(__file__).resolve().parents[1] / "src")
    existing = environment.get("PYTHONPATH")
    environment["PYTHONPATH"] = os.pathsep.join(
        part for part in (source_root, existing) if part
    )
    return environment


def _wait_until_ready(
    ready_path: Path, process: subprocess.Popen[str], description: str
) -> None:
    deadline = time.monotonic() + 10.0
    while time.monotonic() < deadline:
        if ready_path.exists():
            return
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise AssertionError(
                f"{description} exited before handshake "
                f"(returncode={process.returncode}, stdout={stdout!r}, stderr={stderr!r})"
            )
        time.sleep(0.02)

    # Do not leave a hung child behind if the handshake fails.  terminate() is
    # available on both POSIX and Windows; kill() is the bounded fallback.
    process.terminate()
    try:
        process.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.communicate(timeout=5)
    raise AssertionError(f"{description} did not complete its handshake")


def _start_child(
    child_source: str, database_path: Path, ready_path: Path
) -> subprocess.Popen[str]:
    return subprocess.Popen(
        [
            sys.executable,
            "-c",
            textwrap.dedent(child_source),
            str(database_path),
            str(ready_path),
        ],
        cwd=str(Path(__file__).resolve().parents[1]),
        env=_child_environment(),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def _terminate_child(process: subprocess.Popen[str]) -> tuple[str, str]:
    process.terminate()
    try:
        return process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        return process.communicate(timeout=10)


def test_sqlite_wal_recovers_committed_and_uncommitted_transactions_after_termination(
    tmp_path: Path,
) -> None:
    """Low-level SQLite WAL recovery keeps only the committed row."""
    database_path = tmp_path / "wal-crash-recovery.sqlite3"
    ready_path = tmp_path / "sqlite-transaction-open"
    process = _start_child(_SQLITE_CHILD, database_path, ready_path)

    try:
        _wait_until_ready(ready_path, process, "SQLite WAL child")
        stdout, stderr = _terminate_child(process)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)

    assert process.returncode is not None
    assert process.returncode != 0
    assert stdout == ""
    assert stderr == ""

    with sqlite3.connect(database_path) as connection:
        assert connection.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
        assert connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        assert connection.execute(
            "SELECT value FROM records ORDER BY id"
        ).fetchall() == [("committed",)]


def test_nubl_database_recovers_only_committed_program_after_termination(
    tmp_path: Path,
) -> None:
    """Nubl's Database transaction wrapper rolls back the open program write."""
    database_path = tmp_path / "nubl-crash-recovery.sqlite3"
    ready_path = tmp_path / "nubl-transaction-written-before-commit"
    process = _start_child(_NUBL_CHILD, database_path, ready_path)

    try:
        _wait_until_ready(ready_path, process, "Nubl Database child")
        stdout, stderr = _terminate_child(process)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate(timeout=10)

    assert process.returncode is not None
    assert process.returncode != 0
    assert stdout == ""
    assert stderr == ""

    # Import in the parent process too, rather than inspecting Nubl's schema
    # through raw sqlite3, so the recovery assertion follows the application API.
    from nubl.core.database import Database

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
