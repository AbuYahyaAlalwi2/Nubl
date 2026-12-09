"""Read-only consistency checks between SQLite evidence rows and the file store.

This module is deliberately local: it does not write to SQLite or the filesystem,
and it performs no network access.  It complements :mod:`evidence_audit`, which
checks the content-addressed directory layout but cannot know which files are
referenced by the database.

The result is diagnostic only.  It is not a tamper-proof snapshot when another
process changes SQLite or the evidence directory concurrently; the consistency
check is not atomic with concurrent writes.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
from pathlib import Path

from .database import Database
from .evidence_audit import EvidenceAuditReport, audit_evidence_store


@dataclass(frozen=True)
class EvidenceConsistencyReport:
    """Read-only comparison of evidence rows and a content-addressed store.

    Paths are relative to ``root`` and use POSIX separators.  ``missing_files``
    contains database rows whose recorded path is absent, not a regular file,
    or a symlink.  ``outside_root`` contains database rows whose path escapes
    the requested store.  ``unreferenced_files`` contains valid store files
    that have no matching database ``file_path``.  ``hash_mismatches`` lists
    rows whose recorded SHA-256 differs from the content-addressed filename.
    Store-level layout/hash problems remain available in ``store_audit``.
    """

    store_audit: EvidenceAuditReport
    database_rows: int
    missing_files: tuple[str, ...]
    outside_root: tuple[str, ...]
    unreferenced_files: tuple[str, ...]
    hash_mismatches: tuple[str, ...]

    @property
    def ok(self) -> bool:
        return bool(
            self.store_audit.ok
            and not self.missing_files
            and not self.outside_root
            and not self.unreferenced_files
            and not self.hash_mismatches
        )


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def audit_evidence_consistency(
    database: Database, root: str | Path
) -> EvidenceConsistencyReport:
    """Compare read-only evidence rows with the local evidence directory.

    The database is queried under its existing lock, but no transaction,
    migration, audit event, or other write is performed.  The check is not an
    atomic snapshot when another process writes SQLite or the evidence store.
    Only valid files reported by :func:`audit_evidence_store` participate in
    the orphan check; malformed or tampered files are already reported by
    ``store_audit``.
    """
    if not isinstance(database, Database):
        raise TypeError("database must be a nubl.core.database.Database")

    requested = Path(root).expanduser()
    store_audit = audit_evidence_store(requested)
    base = requested.resolve(strict=False)

    with database._lock:
        rows = [dict(row) for row in database._conn.execute(
            "SELECT id, file_path, sha256 FROM evidence ORDER BY id"
        ).fetchall()]

    referenced: set[str] = set()
    missing: list[str] = []
    outside: list[str] = []
    hash_mismatches: list[str] = []
    for row in rows:
        raw = row.get("file_path")
        try:
            path = Path(raw)
            if path.is_symlink():
                raise ValueError("symlink")
            resolved = path.resolve(strict=False)
            relative = _relative(base, resolved)
        except (TypeError, ValueError, OSError):
            outside.append(str(raw) if raw is not None else "<missing path>")
            continue
        relative = relative.replace("\\", "/")
        referenced.add(relative)
        if not resolved.is_file() or resolved.is_symlink():
            missing.append(relative)
        else:
            filename_digest = resolved.name[:-4] if resolved.name.endswith(".bin") else ""
            if row.get("sha256") != filename_digest:
                hash_mismatches.append(relative)

    valid_store_files = _valid_files(base, store_audit)
    unreferenced = sorted(valid_store_files - referenced)
    return EvidenceConsistencyReport(
        store_audit=store_audit,
        database_rows=len(rows),
        missing_files=tuple(sorted(set(missing))),
        outside_root=tuple(sorted(set(outside))),
        unreferenced_files=tuple(unreferenced),
        hash_mismatches=tuple(sorted(set(hash_mismatches))),
    )


def _valid_files(root: Path, report: EvidenceAuditReport) -> set[str]:
    """Collect valid layout paths while reusing the audit's violation lists."""
    invalid = set(report.invalid_files)
    unexpected = set(report.unexpected_files)
    symlinks = set(report.symlink_paths)
    valid: set[str] = set()
    for current, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        current_path = Path(current)
        dirnames[:] = [name for name in dirnames if not (current_path / name).is_symlink()]
        for filename in filenames:
            path = current_path / filename
            if path.is_symlink():
                continue
            relative = path.relative_to(root).as_posix()
            if relative in invalid or relative in unexpected or relative in symlinks:
                continue
            parts = Path(relative).parts
            if len(parts) == 2 and parts[1].endswith(".bin"):
                valid.add(relative)
    return valid
