"""Offline audit helpers for content-addressed evidence directories.

The audit is read-only and does not contact the database or network. It skips
symlinks observed during traversal and checks the EvidenceStore layout. It is
not a secure snapshot of a concurrently modified or hostile filesystem.
"""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class EvidenceAuditReport:
    """Result of auditing one evidence root.

    ``checked_files`` counts regular content files that matched the expected
    ``<sha256[:2]>/<sha256>.bin`` layout.  All paths in the violation fields
    are relative to ``root`` and use POSIX separators.  ``traversal_errors``
    contains paths whose directory contents could not be enumerated.
    """

    checked_files: int
    invalid_files: tuple[str, ...]
    unexpected_files: tuple[str, ...]
    symlink_paths: tuple[str, ...]
    traversal_errors: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return not (
            self.invalid_files
            or self.unexpected_files
            or self.symlink_paths
            or self.traversal_errors
        )


def _relative(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def _digest(path: Path) -> str:
    """Hash a file without following a final symlink when the OS supports it.

    ``O_NOFOLLOW`` is available on Unix-like platforms and closes the
    is_symlink/open check window for the final path component.  Platforms
    without that flag retain a small unavoidable race between inspection and
    opening; the audit therefore must not claim to prevent links introduced
    concurrently with the scan.
    """

    flags = os.O_RDONLY
    flags |= getattr(os, "O_BINARY", 0)
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    if nofollow:
        flags |= nofollow

    fd = os.open(path, flags)
    try:
        with os.fdopen(fd, "rb") as stream:
            fd = -1
            digest = hashlib.sha256()
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
            return digest.hexdigest()
    finally:
        if fd != -1:
            os.close(fd)


def _error_path(root: Path, path: str | None) -> str:
    if not path:
        return "."
    candidate = Path(path)
    try:
        return _relative(root, candidate)
    except ValueError:
        return candidate.as_posix()


def audit_evidence_store(root: str | os.PathLike[str]) -> EvidenceAuditReport:
    """Audit a local evidence store without modifying it.

    Only regular files at ``<root>/<two hex chars>/<64 hex chars>.bin`` are
    considered evidence.  A file is valid only when its path digest and its
    content digest agree.  Temporary files, misplaced files, symlinks,
    symlinked directories, unreadable files, and traversal errors are reported
    rather than silently accepted.
    """

    # Do this before resolve(): resolving first would hide that the requested
    # root itself is a symlink and make the audit appear to cover another path.
    requested = Path(root).expanduser()
    if requested.is_symlink():
        raise ValueError("مخزن الأدلة غير موجود أو ليس مجلداً عادياً")
    base = requested.absolute()
    if not base.exists() or not base.is_dir():
        raise ValueError("مخزن الأدلة غير موجود أو ليس مجلداً عادياً")

    checked = 0
    invalid: list[str] = []
    unexpected: list[str] = []
    symlinks: list[str] = []
    traversal_errors: list[str] = []

    def onerror(error: OSError) -> None:
        traversal_errors.append(_error_path(base, getattr(error, "filename", None)))

    for current, dirnames, filenames in os.walk(
        base, topdown=True, followlinks=False, onerror=onerror
    ):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for dirname in dirnames:
            candidate = current_path / dirname
            if candidate.is_symlink():
                symlinks.append(_relative(base, candidate))
            else:
                kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in filenames:
            candidate = current_path / filename
            rel = _relative(base, candidate)
            if candidate.is_symlink():
                symlinks.append(rel)
                continue

            parts = Path(rel).parts
            is_layout = (
                len(parts) == 2
                and len(parts[0]) == 2
                and all(char in "0123456789abcdef" for char in parts[0])
                and len(parts[1]) == 68
                and parts[1].endswith(".bin")
                and all(char in "0123456789abcdef" for char in parts[1][:-4])
                and parts[1][:-4][:2] == parts[0]
            )
            if not is_layout or not candidate.is_file():
                unexpected.append(rel)
                continue

            checked += 1
            expected = parts[1][:-4]
            try:
                actual = _digest(candidate)
            except OSError:
                invalid.append(rel)
                continue
            if actual != expected:
                invalid.append(rel)

    return EvidenceAuditReport(
        checked_files=checked,
        invalid_files=tuple(sorted(invalid)),
        unexpected_files=tuple(sorted(unexpected)),
        symlink_paths=tuple(sorted(symlinks)),
        traversal_errors=tuple(sorted(set(traversal_errors))),
    )
