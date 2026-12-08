from __future__ import annotations

import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

import nubl.core.evidence_audit as evidence_audit
from nubl.core.evidence_audit import audit_evidence_store


class EvidenceAuditTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = TemporaryDirectory()
        self.root = Path(self.tmp.name) / "evidence"
        self.root.mkdir()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _write_evidence(self, content: bytes) -> Path:
        digest = hashlib.sha256(content).hexdigest()
        folder = self.root / digest[:2]
        folder.mkdir()
        path = folder / f"{digest}.bin"
        path.write_bytes(content)
        return path

    def test_valid_store_is_clean(self) -> None:
        self._write_evidence(b"immutable")

        report = audit_evidence_store(self.root)

        self.assertTrue(report.ok)
        self.assertEqual(report.checked_files, 1)
        self.assertEqual(report.invalid_files, ())
        self.assertEqual(report.traversal_errors, ())

    def test_tampering_and_unexpected_files_are_reported(self) -> None:
        path = self._write_evidence(b"original")
        path.write_bytes(b"changed")
        (self.root / "notes.txt").write_text("not evidence", encoding="utf-8")
        (self.root / ".abc.tmp").write_bytes(b"partial")

        report = audit_evidence_store(self.root)

        self.assertFalse(report.ok)
        self.assertEqual(report.checked_files, 1)
        self.assertEqual(report.invalid_files, (path.relative_to(self.root).as_posix(),))
        self.assertEqual(report.unexpected_files, (".abc.tmp", "notes.txt"))

    def test_symlink_is_reported_and_not_followed(self) -> None:
        outside = Path(self.tmp.name) / "outside"
        outside.mkdir()
        (outside / "secret.bin").write_bytes(b"outside")
        link = self.root / "aa"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable on this platform")

        report = audit_evidence_store(self.root)

        self.assertFalse(report.ok)
        self.assertEqual(report.symlink_paths, ("aa",))
        self.assertEqual(report.checked_files, 0)

    def test_symlinked_root_is_rejected_before_resolution(self) -> None:
        target = Path(self.tmp.name) / "target"
        target.mkdir()
        link = Path(self.tmp.name) / "root-link"
        try:
            link.symlink_to(target, target_is_directory=True)
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation is unavailable on this platform")

        with self.assertRaises(ValueError):
            audit_evidence_store(link)

    def test_traversal_error_makes_report_unhealthy(self) -> None:
        denied = self.root / "denied"

        def walk_with_error(base, *, topdown, followlinks, onerror):
            onerror(PermissionError(13, "permission denied", str(denied)))
            yield str(base), [], []

        with patch.object(evidence_audit.os, "walk", side_effect=walk_with_error):
            report = audit_evidence_store(self.root)

        self.assertFalse(report.ok)
        self.assertEqual(report.traversal_errors, ("denied",))

    def test_unreadable_evidence_is_not_silently_clean(self) -> None:
        path = self._write_evidence(b"unreadable")

        with patch.object(evidence_audit, "_digest", side_effect=PermissionError("denied")):
            report = audit_evidence_store(self.root)

        self.assertFalse(report.ok)
        self.assertEqual(report.checked_files, 1)
        self.assertEqual(report.invalid_files, (path.relative_to(self.root).as_posix(),))

    def test_missing_root_is_rejected(self) -> None:
        with self.assertRaises(ValueError):
            audit_evidence_store(self.root / "missing")


if __name__ == "__main__":
    unittest.main()
