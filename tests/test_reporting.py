from __future__ import annotations

import hashlib
import tempfile
import unittest
from pathlib import Path

from nubl.core.reporting import (
    Outcome,
    ReportError,
    build_report,
    export_markdown,
    render_markdown,
    review_report,
)


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.digest = hashlib.sha256(b"private evidence").hexdigest()
        self.evidence = [{"id": "ev-1", "sha256": self.digest, "kind": "http-response"}]

    def test_candidate_report_contains_references_not_sensitive_content(self):
        result = {
            "id": "result-1",
            "status": "candidate",
            "confirmed": True,  # hostile/stale input must not auto-confirm
            "title": "secret token MUST NOT APPEAR",
            "detail": "private payload MUST NOT APPEAR",
            "evidence_ids": ["ev-1"],
            "evidence_hashes": [self.digest],
            "rule_id": "local.text_marker",
            "result_sha256": hashlib.sha256(b"result").hexdigest(),
        }
        report = build_report(result, evidence=self.evidence)
        markdown = render_markdown(report)
        self.assertEqual(report.outcome, Outcome.CANDIDATE)
        self.assertIn("ev-1", markdown)
        self.assertIn(self.digest, markdown)
        self.assertIn("http-response", markdown)
        self.assertNotIn("secret token", markdown)
        self.assertNotIn("private payload", markdown)

    def test_confirmation_requires_explicit_review(self):
        report = build_report(evidence=self.evidence)
        with self.assertRaises(ReportError):
            build_report(evidence=self.evidence, outcome="confirmed")
        reviewed = review_report(
            report, reviewer="alice", outcome="confirmed", rationale="Manually checked the recorded evidence."
        )
        self.assertEqual(reviewed.outcome, Outcome.CONFIRMED)
        self.assertEqual(reviewed.review.reviewer, "alice")
        self.assertIn("alice", render_markdown(reviewed))

    def test_review_supports_non_confirmation_outcomes(self):
        report = build_report(evidence=self.evidence)
        reviewed = review_report(report, reviewer="alice", outcome="false_positive", rationale="Not reproducible.")
        self.assertEqual(reviewed.outcome, Outcome.FALSE_POSITIVE)
        self.assertIn("false_positive", render_markdown(reviewed))

    def test_input_validation_rejects_bad_hash_control_chars_and_credentials(self):
        with self.assertRaises(ReportError):
            build_report(evidence=[{"id": "ev-1", "sha256": "not-a-hash"}])
        with self.assertRaises(ReportError):
            build_report(evidence=[{"id": "../escape", "sha256": self.digest}])
        with self.assertRaises(ReportError):
            build_report(evidence=[{"id": "ev-1", "sha256": self.digest, "source_url": "https://user:pass@example.test"}])
        with self.assertRaises(ReportError):
            review_report(build_report(evidence=self.evidence), reviewer="alice", outcome="confirmed", rationale="bad\x00input")

    def test_markdown_export_is_local_and_does_not_overwrite_directory(self):
        report = build_report(evidence=self.evidence)
        with tempfile.TemporaryDirectory() as directory:
            destination = Path(directory) / "report.md"
            returned = export_markdown(report, destination)
            self.assertEqual(returned, destination)
            self.assertEqual(destination.read_text(encoding="utf-8"), render_markdown(report))
            with self.assertRaises(ReportError):
                export_markdown(report, directory)


if __name__ == "__main__":
    unittest.main()
