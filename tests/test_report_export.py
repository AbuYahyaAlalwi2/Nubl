from __future__ import annotations

import hashlib
import unittest
from dataclasses import dataclass
from datetime import datetime, timezone

from nubl.core.report_export import (
    EvidenceReference,
    LocalReport,
    ReportExportError,
    build_local_report,
    export_markdown,
    render_markdown,
)


class ReportExportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.digest = hashlib.sha256(b"private evidence").hexdigest()
        self.result_digest = hashlib.sha256(b"candidate result").hexdigest()

    def test_metadata_only_export_never_claims_confirmation_or_copies_payload(self) -> None:
        result = {
            "id": "result-1",
            "status": "confirmed",
            "confirmed": True,
            "title": "secret token MUST NOT APPEAR",
            "detail": "private payload MUST NOT APPEAR",
            "rule_id": "local.text_marker",
            "rule_version": "1.0.0",
            "result_sha256": self.result_digest,
            "evidence_ids": ["ev-1"],
            "evidence_hashes": [self.digest],
        }
        report = build_local_report(result, evidence=[{
            "id": "ev-1",
            "sha256": self.digest,
            "kind": "http-response",
            "source_url": "https://example.test/path?token=secret-value",
            "file_path": "/private/evidence.bin",
            "metadata": {"token": "secret-value"},
        }])
        markdown = render_markdown(report)
        self.assertEqual(report.status, "candidate")
        self.assertIn("ev-1", markdown)
        self.assertIn(self.digest, markdown)
        self.assertIn("Redaction is not a guarantee", markdown)
        self.assertIn("not a complete report", markdown)
        self.assertNotIn("secret token", markdown)
        self.assertNotIn("private payload", markdown)
        self.assertNotIn("secret-value", markdown)
        self.assertNotIn("/private/evidence.bin", markdown)
        self.assertNotIn("https://example.test", markdown)
        self.assertNotIn("confirmed", markdown)

    def test_free_form_kind_is_not_rendered(self) -> None:
        report = build_local_report(evidence=[{
            "id": "ev-1",
            "sha256": self.digest,
            "kind": "private-kind-secret",
        }])
        markdown = render_markdown(report)
        self.assertNotIn("private-kind-secret", markdown)
        self.assertNotIn("Kind", markdown)
        self.assertIn("| ID | SHA-256 |", markdown)
        self.assertEqual(report.evidence[0].kind, "")

    def test_markdown_and_url_injection_are_rejected_fail_closed(self) -> None:
        attacks = (
            "ev-1`\n\n[leak](https://attacker.test/?token=x)",
            "ev-1| injected",
            "ev-1\n- injected",
        )
        for attack in attacks:
            with self.subTest(attack=attack), self.assertRaises(ReportExportError):
                build_local_report(evidence=[{"id": attack, "sha256": self.digest}])

    def test_unknown_object_schema_cannot_leak_properties(self) -> None:
        class Hostile:
            @property
            def id(self):
                raise AssertionError("property must not be inspected")

        with self.assertRaises(ReportExportError):
            build_local_report(evidence=[Hostile()])

    def test_dataclass_schema_is_supported_without_arbitrary_metadata(self) -> None:
        @dataclass
        class Ref:
            id: str
            sha256: str
            source_url: str

        report = build_local_report(evidence=[Ref("ev-1", self.digest, "https://secret.test")])
        self.assertNotIn("secret.test", render_markdown(report))

    def test_result_metadata_can_supply_evidence_pairs(self) -> None:
        report = build_local_report({
            "id": "result-2",
            "rule_id": "local.text_marker",
            "rule_version": "1.0.0",
            "result_sha256": self.result_digest,
            "evidence_ids": ["ev-1"],
            "evidence_hashes": [self.digest],
        })
        self.assertEqual(report.evidence[0].evidence_id, "ev-1")
        self.assertEqual(report.rule_ref, "local.text_marker@1.0.0")

    def test_uppercase_result_hash_is_normalized(self) -> None:
        uppercase = self.result_digest.upper()
        report = build_local_report({
            "result_sha256": uppercase,
            "evidence_ids": ["ev-1"],
            "evidence_hashes": [self.digest],
        })
        self.assertEqual(report.result_sha256, self.result_digest)
        self.assertIn(self.result_digest, render_markdown(report))
        self.assertNotIn(uppercase, render_markdown(report))

    def test_source_paths_and_urls_are_ignored_not_exported(self) -> None:
        report = build_local_report(evidence=[{
            "id": "ev-1",
            "sha256": self.digest,
            "source_ref": "file:///home/user/.ssh/id_rsa?token=secret",
            "source_url": "https://user:pass@example.test/private?api_key=secret",
            "file_path": "/home/user/.ssh/id_rsa",
        }])
        markdown = export_markdown(report)
        self.assertNotIn("source_ref", markdown)
        self.assertNotIn("file:///", markdown)
        self.assertNotIn("https://", markdown)
        self.assertNotIn("id_rsa", markdown)
        self.assertNotIn("token=secret", markdown)
        self.assertNotIn("api_key=secret", markdown)

    def test_invalid_identifiers_and_hashes_are_rejected(self) -> None:
        with self.assertRaises(ReportExportError):
            build_local_report(evidence=[{"id": "../escape", "sha256": self.digest}])
        with self.assertRaises(ReportExportError):
            build_local_report(evidence=[{"id": "ev-1", "sha256": "not-a-hash"}])

    def test_non_iterable_evidence_is_report_error(self) -> None:
        with self.assertRaises(ReportExportError):
            build_local_report(evidence=123)  # type: ignore[arg-type]

    def test_generated_at_is_created_internally_as_utc(self) -> None:
        report = build_local_report(evidence=[{"id": "ev-1", "sha256": self.digest}])
        self.assertTrue(report.generated_at.endswith("+00:00"))
        with self.assertRaises(TypeError):
            build_local_report(evidence=[{"id": "ev-1", "sha256": self.digest}], generated_at="untrusted")  # type: ignore[call-arg]

    def test_direct_report_rejects_untrusted_or_non_utc_generated_at(self) -> None:
        args = dict(
            report_id="local-report",
            result_id=None,
            rule_ref=None,
            result_sha256=None,
            evidence=(EvidenceReference("ev-1", self.digest),),
        )
        for generated_at in (
            "untrusted`\n- injected: yes",
            "2026-12-09T04:01:00+03:00",
            "2026-12-09T04:01:00Z",
            "2026-12-09 04:01:00+00:00",
            "2026-12-09X04:01:00+00:00",
            "2026-12-09T04:01:00.1234567+00:00",
        ):
            with self.subTest(generated_at=generated_at), self.assertRaises(ReportExportError):
                LocalReport(generated_at=generated_at, **args)
        valid = datetime.now(timezone.utc).isoformat()
        self.assertEqual(LocalReport(generated_at=valid, **args).generated_at, valid)

    def test_export_markdown_is_text_only_and_has_no_destination_interface(self) -> None:
        report = build_local_report(evidence=[{"id": "ev-1", "sha256": self.digest}])
        self.assertIsInstance(export_markdown(report), str)
        with self.assertRaises(TypeError):
            export_markdown(report, "/tmp/should-not-be-written")  # type: ignore[call-arg]

    def test_generator_is_bounded_without_materializing_the_whole_stream(self) -> None:
        consumed = 0

        def references():
            nonlocal consumed
            for index in range(10_000):
                consumed += 1
                yield {"id": f"ev-{index}", "sha256": self.digest}

        with self.assertRaises(ReportExportError):
            build_local_report(evidence=references())
        self.assertEqual(consumed, 501)

    def test_more_than_500_result_pairs_are_rejected(self) -> None:
        with self.assertRaises(ReportExportError):
            build_local_report({
                "evidence_ids": [f"ev-{index}" for index in range(501)],
                "evidence_hashes": [self.digest] * 501,
            })


if __name__ == "__main__":
    unittest.main()
