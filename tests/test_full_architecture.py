import json
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from ai_gateway import AIGateway
from core.ai_gateway import AIGateway as CoreAIGateway
from computer_adapters import OCRAdapter, OpenClawAdapter
from core.agents.js_analyzer import StaticJavaScriptAnalyzer
from core.agents.planner import PolicyPlanner
from core.agents.verifier import LocalFixtureVerifier
from dataset_exporter import DatasetExporter, redact_text
from orchestrator import Orchestrator
from recon_adapters import PolicyRangeAdapter
from storage import Database
from tool_registry import ToolRegistry


class ArchitectureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Test Program",
            "Test",
            "https://example.com/policy",
        )
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_registry_rejects_unknown_and_free_text_arguments(self):
        with self.assertRaises(PermissionError):
            self.registry.execute(
                "subprocess_shell",
                {"command": "whoami"},
                threading.Event(),
            )
        with self.assertRaises(ValueError):
            self.registry.execute(
                "list_saved_programs",
                {"command": "whoami"},
                threading.Event(),
            )

    def test_passive_scope_and_active_approval_are_enforced(self):
        event = threading.Event()
        orchestrator = Orchestrator(
            self.db,
            self.registry,
            event,
            human_approval=lambda action, scope, reason: False,
        )
        run_id = orchestrator.plan(
            self.db.create_conversation(),
            "passive",
            "قراءة البرامج",
        )
        result = orchestrator.execute_passive(
            run_id,
            "list_saved_programs",
            {},
        )
        self.assertEqual(result[0]["id"], self.program_id)
        with self.assertRaises(PermissionError):
            orchestrator.execute_active_safe(
                run_id,
                "nonexistent",
                {},
                "example.com",
            )

    def test_public_policy_adapter_extracts_domains_and_exclusions(self):
        text = (
            "Allowed: *.example.com and https://app.example.com/login\n"
            "Out of scope: *.excluded.example"
        )
        result = PolicyRangeAdapter().extract(text)
        self.assertIn("*.example.com", result["domains"])
        self.assertIn("https://app.example.com/login", result["urls"])

    def test_planner_only_reads_saved_policy_and_marks_scope_for_review(self):
        self.db.add_policy(
            self.program_id,
            "https://example.com/policy",
            "In scope: *.example.com\nOut of scope: admin.example.com",
        )
        plan = PolicyPlanner(self.db).create_review_plan(self.program_id)
        self.assertTrue(plan.requires_human_review)
        self.assertFalse(plan.active_testing_enabled)
        self.assertIn("*.example.com", plan.candidates["domains"])

    def test_static_javascript_analysis_does_not_make_requests(self):
        source = (
            'fetch("/api/v1/profile?token=sample-secret");\n'
            'const base="https://api.example.test/v2?email=person@example.test";'
        )
        result = StaticJavaScriptAnalyzer().analyze_text(
            source,
            r"C:\private\bundle.js",
        )
        self.assertEqual(result["network_requests_made"], 0)
        self.assertEqual(result["source"], "bundle.js")
        self.assertEqual(
            result["source_sha256"],
            hashlib.sha256(source.encode("utf-8")).hexdigest(),
        )
        self.assertIn("/api/v1/profile?[REDACTED]", result["route_candidates"])
        self.assertTrue(
            all(
                "sample-secret" not in candidate
                and "person@example.test" not in candidate
                for candidate in result["route_candidates"] + result["urls"]
            )
        )
        self.assertEqual(result["evidence"][0]["line_numbers"], [1])
        self.assertEqual(result["evidence"][1]["line_numbers"], [2])
        self.assertEqual(
            result["secret_pattern_candidates"][0]["category"],
            "credential_assignment",
        )
        self.assertNotIn("sample-secret", json.dumps(result))
        self.assertEqual(result["verification_status"], "unverified_static_candidates")

    def test_verifier_accepts_local_fixtures_only_and_never_confirms(self):
        fixture_root = self.root / "fixtures"
        fixture_root.mkdir()
        baseline = fixture_root / "baseline.txt"
        probe = fixture_root / "probe.txt"
        baseline.write_text("status: normal", encoding="utf-8")
        probe.write_text("status: changed-marker", encoding="utf-8")
        verifier = LocalFixtureVerifier(fixture_root)
        result = verifier.compare(baseline, probe, "changed-marker")
        self.assertEqual(result["status"], "candidate")
        self.assertEqual(result["network_requests_made"], 0)
        self.assertIn("human_review_required", result["verification_status"])
        with self.assertRaises(PermissionError):
            verifier.compare(self.root / "outside.txt", probe, "changed-marker")

    def test_dataset_export_requires_explicit_review(self):
        evidence = self.root / "note.txt"
        evidence.write_text("Safe evidence", encoding="utf-8")
        evidence_id = self.db.add_evidence(
            self.program_id,
            "note",
            evidence,
        )
        finding_id = self.db.add_finding(
            self.program_id,
            "Confirmed manual finding",
            "Human reviewed",
            "verified",
            "high",
            evidence_id,
        )
        exporter = DatasetExporter(self.db)
        records = exporter.build_records(include_unreviewed=False)
        self.assertEqual(len(records), 1)
        with self.assertRaises(PermissionError):
            exporter.export_jsonl(
                self.root / "dataset.jsonl",
                review_records=True,
            )
        result = exporter.export_jsonl(
            self.root / "dataset.jsonl",
            review_records={records[0]["_deduplication_sha256"]},
        )
        self.assertEqual(result["record_count"], 1)
        lines = (self.root / "dataset.jsonl").read_text(
            encoding="utf-8"
        ).splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("confirmed", lines[0])
        self.assertFalse((self.root / "dataset.jsonl").read_text(
            encoding="utf-8"
        ).find("Safe evidence") >= 0)

    def test_dataset_export_redacts_private_data_in_carried_fields(self):
        """الحقول المنسوخة من النتيجة تُنقّى بـ redact_private_text لا redact_text."""
        leaked = (
            "https://secret.example.test/p?token=abc123 "
            "C:\\Users\\Alice\\private.txt 10.24.0.5 +1 212 555 0199"
        )

        class _StubDb:
            def findings(self):
                return [
                    {
                        "status": "verified",
                        "title": "x",
                        "description": "y",
                        "confidence": "high",
                        "severity": leaked,
                        "evidence_hash": None,
                    }
                ]

        records = DatasetExporter(_StubDb()).build_records()
        self.assertEqual(len(records), 1)
        blob = json.dumps(records[0], ensure_ascii=False)
        for private_value in (
            "secret.example.test",
            "C:\\Users\\Alice",
            "10.24.0.5",
            "+1 212 555 0199",
        ):
            self.assertNotIn(private_value, blob)

    def test_redaction_removes_api_keys_and_email(self):
        self.assertIn("[REDACTED]", redact_text("Authorization: Bearer abc123"))
        self.assertIn("[REDACTED]", redact_text("api_key=abc123"))
        self.assertNotIn(
            "json-secret",
            redact_text('{"api_key": "json-secret"}'),
        )
        self.assertIn("[REDACTED]", redact_text("person@example.com"))

    def test_openclaw_and_ocr_remain_disabled_or_require_approval(self):
        openclaw = OpenClawAdapter()
        with self.assertRaises(PermissionError):
            openclaw.execute("read_screen", {}, human_approved=True)
        ocr = OCRAdapter()
        with self.assertRaises(PermissionError):
            ocr.extract("missing.png", human_approved=True)
        with self.assertRaises(PermissionError):
            OCRAdapter("tesseract.exe", enabled=True).extract(
                "missing.png",
                human_approved=False,
            )
        external = OpenClawAdapter(
            endpoint="http://example.com/control",
            enabled=True,
        )
        with self.assertRaises(ValueError):
            external.execute("read_screen", {}, human_approved=True)

    @patch("ai_gateway.urllib.request.build_opener")
    def test_openai_gateway_forces_tool_safe_json_response(self, build_opener):
        self.assertIs(CoreAIGateway, AIGateway)

        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def read(self, _limit):
                return json.dumps({
                    "choices": [{
                        "message": {
                            "content": "",
                            "tool_calls": [{
                                "id": "1",
                                "function": {
                                    "name": "list_saved_programs",
                                    "arguments": "{}",
                                },
                            }],
                        }
                    }]
                }).encode("utf-8")

        opener = build_opener.return_value
        opener.open.return_value = Response()
        gateway = AIGateway("OpenAI", "test-model", "test-key")
        response = gateway.chat(
            [{"role": "user", "content": "اعرض البرامج"}],
            self.registry.definitions(),
        )
        self.assertEqual(response.tool_calls[0]["name"], "list_saved_programs")
        request = opener.open.call_args.args[0]
        self.assertEqual(request.get_method(), "POST")
        payload = json.loads(request.data.decode("utf-8"))
        self.assertEqual(payload["tool_choice"], "auto")


if __name__ == "__main__":
    unittest.main()
