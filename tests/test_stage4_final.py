import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from PySide6.QtWidgets import QApplication

from core.agents.chain_report_agent import FindingChainReportAgent
from core.agents.contradiction_agent import PolicyContradictionAgent
from core.agents.dedup_verifier import PendingFindingVerifier
from core.agents.model_enrichment import AgentModelEnricher
from core.importers.scan_importer import ScanImporter
from core.nlp_orchestrator import NLPOrchestrator
from dataset_exporter import DatasetExporter
from orchestrator import Orchestrator
from storage import SCHEMA_VERSION, Database
from tool_registry import ToolRegistry
from workspace import ConversationPage, is_local_command, run_local_command


FIXTURES = Path(__file__).parent / "fixtures_lab"


class Settings:
    def __init__(self, values):
        self.values = values

    def value(self, key, default=None, type=None):
        value = self.values.get(key, default)
        if type is bool:
            return value is True or str(value).lower() in {"1", "true", "yes"}
        if type is str:
            return str(value)
        return value


class FakeGateway:
    response_text = '{"summary":"مراجعة","considerations":["تحقق محلياً"]}'
    last_messages = None

    def __init__(self, provider, model, api_key):
        self.provider = provider
        self.model = model
        self.api_key = api_key

    def chat(self, messages):
        type(self).last_messages = messages
        return type("Response", (), {"text": self.response_text})()


class StageFourFinalTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Synthetic local program")
        self.db.add_asset(
            self.program_id,
            "domain",
            "*.example.test",
            "in_scope",
        )

    def tearDown(self):
        self.temporary.cleanup()

    def _import_fixture(self, name):
        return ScanImporter().import_file(
            self.db,
            self.program_id,
            FIXTURES / name,
        )

    def test_lab_contradiction_scenario_uses_policy_and_local_har(self):
        policy = (FIXTURES / "scenario_contradiction_policy.txt").read_text(
            encoding="utf-8"
        )
        self.db.add_policy(
            self.program_id,
            "https://example.test/policy",
            policy,
        )
        imported = self._import_fixture("scenario_contradiction.har")

        result = PolicyContradictionAgent().analyze_program(
            self.db,
            self.program_id,
        )
        command_result = run_local_command(
            self.db,
            "افحص التناقض مع السياسة Synthetic local program",
            threading.Event(),
        )

        candidate_types = {item["type"] for item in result["candidates"]}
        self.assertIn("policy_feature_conflict_candidate", candidate_types)
        self.assertIn("rule_based_hypotheses_human_review_required", command_result)
        self.assertTrue(is_local_command("افحص التناقض مع السياسة"))
        self.assertEqual(imported["network_requests_made"], 0)
        self.assertEqual(result["ai_assisted_notes"]["status"], "not_requested")
        self.assertEqual(result["model_requests_attempted"], 0)
        self.assertEqual(result["network_requests_made"], 0)
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_agent_enrichment_receives_only_controlled_fields_after_opt_in(self):
        self.db.add_policy(
            self.program_id,
            "https://example.test/policy",
            "Authentication is required for API access.",
        )
        self._import_fixture("scenario_contradiction.har")
        observed = []

        def enrich(task_type, payload):
            observed.append((task_type, payload))
            return {
                "status": "completed",
                "provider": "Ollama",
                "model": "local-test",
                "summary": "ملخص احتمالي",
                "considerations": [],
                "model_requests_attempted": 1,
            }

        result = PolicyContradictionAgent().analyze_program(
            self.db,
            self.program_id,
            ai_enrichment=True,
            model_enricher=enrich,
        )

        self.assertEqual(len(observed), 1)
        task_type, sent_payload = observed[0]
        self.assertEqual(task_type, "hypothesis_suggestions")
        serialized = json.dumps(sent_payload, ensure_ascii=False)
        self.assertNotIn("app.example.test", serialized)
        self.assertNotIn("/api/", serialized)
        self.assertNotIn("Authentication is required", serialized)
        self.assertTrue(result["ai_assisted_notes"]["summary"])
        self.assertEqual(result["model_requests_attempted"], 1)

    def test_lab_false_positive_scenario_quarantines_duplicates_and_generic(self):
        self._import_fixture("scenario_false_positives.json")

        result = PendingFindingVerifier().quarantine_program_imports(
            self.db,
            self.program_id,
        )

        statuses = [item["status"] for item in result["quarantined"]]
        self.assertIn("duplicate", statuses)
        self.assertIn("generic_response", statuses)
        self.assertIn("pending", statuses)
        self.assertEqual(result["final_findings_created"], 0)
        self.assertEqual(self.db.counts()["findings"], 0)
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_lab_vulnerability_chain_fixture_generates_reviewable_draft(self):
        scenario = json.loads(
            (FIXTURES / "scenario_vuln_chain.json").read_text(encoding="utf-8")
        )
        self.assertEqual(scenario["scope"], "https://app.example.test")
        for item in scenario["findings"]:
            self.db.add_finding(
                self.program_id,
                item["title"],
                item["description"],
                item["status"],
                item["confidence"],
                severity=item["severity"],
                scope_reference=item["scope_reference"],
            )

        result = FindingChainReportAgent().draft_program_chains(
            self.db,
            self.program_id,
        )

        self.assertEqual(result["chain_count"], 1)
        self.assertEqual(len(result["chains"][0]["finding_ids"]), 3)
        self.assertIn("مرشحات تحليلية فقط", result["markdown"])
        self.assertEqual(result["ai_assisted_notes"]["status"], "not_requested")
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_chain_enrichment_receives_only_aggregate_categories(self):
        scenario = json.loads(
            (FIXTURES / "scenario_vuln_chain.json").read_text(encoding="utf-8")
        )
        for item in scenario["findings"]:
            self.db.add_finding(
                self.program_id,
                item["title"],
                item["description"],
                item["status"],
                item["confidence"],
                severity=item["severity"],
                scope_reference=item["scope_reference"],
            )
        observed = []

        def enrich(task_type, payload):
            observed.append((task_type, payload))
            return {
                "status": "completed",
                "provider": "Ollama",
                "model": "local-test",
                "summary": "ملاحظة احتمالية",
                "considerations": [],
                "model_requests_attempted": 1,
            }

        result = FindingChainReportAgent().draft_program_chains(
            self.db,
            self.program_id,
            ai_enrichment=True,
            model_enricher=enrich,
        )

        self.assertEqual(observed[0][0], "report_drafts")
        serialized = json.dumps(observed[0][1], ensure_ascii=False)
        self.assertNotIn("app.example.test", serialized)
        self.assertNotIn("Authentication control observation", serialized)
        self.assertEqual(observed[0][1]["finding_count"], 3)
        self.assertEqual(result["model_requests_attempted"], 1)
        self.assertIn("اقتراح AI للمراجعة فقط", result["ai_assisted_notes"]["summary"])

    def test_ai_enrichment_requires_consent_and_sends_only_allowlisted_summary(self):
        settings = Settings({
            "providers/provider": "Ollama",
            "providers/ollama/enabled": True,
            "providers/ollama/model": "local-test",
            "providers/ollama/tasks": ["hypothesis_suggestions"],
        })
        client = AgentModelEnricher(
            settings,
            lambda _provider: self.fail("Ollama must not read cloud credentials"),
            gateway_factory=FakeGateway,
        )
        safe_result = client.enrich(
            "hypothesis_suggestions",
            {
                "policy_signals": {"authentication_required": True},
                "candidate_types": ["policy_conflict"],
                "untrusted_path": "C:\\Users\\Private\\secret.txt",
                "personal_email": "person@example.test",
            },
        )
        sent = FakeGateway.last_messages[-1]["content"]

        self.assertEqual(safe_result["status"], "completed")
        self.assertEqual(safe_result["model_requests_attempted"], 1)
        self.assertNotIn("C:\\Users", sent)
        self.assertNotIn("person@example.test", sent)
        self.assertNotIn("untrusted_path", sent)
        self.assertEqual(
            AgentModelEnricher._sanitize_payload(
                "hypothesis_suggestions",
                {
                    "policy_signals": {},
                    "candidate_types": [],
                    "url": "https://private.example.test",
                },
            ),
            {"policy_signals": {}, "candidate_types": []},
        )
        offline = AgentModelEnricher(
            Settings({}),
            lambda _provider: self.fail("no configured provider should be read"),
            gateway_factory=lambda *_args: self.fail("no provider means no request"),
        ).enrich(
            "hypothesis_suggestions",
            {"policy_signals": {}, "candidate_types": []},
        )
        self.assertEqual(offline["status"], "unavailable")
        self.assertEqual(offline["model_requests_attempted"], 0)

    def test_chat_ai_enrichment_checkbox_is_separate_and_model_cannot_opt_in(self):
        registry = ToolRegistry()
        registry.bind_database(self.db)
        prepared, rejected = NLPOrchestrator().prepare_tool_calls(
            [{
                "name": "analyze_policy_contradictions",
                "arguments": {
                    "program_id": self.program_id,
                    "ai_enrichment": True,
                },
            }],
            registry,
        )
        self.assertEqual(rejected, [])
        self.assertFalse(prepared[0]["arguments"]["ai_enrichment"])

        page = ConversationPage(self.db, lambda _index: None)
        pending = {
            "calls": prepared,
            "approved": False,
            "event": threading.Event(),
            "ai_enrichment_routes": {
                "analyze_policy_contradictions": {
                    "provider": "Ollama",
                    "model": "local-test",
                },
            },
        }
        page.request_tool_approval(pending)
        self.assertFalse(page.ai_enrichment_consent.isHidden())
        self.assertFalse(page.ai_enrichment_consent.isChecked())
        page.ai_enrichment_consent.setChecked(True)
        page.approve_tools_button.click()

        self.assertTrue(pending["approved"])
        self.assertTrue(pending["ai_enrichment_approved"])
        self.assertTrue(pending["calls"][0]["arguments"]["ai_enrichment"])
        page.close()

    def test_pending_promotion_requires_explicit_approval_scope_and_audit(self):
        self._import_fixture("scenario_false_positives.json")
        PendingFindingVerifier().quarantine_program_imports(
            self.db,
            self.program_id,
        )
        pending = next(
            item
            for item in self.db.pending_findings(self.program_id)
            if item["status"] == "pending"
        )

        with self.assertRaises(PermissionError):
            self.db.promote_pending_finding(pending["id"])
        generic = next(
            item
            for item in self.db.pending_findings(self.program_id)
            if item["status"] == "generic_response"
        )
        with self.assertRaises(PermissionError):
            self.db.promote_pending_finding(
                generic["id"],
                human_approved=True,
            )

        registry = ToolRegistry()
        registry.bind_database(self.db)
        call, rejected = NLPOrchestrator().prepare_tool_calls(
            [{
                "name": "promote_pending_finding",
                "arguments": {"pending_id": pending["id"]},
            }],
            registry,
        )
        self.assertEqual(rejected, [])
        run_id = self.db.create_run(
            self.db.create_conversation(),
            "local_review",
            {},
        )
        orchestrator = Orchestrator(self.db, registry)
        with self.assertRaises(PermissionError):
            NLPOrchestrator().execute_approved(
                run_id,
                call,
                orchestrator,
                approved=False,
            )
        result = NLPOrchestrator().execute_approved(
            run_id,
            call,
            orchestrator,
            approved=True,
        )[0]["result"]

        self.assertEqual(result["status"], "candidate")
        self.assertEqual(
            result["verification_status"],
            "unverified_human_review_required",
        )
        final = next(
            item for item in self.db.findings()
            if item["id"] == result["finding_id"]
        )
        self.assertEqual(final["status"], "candidate")
        self.assertEqual(final["scope_reference"], pending["location"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        with self.db.connect() as connection:
            promotion = connection.execute(
                "SELECT input_sha256, output_sha256, human_approved "
                "FROM pending_finding_promotions WHERE pending_finding_id = ?",
                (pending["id"],),
            ).fetchone()
        self.assertEqual(promotion["human_approved"], 1)
        self.assertEqual(len(promotion["input_sha256"]), 64)
        self.assertEqual(len(promotion["output_sha256"]), 64)
        with self.assertRaises(ValueError):
            self.db.promote_pending_finding(
                pending["id"],
                human_approved=True,
            )
        with self.db.connect() as connection:
            self.assertEqual(
                connection.execute("PRAGMA user_version").fetchone()[0],
                SCHEMA_VERSION,
            )

    def test_arabic_local_actions_require_approval_and_remain_offline(self):
        self._import_fixture("scenario_false_positives.json")
        command = "صفّ المكرر للبرنامج Synthetic local program"

        with self.assertRaises(PermissionError):
            run_local_command(self.db, command, threading.Event())
        self.assertTrue(is_local_command(command))
        result = json.loads(run_local_command(
            self.db,
            command,
            threading.Event(),
            approved=True,
        ))
        self.assertEqual(result["final_findings_created"], 0)
        self.assertGreater(result["counts"]["pending"], 0)

        pending = next(
            item
            for item in self.db.pending_findings(self.program_id)
            if item["status"] == "pending"
        )
        promote_command = (
            "رقِّ النتيجة المحجورة رقم {} إلى النتائج النهائية".format(
                pending["id"]
            )
        )
        with self.assertRaises(PermissionError):
            run_local_command(self.db, promote_command, threading.Event())
        promoted = json.loads(run_local_command(
            self.db,
            promote_command,
            threading.Event(),
            approved=True,
        ))
        self.assertEqual(promoted["status"], "candidate")
        self.assertEqual(promoted["network_requests_made"], 0)

    def test_dataset_export_is_reviewed_redacted_and_audited(self):
        evidence = self.root / "private-note.txt"
        evidence.write_text("local fixture", encoding="utf-8")
        evidence_id = self.db.add_evidence(
            self.program_id,
            "text",
            evidence,
        )
        self.db.add_finding(
            self.program_id,
            "Contact person@example.test at C:\\Users\\Alice\\private.txt",
            "See https://secret.example.test/private?token=abc123; "
            "local file /home/alice/private/notes.txt; phone +1 212 555 0199.",
            "verified",
            "high",
            evidence_id,
            severity="medium",
            scope_reference="https://app.example.test/api/item",
        )
        exporter = DatasetExporter(self.db)
        records = exporter.build_records()

        self.assertEqual(len(records), 1)
        self.assertNotIn("Synthetic local program", json.dumps(records[0]))
        with self.assertRaises(PermissionError):
            exporter.build_records(include_unreviewed=True)
        destination = self.root / "dataset.jsonl"
        with self.assertRaises(PermissionError):
            exporter.export_jsonl(destination, review_records=True)
        with self.assertRaises(ValueError):
            exporter.export_jsonl(
                destination,
                review_records={"0" * 64},
            )
        exported = exporter.export_jsonl(
            destination,
            review_records={records[0]["_deduplication_sha256"]},
        )
        content = destination.read_text(encoding="utf-8")
        for private_value in (
            "person@example.test",
            "C:\\Users\\Alice",
            "secret.example.test",
            "/home/alice",
            "+1 212 555 0199",
        ):
            self.assertNotIn(private_value, content)
        self.assertIn("evidence_references", content)
        self.assertEqual(exported["sha256"], self._sha256(destination))
        card = json.loads(Path(exported["card_path"]).read_text(encoding="utf-8"))
        self.assertEqual(card["dataset_sha256"], exported["sha256"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        self.assertTrue(any(
            exported["sha256"] in item["details"]
            for item in self.db.audit_entries(limit=10)
        ))

    @staticmethod
    def _sha256(path):
        import hashlib

        return hashlib.sha256(path.read_bytes()).hexdigest()


if __name__ == "__main__":
    unittest.main()
