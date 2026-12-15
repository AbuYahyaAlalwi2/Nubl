import hashlib
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.agents.chain_report_agent import FindingChainReportAgent
from core.agents.contradiction_agent import PolicyContradictionAgent
from core.agents.dedup_verifier import PendingFindingVerifier
from core.agents.deduplicator import LocalDeduplicator
from core.agents.policy_scope_guard import PolicyScopeGuardAgent
from core.analyzers.js_har_analyzer import JSHarAnalyzer
from core.nlp_orchestrator import NLPOrchestrator
from core.agents.report_synthesizer import LocalReportSynthesizer
from core.importers.scan_importer import ScanImporter
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry


class StageThreeAgentTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Local program")

    def tearDown(self):
        self.temporary.cleanup()

    def _add_import(self, records, name="local.json"):
        deduplicator = LocalDeduplicator()
        normalized = []
        for record in records:
            item = {
                "title": record.get("title", ""),
                "description": record.get("description", ""),
                "category": record.get("category", ""),
                "location": record.get("location", ""),
                "severity": record.get("severity", "unknown"),
                "status": "candidate",
                "confidence": "low",
                "verification_status": "unverified_import",
            }
            for key in ("baseline_response", "probe_response", "evidence_hashes"):
                if key in record:
                    item[key] = record[key]
            item["fingerprint"] = deduplicator.fingerprint(item)
            normalized.append(item)
        encoded = json.dumps(normalized, ensure_ascii=False, sort_keys=True)
        digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
        return self.db.add_scan_import(
            program_id=self.program_id,
            source_filename=name,
            source_format="json",
            source_sha256=digest,
            size_bytes=len(encoded.encode("utf-8")),
            records=normalized,
        )

    def test_scope_guard_isolates_out_of_scope_and_unmatched_records(self):
        self.db.add_asset(
            self.program_id,
            "domain",
            "*.example.test",
            "in_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "admin.example.test",
            "out_of_scope",
        )
        self.db.add_policy(
            self.program_id,
            "https://example.test/policy",
            "In scope: *.example.test\nOut of scope: admin.example.test",
        )
        self._add_import([
            {
                "title": "API endpoint",
                "location": "https://api.example.test/v1/users",
            },
            {
                "title": "Excluded endpoint",
                "location": "https://admin.example.test/v1/users",
            },
            {
                "title": "Unknown endpoint",
                "location": "https://other.test/v1/users",
            },
            {"title": "Relative route", "location": "/api/v1/users"},
        ])

        result = PolicyScopeGuardAgent().assess_program_imports(
            self.db,
            self.program_id,
        )

        self.assertEqual(result["counts"], {
            "eligible": 1,
            "isolated_out_of_scope": 1,
            "review_required": 2,
            "total": 4,
        })
        self.assertEqual(
            result["isolated_out_of_scope"][0]["scope_decision"]["status"],
            "excluded",
        )
        self.assertTrue(all(
            item["scope_decision"]["status"] != "excluded"
            for item in result["eligible_records"] + result["review_required"]
        ))
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audit = next(
            item
            for item in self.db.audit_entries(limit=20)
            if item["entity"] == "analysis_agent"
            and "policy_scope_guard" in item["details"]
        )
        self.assertRegex(audit["entity_id"], r"^[a-f0-9]{64}$")
        self.assertIn("output_sha256", audit["details"])

    def test_contradiction_agent_uses_saved_policy_imports_and_js_artifacts(self):
        self.db.add_asset(
            self.program_id,
            "domain",
            "app.example.test",
            "in_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "admin.example.test",
            "out_of_scope",
        )
        self.db.add_policy(
            self.program_id,
            "https://example.test/policy",
            (
                "Authentication required for all API access. "
                "No admin endpoints are supported."
            ),
        )
        self._add_import([{
            "title": "Public unauthenticated endpoint",
            "description": "Possible API path /api/admin/users",
            "location": "https://app.example.test/api/admin/users",
        }, {
            "title": "Excluded endpoint",
            "description": "Do not analyze this route",
            "location": "https://admin.example.test/api/secret",
        }])
        javascript = self.root / "bundle.js"
        javascript.write_text(
            'fetch("https://app.example.test/api/v2/billing");',
            encoding="utf-8",
        )
        analyzed = JSHarAnalyzer(
            self.db,
            program_id=self.program_id,
        ).analyze_file(javascript)

        result = PolicyContradictionAgent().analyze_program(
            self.db,
            self.program_id,
        )

        candidate_types = {item["type"] for item in result["candidates"]}
        self.assertIn("policy_feature_conflict_candidate", candidate_types)
        self.assertIn(
            "authentication_policy_mismatch_candidate",
            candidate_types,
        )
        self.assertTrue(any(
            item["location"] == "/api/v2/billing"
            for item in result["candidates"]
        ))
        self.assertEqual(result["analysis_artifacts"], 1)
        self.assertGreater(result["ignored_unscoped_observations"], 0)
        self.assertFalse(any(
            "/api/secret" in item["location"]
            for item in result["candidates"]
        ))
        self.assertGreater(analyzed["artifact_id"], 0)
        self.assertEqual(result["model_routing"]["provider"], "not_invoked")
        self.assertEqual(result["network_requests_made"], 0)
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_dedup_verifier_quarantines_duplicates_generic_and_unscoped(self):
        self.db.add_asset(
            self.program_id,
            "domain",
            "app.example.test",
            "in_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "admin.example.test",
            "out_of_scope",
        )
        self._add_import([
            {
                "title": "Same response",
                "category": "http",
                "location": "https://app.example.test/api/a",
                "baseline_response": "generic page",
                "probe_response": "generic page",
            },
            {
                "title": "Same response",
                "category": "http",
                "location": "https://app.example.test/api/a",
                "baseline_response": "generic page",
                "probe_response": "generic page",
            },
            {
                "title": "Changed saved response",
                "category": "http",
                "location": "https://app.example.test/api/b",
                "baseline_response": "baseline text",
                "probe_response": "changed text",
                "severity": "medium",
            },
            {
                "title": "Out of scope",
                "location": "https://admin.example.test/api/private",
            },
            {
                "title": "Unmatched host",
                "location": "https://unknown.test/api/private",
            },
        ])

        result = PendingFindingVerifier().quarantine_program_imports(
            self.db,
            self.program_id,
        )

        statuses = {item["status"] for item in result["quarantined"]}
        self.assertIn("generic_response", statuses)
        self.assertIn("duplicate", statuses)
        self.assertIn("pending", statuses)
        self.assertIn("out_of_scope", statuses)
        self.assertIn("unscoped", statuses)
        self.assertEqual(result["final_findings_created"], 0)
        self.assertEqual(self.db.counts()["findings"], 0)
        self.assertEqual(len(self.db.pending_findings(self.program_id)), 5)
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.connect(write=True) as connection:
                connection.execute(
                    "UPDATE pending_findings SET status = 'pending' WHERE id = 1"
                )
        backup = self.root / "stage3-backup.zip"
        self.db.backup_archive(backup)
        restored_path = Database.restore_archive(
            backup,
            self.root / "restored",
        )
        restored = Database(restored_path)
        self.assertEqual(len(restored.pending_findings(self.program_id)), 5)
        self.assertTrue(restored.verify_audit_chain()["ok"])

    def test_imported_response_pairs_are_compared_as_hashes_only(self):
        self.db.add_asset(
            self.program_id,
            "domain",
            "app.example.test",
            "in_scope",
        )
        source = self.root / "responses.json"
        source.write_text(
            json.dumps({
                "findings": [{
                    "title": "Saved response pair",
                    "url": "https://app.example.test/api/resource",
                    "baseline_response": "status=ok&token=private-one",
                    "probe_response": "status=ok&token=private-two",
                }],
            }),
            encoding="utf-8",
        )
        ScanImporter().import_file(self.db, self.program_id, source)
        imported = next(
            item
            for item in self.db.scan_import_records(self.program_id)
            if item["title"] == "Saved response pair"
        )
        serialized = json.dumps(imported, ensure_ascii=False)
        comparison = imported["saved_response_comparison"]

        self.assertEqual(comparison["status"], "identical")
        self.assertRegex(comparison["baseline_sha256"], r"^[a-f0-9]{64}$")
        self.assertEqual(
            comparison["baseline_sha256"],
            comparison["probe_sha256"],
        )
        self.assertNotIn("private-one", serialized)
        self.assertNotIn("private-two", serialized)
        result = PendingFindingVerifier().quarantine_program_imports(
            self.db,
            self.program_id,
        )
        pending = next(
            item
            for item in self.db.pending_findings(self.program_id)
            if item["title"] == "Saved response pair"
        )
        self.assertEqual(pending["status"], "generic_response")

    def test_chain_report_requires_reviewed_low_medium_in_scope_findings(self):
        self.db.add_asset(
            self.program_id,
            "domain",
            "app.example.test",
            "in_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "admin.example.test",
            "out_of_scope",
        )
        evidence_files = []
        evidence_ids = []
        for index in range(2):
            path = self.root / "evidence-{}.txt".format(index)
            path.write_text("local evidence {}".format(index), encoding="utf-8")
            evidence_files.append(path)
            evidence_ids.append(
                self.db.add_evidence(self.program_id, "text", path)
            )
        self.db.add_finding(
            self.program_id,
            "Low impact observation",
            "Saved local note one",
            "verified",
            "high",
            evidence_ids[0],
            severity="low",
            scope_reference="https://app.example.test/api/a",
        )
        self.db.add_finding(
            self.program_id,
            "Medium impact observation",
            "Saved local note two",
            "reported",
            "medium",
            evidence_ids[1],
            severity="medium",
            scope_reference="https://app.example.test/api/b",
        )
        self.db.add_finding(
            self.program_id,
            "Excluded observation",
            "Must not enter the chain",
            "verified",
            "high",
            severity="medium",
            scope_reference="https://admin.example.test/api/c",
        )
        self.db.add_finding(
            self.program_id,
            "High severity item",
            "Outside the chain severity filter",
            "verified",
            "high",
            severity="high",
            scope_reference="https://app.example.test/api/d",
        )

        result = FindingChainReportAgent().draft_program_chains(
            self.db,
            self.program_id,
        )
        report = LocalReportSynthesizer().draft_program_report(
            self.db,
            self.program_id,
        )

        self.assertEqual(result["chain_count"], 1)
        self.assertEqual(len(result["chains"][0]["finding_ids"]), 2)
        self.assertEqual(
            set(result["chains"][0]["evidence_sha256"]),
            {item["sha256"] for item in self.db.evidence()},
        )
        self.assertIn("لا ترسل طلبات جديدة", result["markdown"])
        self.assertEqual(report["included_findings"], 3)
        self.assertNotIn("Excluded observation", report["markdown"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_agent_tools_are_registered_and_require_nlp_approval(self):
        registry = ToolRegistry()
        registry.bind_database(self.db)
        agent_tools = {
            "assess_imported_scope",
            "analyze_policy_contradictions",
            "quarantine_imported_findings",
            "draft_finding_chains",
        }
        definitions = {
            definition.name: definition
            for definition in registry.definitions()
        }
        self.assertTrue(agent_tools.issubset(definitions))
        self.assertTrue(all(
            definitions[name].permission_level == "passive"
            for name in agent_tools
        ))

        calls = [
            {"name": name, "arguments": {"program_id": self.program_id}}
            for name in sorted(agent_tools)
        ]
        prepared, rejected = NLPOrchestrator().prepare_tool_calls(
            calls,
            registry,
        )
        self.assertEqual(len(prepared), 4)
        self.assertEqual(rejected, [])
        run_id = self.db.create_run(
            self.db.create_conversation(),
            "local_analysis",
            {},
        )
        orchestrator = Orchestrator(self.db, registry)
        with self.assertRaises(PermissionError):
            NLPOrchestrator().execute_approved(
                run_id,
                prepared,
                orchestrator,
                approved=False,
            )
        approved_call, rejected = NLPOrchestrator().prepare_tool_calls(
            [{
                "name": "assess_imported_scope",
                "arguments": {"program_id": self.program_id},
            }],
            registry,
        )
        self.assertEqual(rejected, [])
        execution = NLPOrchestrator().execute_approved(
            run_id,
            approved_call,
            orchestrator,
            approved=True,
        )
        self.assertEqual(execution[0]["result"]["counts"]["total"], 0)

    def test_v6_schema_migrates_with_existing_findings_preserved(self):
        finding_id = self.db.add_finding(
            self.program_id,
            "Existing finding",
            "Existing description",
            "verified",
            "medium",
        )
        with self.db.connect(write=True) as connection:
            connection.execute(
                "DROP TRIGGER pending_findings_no_update"
            )
            connection.execute(
                "DROP TRIGGER pending_findings_no_delete"
            )
            connection.execute("DROP TABLE pending_findings")
            connection.execute("DROP TRIGGER analysis_artifacts_no_update")
            connection.execute("DROP TRIGGER analysis_artifacts_no_delete")
            connection.execute("DROP TABLE analysis_artifacts")
            connection.execute("ALTER TABLE findings DROP COLUMN severity")
            connection.execute("ALTER TABLE findings DROP COLUMN scope_reference")
            connection.execute("PRAGMA user_version = 6")

        migrated = Database(self.db.path)

        finding = next(
            item for item in migrated.findings() if item["id"] == finding_id
        )
        self.assertEqual(finding["title"], "Existing finding")
        self.assertEqual(finding["severity"], "unknown")
        self.assertEqual(finding["scope_reference"], "")
        self.assertEqual(migrated.pending_findings(), [])
        self.assertTrue(list(self.root.glob("nubl.pre-migration-*.zip")))
        self.assertTrue(migrated.verify_audit_chain()["ok"])


if __name__ == "__main__":
    unittest.main()
