import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.agents.deduplicator import LocalDeduplicator
from core.agents.har_analyzer import LocalHarAnalyzer
from core.agents.report_synthesizer import LocalReportSynthesizer
from core.agents.scope_guard import PolicyScopeGuard
from core.analyzers.passive_auditor import PassiveHeaderAuditor
from core.importers.scan_importer import MAX_IMPORT_BYTES, ScanImporter
from tool_registry import ToolRegistry
from storage import Database


class LocalAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Example",
            "Test",
            "https://example.test/policy",
        )

    def tearDown(self):
        self.temporary.cleanup()

    def test_scope_guard_checks_saved_hosts_paths_and_exclusions_without_authorizing(self):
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
        guard = PolicyScopeGuard()
        included = guard.check_url(
            self.program_id,
            "https://api.example.test/v1",
            self.db,
        )
        excluded = guard.check_url(
            self.program_id,
            "https://admin.example.test/",
            self.db,
        )
        apex = guard.check_url(
            self.program_id,
            "https://example.test/",
            self.db,
        )
        self.assertEqual(included["status"], "recorded_in_scope")
        self.assertFalse(included["authorization_confirmed"])
        self.assertTrue(included["human_review_required"])
        self.assertEqual(excluded["status"], "excluded")
        self.assertEqual(apex["status"], "not_listed")
        self.assertEqual(included["network_requests_made"], 0)
        with self.assertRaises(ValueError):
            guard.check_url(
                self.program_id,
                "https://user:password@example.test/",
                self.db,
            )

    def test_passive_header_auditor_never_returns_cookie_values(self):
        result = PassiveHeaderAuditor().audit([
            {"name": "Access-Control-Allow-Origin", "value": "*"},
            {"name": "Access-Control-Allow-Credentials", "value": "true"},
            {
                "name": "Set-Cookie",
                "value": "session=private-cookie; SameSite=None",
            },
        ])
        serialized = json.dumps(result)
        self.assertIn("cors_wildcard_origin", serialized)
        self.assertIn("cors_wildcard_with_credentials", serialized)
        self.assertIn("cookie_flags_missing", serialized)
        self.assertNotIn("private-cookie", serialized)
        self.assertEqual(result["network_requests_made"], 0)

    def test_har_analysis_redacts_values_and_extracts_local_observations(self):
        document = {
            "log": {
                "entries": [{
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/v1/user?access_token=secret-value",
                        "headers": [
                            {"name": "Authorization", "value": "Bearer token-secret-value"}
                        ],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {"name": "Content-Security-Policy", "value": "default-src *"},
                            {"name": "Set-Cookie", "value": "sid=private; HttpOnly"},
                        ],
                    },
                }],
            },
        }
        source = json.dumps(document)
        result = LocalHarAnalyzer().analyze(document, raw_text=source)
        serialized = json.dumps(result)
        self.assertEqual(result["network_requests_made"], 0)
        self.assertEqual(
            result["endpoints"][0]["url"],
            "https://api.example.test/v1/user?access_token=",
        )
        self.assertNotIn("secret-value", serialized)
        self.assertNotIn("token-secret-value", serialized)
        self.assertNotIn("private", serialized)
        self.assertTrue(result["observations"])

    def test_imports_supported_formats_as_unverified_candidates_and_audits_hash(self):
        importer = ScanImporter()
        json_path = self.root / "scan.json"
        json_path.write_text(
            json.dumps({
                "findings": [{
                    "title": "Possible issue",
                    "description": "token=import-secret",
                    "url": "https://api.example.test/v1?token=hidden",
                    "status": "verified",
                }],
            }),
            encoding="utf-8",
        )
        first = importer.import_file(self.db, self.program_id, json_path)
        second = importer.import_file(self.db, self.program_id, json_path)
        rows = self.db.scan_import_records(program_id=self.program_id)
        serialized = json.dumps(rows)
        self.assertEqual(first["records_imported"], 2)
        self.assertEqual(second["duplicates"], 2)
        self.assertTrue(all(item["status"] == "candidate" for item in rows))
        self.assertNotIn("import-secret", serialized)
        self.assertNotIn("hidden", serialized)
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        self.assertEqual(len(self.db.scan_imports(self.program_id)), 2)

    def test_importer_supports_sarif_and_case_insensitive_csv_headers(self):
        sarif_path = self.root / "results.sarif"
        sarif_path.write_text(
            json.dumps({
                "runs": [{
                    "tool": {"driver": {
                        "rules": [{
                            "id": "RULE-1",
                            "shortDescription": {"text": "Rule title"},
                        }],
                    }},
                    "results": [{
                        "ruleId": "RULE-1",
                        "message": {"text": "Saved observation"},
                        "locations": [{
                            "physicalLocation": {
                                "artifactLocation": {"uri": "src/file.js"},
                                "region": {"startLine": 7},
                            },
                        }],
                    }],
                }],
            }),
            encoding="utf-8",
        )
        csv_path = self.root / "results.csv"
        csv_path.write_text(
            "Title,URL,Severity\nCSV finding,https://example.test/a,Low\n",
            encoding="utf-8",
        )
        importer = ScanImporter()
        sarif = importer.import_file(self.db, self.program_id, sarif_path)
        csv_result = importer.import_file(self.db, self.program_id, csv_path)
        rows = self.db.scan_import_records(program_id=self.program_id)
        self.assertEqual(sarif["source_format"], "sarif")
        self.assertEqual(csv_result["source_format"], "csv")
        self.assertIn("Rule title", [item["title"] for item in rows])
        self.assertIn("CSV finding", [item["title"] for item in rows])
        sarif_record = next(item for item in rows if item["title"] == "Rule title")
        self.assertEqual(sarif_record["line_number"], 7)

    def test_importer_rejects_oversized_and_unsupported_files(self):
        oversized = self.root / "large.json"
        oversized.write_bytes(b"x" * (MAX_IMPORT_BYTES + 1))
        unsupported = self.root / "scan.exe"
        unsupported.write_bytes(b"not executable")
        importer = ScanImporter()
        with self.assertRaisesRegex(ValueError, "الحد الأقصى"):
            importer.import_file(self.db, self.program_id, oversized)
        with self.assertRaisesRegex(ValueError, "يسمح باستيراد"):
            importer.import_file(self.db, self.program_id, unsupported)

    def test_imports_survive_backup_restore_and_are_append_only(self):
        source = self.root / "saved.json"
        source.write_text(
            json.dumps([{"title": "candidate", "description": "local"}]),
            encoding="utf-8",
        )
        ScanImporter().import_file(self.db, self.program_id, source)
        backup = self.root / "backup.zip"
        self.db.backup_archive(backup)
        restored_path = Database.restore_archive(
            backup,
            self.root / "restored",
        )
        restored = Database(restored_path)
        self.assertEqual(len(restored.scan_imports()), 1)
        self.assertEqual(len(restored.scan_import_records()), 1)
        with self.assertRaises(sqlite3.IntegrityError):
            with restored.connect(write=True) as connection:
                connection.execute("DELETE FROM scan_imports WHERE id = 1")
        self.assertTrue(restored.verify_audit_chain()["ok"])

    def test_version_five_database_migrates_with_pre_migration_backup(self):
        with self.db.connect(write=True) as connection:
            connection.execute("DROP TABLE scan_import_records")
            connection.execute("DROP TABLE scan_imports")
            connection.execute("PRAGMA user_version = 5")
        migrated = Database(self.db.path)
        self.assertEqual(migrated.scan_imports(), [])
        self.assertTrue(list(self.root.glob("nubl.pre-migration-*.zip")))

    def test_deduplicator_compares_only_saved_responses_and_redacts_values(self):
        deduplicator = LocalDeduplicator()
        compared = deduplicator.compare_saved_responses(
            "status=ok\n",
            "status=token=secret-value\n",
        )
        self.assertEqual(compared["status"], "changed_candidate")
        self.assertNotIn("secret-value", compared["diff"])
        self.assertEqual(compared["network_requests_made"], 0)

    def test_report_contains_only_reviewed_findings_and_evidence_hashes(self):
        note = self.root / "evidence.txt"
        note.write_text("manual note", encoding="utf-8")
        evidence_id = self.db.add_evidence(self.program_id, "note", note)
        self.db.add_finding(
            self.program_id,
            "Reviewed issue",
            "Human-reviewed description",
            "verified",
            "medium",
            evidence_id,
        )
        self.db.add_finding(
            self.program_id,
            "Unreviewed candidate",
            "Do not include",
            "candidate",
            "low",
        )
        report = LocalReportSynthesizer().draft_program_report(
            self.db,
            self.program_id,
        )
        self.assertEqual(report["included_findings"], 1)
        self.assertIn("Reviewed issue", report["markdown"])
        self.assertNotIn("Unreviewed candidate", report["markdown"])
        self.assertIn(self.db.evidence()[0]["sha256"], report["markdown"])

    def test_tool_registry_exposes_only_local_analysis_actions(self):
        registry = ToolRegistry()
        registry.bind_database(self.db)
        names = {definition.name for definition in registry.definitions()}
        self.assertIn("check_saved_scope", names)
        self.assertIn("draft_local_report", names)
        self.assertIn("list_saved_scan_imports", names)
        self.assertIn("compare_saved_text_evidence", names)
        result = registry.execute(
            "check_saved_scope",
            {
                "program_id": self.program_id,
                "url": "https://example.test/",
            },
        )
        self.assertFalse(result["authorization_confirmed"])
        self.assertEqual(result["network_requests_made"], 0)
        with self.assertRaises(PermissionError):
            registry.execute(
                "arbitrary_shell",
                {"command": "whoami"},
            )
        baseline_path = self.root / "baseline.txt"
        probe_path = self.root / "probe.txt"
        baseline_path.write_text("before", encoding="utf-8")
        probe_path.write_text("after", encoding="utf-8")
        baseline_id = self.db.add_evidence(
            self.program_id,
            "response",
            baseline_path,
        )
        probe_id = self.db.add_evidence(
            self.program_id,
            "response",
            probe_path,
        )
        comparison = registry.execute(
            "compare_saved_text_evidence",
            {
                "baseline_evidence_id": baseline_id,
                "probe_evidence_id": probe_id,
            },
        )
        self.assertEqual(comparison["status"], "changed_candidate")


if __name__ == "__main__":
    unittest.main()
