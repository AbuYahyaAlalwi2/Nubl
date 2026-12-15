import hashlib
import io
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core.adapters.openclaw_adapter import OpenClawAdapter
from core.analyzers.js_har_analyzer import JSHarAnalyzer
from core.analyzers.passive_config_auditor import PassiveConfigAuditor
from core.nlp_orchestrator import NLPOrchestrator
from core.process_manager import ProcessManager
from core.importers.scan_importer import ScanImporter
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry


class FakeProcess:
    def __init__(self, stdout=b"", stderr=b"", wait_error=None):
        self.stdout = io.BytesIO(stdout)
        self.stderr = io.BytesIO(stderr)
        self.returncode = 0
        self.wait_error = wait_error
        self.killed = False
        self.wait_timeouts = []

    def wait(self, timeout=None):
        self.wait_timeouts.append(timeout)
        if self.wait_error is not None:
            error = self.wait_error
            self.wait_error = None
            raise error
        return self.returncode

    def kill(self):
        self.killed = True
        self.returncode = -9


class StageTwoModuleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Local fixture")

    def tearDown(self):
        self.temp.cleanup()

    def test_javascript_file_analysis_extracts_parameters_and_audits_hash(self):
        source = (
            'fetch("/api/v1/profile?access_token=hidden-value");\n'
            'const route = "/settings/profile";\n'
            'const key = "api_key=sample-secret-value";'
        )
        path = self.root / "bundle.js"
        path.write_text(source, encoding="utf-8")
        result = JSHarAnalyzer(self.db).analyze_file(path)

        self.assertIn("access_token", result["parameter_names"])
        self.assertIn("/settings/profile", result["front_end_routes"])
        self.assertEqual(
            result["source_sha256"],
            hashlib.sha256(path.read_bytes()).hexdigest(),
        )
        serialized = json.dumps(result, ensure_ascii=False)
        self.assertNotIn("hidden-value", serialized)
        self.assertNotIn("sample-secret-value", serialized)
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audit = self.db.audit_entries(limit=1)[0]
        self.assertIn(result["source_sha256"], audit["details"])

    def test_har_analysis_returns_safe_endpoints_without_network(self):
        document = {
            "log": {
                "entries": [{
                    "request": {
                        "method": "GET",
                        "url": "https://api.example.test/v1?token=secret",
                        "headers": [],
                    },
                    "response": {
                        "status": 200,
                        "headers": [
                            {
                                "name": "Content-Security-Policy",
                                "value": "default-src *",
                            },
                        ],
                    },
                }],
            },
        }
        source = json.dumps(document)
        result = JSHarAnalyzer().analyze(document, raw_text=source)
        self.assertEqual(result["network_requests_made"], 0)
        self.assertEqual(
            result["endpoints"][0]["query_parameter_names"],
            ["token"],
        )
        self.assertNotIn("secret-value", json.dumps(result))

    def test_passive_config_audit_hashes_headers_without_storing_values(self):
        headers = [
            {"name": "Access-Control-Allow-Origin", "value": "*"},
            {"name": "Set-Cookie", "value": "sid=private-cookie; HttpOnly"},
        ]
        result = PassiveConfigAuditor(self.db).audit(headers)
        self.assertTrue(result["candidates"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audit = self.db.audit_entries(limit=1)[0]
        self.assertNotIn("private-cookie", audit["details"])

    def test_failed_import_is_also_audited_by_source_hash(self):
        source = self.root / "invalid.json"
        source.write_text("{invalid", encoding="utf-8")
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest()

        with self.assertRaises(ValueError):
            ScanImporter().import_file(self.db, self.program_id, source)

        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audits = self.db.audit_entries(limit=10)
        attempt = next(
            item for item in audits if item["action"] == "import_attempt"
        )
        self.assertEqual(attempt["entity_id"], source_hash)

    def test_failed_static_har_analysis_records_source_hash(self):
        source = self.root / "invalid.har"
        source.write_text("{invalid", encoding="utf-8")
        source_hash = hashlib.sha256(source.read_bytes()).hexdigest()

        with self.assertRaises(ValueError):
            JSHarAnalyzer(self.db).analyze_file(source)

        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audits = self.db.audit_entries(limit=10)
        attempt = next(item for item in audits if item["entity"] == "local_source")
        self.assertEqual(attempt["entity_id"], source_hash)
        self.assertIn('"status": "failed"', attempt["details"])

    def test_process_manager_only_runs_bounded_tesseract_without_shell(self):
        executable = self.root / "tesseract.exe"
        executable.write_bytes(b"fixture")
        image = self.root / "sample.png"
        image.write_bytes(b"image")
        process = FakeProcess(stdout=b"recognized text")
        popen = Mock(return_value=process)
        manager = ProcessManager(self.root, executable, db=self.db, popen=popen)

        text = manager.run_tesseract(image, timeout=1000)

        self.assertEqual(text, "recognized text")
        command = popen.call_args.args[0]
        options = popen.call_args.kwargs
        self.assertEqual(Path(command[0]), executable.resolve())
        self.assertEqual(options["cwd"], str(self.root.resolve()))
        self.assertEqual(process.wait_timeouts[0], 30.0)
        self.assertFalse(options["shell"])
        self.assertTrue(self.db.verify_audit_chain()["ok"])
        audit = next(
            item
            for item in self.db.audit_entries(limit=10)
            if item["entity"] == "ocr_input"
        )
        self.assertEqual(
            audit["entity_id"],
            hashlib.sha256(image.read_bytes()).hexdigest(),
        )

    def test_process_manager_rejects_other_executables_and_times_out(self):
        with self.assertRaises(PermissionError):
            ProcessManager(self.root, self.root / "scanner.exe")
        executable = self.root / "tesseract.exe"
        executable.write_bytes(b"fixture")
        image = self.root / "sample.png"
        image.write_bytes(b"image")
        process = FakeProcess(
            wait_error=subprocess.TimeoutExpired("tesseract", 1)
        )
        popen = Mock(return_value=process)
        manager = ProcessManager(self.root, executable, popen=popen)
        with self.assertRaisesRegex(RuntimeError, "انتهت مهلة"):
            manager.run_tesseract(image)
        self.assertTrue(process.killed)

    def test_process_manager_kills_process_on_output_overflow(self):
        executable = self.root / "tesseract.exe"
        executable.write_bytes(b"fixture")
        image = self.root / "sample.png"
        image.write_bytes(b"image")
        process = FakeProcess(
            stdout=b"x" * (ProcessManager.MAX_STREAM_OUTPUT_BYTES + 1)
        )
        manager = ProcessManager(
            self.root,
            executable,
            popen=Mock(return_value=process),
        )
        with self.assertRaisesRegex(RuntimeError, "Tesseract"):
            manager.run_tesseract(image)
        self.assertTrue(process.killed)

    def test_openclaw_adapter_requires_approval_and_rejects_navigation(self):
        adapter = OpenClawAdapter(
            endpoint="http://127.0.0.1:8080/control",
            enabled=True,
        )
        with self.assertRaises(PermissionError):
            adapter.execute("read_screen")
        with self.assertRaises(PermissionError):
            adapter.execute("navigate_readonly", {"url": "https://example.test"})
        with self.assertRaises(PermissionError):
            adapter.execute("submit_form", {}, human_approved=True)
        from computer_adapters import OpenClawAdapter as LegacyOpenClawAdapter

        legacy = LegacyOpenClawAdapter(
            endpoint="http://127.0.0.1/control",
            enabled=True,
        )
        with self.assertRaises(PermissionError):
            legacy.execute(
                "navigate_readonly",
                {"url": "https://example.test"},
                human_approved=True,
            )
        with patch.object(adapter._adapter, "execute", return_value={"ok": True}) as call:
            result = adapter.execute("read_screen", {}, human_approved=True)
        self.assertEqual(result, {"ok": True})
        call.assert_called_once_with("read_screen", {}, human_approved=True)
        self.assertFalse(adapter.status()["external_navigation"])
        self.assertFalse(adapter.status()["credential_submission"])

    def test_nlp_orchestrator_validates_and_gates_local_tool_calls(self):
        registry = ToolRegistry()
        registry.bind_database(self.db)
        nlp = NLPOrchestrator()
        prepared, rejected = nlp.prepare_tool_calls(
            [
                {"name": "list_saved_programs", "arguments": {}},
                {"name": "arbitrary_shell", "arguments": {"command": "whoami"}},
                {"name": "list_saved_programs", "arguments": {"extra": True}},
            ],
            registry,
        )
        self.assertEqual(len(prepared), 1)
        self.assertEqual(len(rejected), 2)

        run_id = self.db.create_run(
            self.db.create_conversation(),
            "general_chat",
            {},
        )
        orchestrator = Orchestrator(self.db, registry)
        with self.assertRaises(PermissionError):
            nlp.execute_approved(run_id, prepared, orchestrator, approved=False)
        results = nlp.execute_approved(
            run_id,
            prepared,
            orchestrator,
            approved=True,
        )
        self.assertEqual(results[0]["tool"], "list_saved_programs")
        self.assertEqual(results[0]["result"][0]["name"], "Local fixture")


if __name__ == "__main__":
    unittest.main()
