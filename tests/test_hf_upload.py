"""اختبارات مسار الرفع إلى Hugging Face (م4).

كل الرفع مزيف بالكامل؛ لا يتصل أي اختبار بشبكة حقيقية ولا يرفع أي بيانات.
"""

import json
import tempfile
import threading
import unittest
from pathlib import Path

from core.hf_upload import (
    SETTING_AUTO_UPLOAD,
    SETTING_REPO_ID,
    SETTING_REPO_VISIBILITY,
    AutoUploadDisabled,
    HfUploadRefused,
    HuggingFacePublisher,
    PublicRepoRefused,
    SanitizationFailed,
    residual_leaks,
)
from core.nlp_orchestrator import NLPOrchestrator
from core.runner.plan_approval import (
    ApprovalRefused,
    ImpactKind,
    PlanApprovalGate,
    PlanStep,
    RiskLevel,
    TaskPlan,
)
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolRegistry

REPO_ID = "nubl/private-dataset"
TOKEN = "hf_test_token_123"


def record(text="clean note"):
    return {
        "instruction": text,
        "context": {"finding_status": "verified", "confidence": "medium"},
        "result": {"category": "other", "status": "verified"},
        "source_provenance": {"source_type": "local_research"},
    }


class FakeUploader:
    VERSION = "test"

    def __init__(self):
        self.repos = []
        self.uploads = []

    def ensure_repo(self, repo_id, *, private=True, token=None):
        self.repos.append({"repo_id": repo_id, "private": bool(private)})

    def upload_file(self, repo_id, path_in_repo, local_path, *, token=None):
        self.uploads.append(
            {"repo_id": repo_id, "name": path_in_repo, "path": str(local_path)}
        )
        return "rev-" + path_in_repo


class LeakyFileNamePublisher(HuggingFacePublisher):
    """يحقن ملفاً بنوع غير مسموح لإثبات منع أنواع البيانات الجديدة تلقائياً."""

    def _build_files(self, records):
        files = super()._build_files(records)
        extra = Path(files[0]["path"]).with_name("raw-evidence.txt")
        extra.write_text("raw evidence", encoding="utf-8")
        files.append({"name": "raw-evidence.txt", "path": str(extra)})
        return files


class PublisherBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("HF Lab")
        self.gate = PlanApprovalGate(self.db)
        self.db.set_setting(SETTING_REPO_ID, REPO_ID)
        self.db.set_setting(SETTING_AUTO_UPLOAD, "1")
        self.db.set_setting(SETTING_REPO_VISIBILITY, "private")

    def tearDown(self):
        self.temp.cleanup()

    def _publisher(self, *, uploader=None, token=TOKEN, gate=None, stop_event=None):
        return HuggingFacePublisher(
            self.db,
            uploader=uploader if uploader is not None else FakeUploader(),
            token_provider=lambda: token,
            gate=gate,
            stop_event=stop_event,
        )

    def _plan(self, steps, *, approved=True):
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة نشر مجموعة",
            steps=tuple(steps),
            scope_assets=("example.com",),
        )
        submitted = self.gate.submit(plan)
        if approved:
            self.gate.decide(submitted, "approved")
        return submitted


class SanitizationTests(PublisherBase):
    def test_prepare_sanitizes_secrets_and_private_data(self):
        publisher = self._publisher()
        dirty = record(
            "api_key=ABCDEF123456 contact analyst@example.com at "
            "https://internal.example.com/panel local "
            "C:\\Users\\DELL\\secret.txt ip 192.168.10.5 server nginx/1.18.0"
        )
        package = publisher.prepare(records=[dirty])
        text = Path(package["files"][0]["path"]).read_text(encoding="utf-8")
        for leaked in (
            "ABCDEF123456",
            "analyst@example.com",
            "192.168.10.5",
            "internal.example.com",
            "nginx/1.18.0",
        ):
            self.assertNotIn(leaked, text)
        self.assertIn("[REDACTED]", text)
        self.assertEqual(len(package["dataset_sha256"]), 64)
        stages = {item["stage"]: item["status"] for item in package["stages"]}
        self.assertEqual(stages["zero_leak_scan"], "completed")
        self.assertEqual(stages["refuse_on_doubt"], "completed")

    def test_prepare_hashes_every_file(self):
        publisher = self._publisher()
        package = publisher.prepare(records=[record()])
        self.assertEqual(len(package["files"]), 2)
        for item in package["files"]:
            self.assertEqual(len(item["sha256"]), 64)
            self.assertGreater(item["size_bytes"], 0)


class ResidualLeakTests(unittest.TestCase):
    def test_placeholders_are_not_flagged(self):
        self.assertEqual(
            residual_leaks("api_key=[REDACTED] url=[URL_REDACTED]"),
            [],
        )

    def test_private_key_marker_is_flagged(self):
        leaks = residual_leaks("-----BEGIN RSA PRIVATE KEY-----")
        self.assertIn("detector:private_key_marker", leaks)


class UploadPolicyTests(PublisherBase):
    def test_auto_upload_disabled_refuses_without_uploading(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)
        publisher.set_auto_upload(False)
        with self.assertRaises(AutoUploadDisabled):
            publisher.run(records=[record()])
        self.assertEqual(uploader.uploads, [])
        self.assertEqual(uploader.repos, [])

    def test_upload_to_private_repo_succeeds_and_logs(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)
        result = publisher.run(records=[record()])
        self.assertEqual(result["status"], "uploaded")
        self.assertTrue(result["private"])
        self.assertEqual(result["repo_id"], REPO_ID)
        self.assertEqual(len(uploader.uploads), 2)
        self.assertTrue(all(item["repo_id"] == REPO_ID for item in uploader.uploads))
        self.assertTrue(all(item["private"] for item in uploader.repos))
        rows = self.db.dataset_uploads()
        self.assertEqual(rows[0]["status"], "uploaded")
        self.assertEqual(rows[0]["repo_id"], REPO_ID)
        self.assertEqual(rows[0]["private"], 1)
        self.assertEqual(rows[0]["record_count"], 1)
        self.assertEqual(len(rows[0]["dataset_sha256"]), 64)
        self.assertIn("rev-", rows[0]["revision"])

    def test_duplicate_dataset_fingerprint_is_not_reuploaded(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)
        first = publisher.run(records=[record()])
        self.assertEqual(first["status"], "uploaded")
        self.assertEqual(len(uploader.uploads), 2)

        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()])
        self.assertEqual(context.exception.reason, "duplicate_dataset")
        # لم يُرفع أي ملف إضافي عند إعادة البصمة نفسها.
        self.assertEqual(len(uploader.uploads), 2)

    def test_public_repo_requires_separate_approval(self):
        publisher = self._publisher(uploader=FakeUploader())
        publisher.set_visibility("public")
        with self.assertRaises(PublicRepoRefused):
            publisher.run(records=[record()])
        self.assertEqual(publisher.uploader.uploads, [])
        self.assertEqual(self.db.dataset_uploads()[0]["status"], "refused")

        approved = self._publisher(uploader=FakeUploader())
        approved.set_visibility("public")
        result = approved.run(records=[record()], human_approved=True)
        self.assertFalse(result["private"])
        self.assertFalse(approved.uploader.repos[0]["private"])

    def test_refuses_whole_dataset_when_residual_secret_found(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)
        dirty = record("-----BEGIN RSA PRIVATE KEY-----\nMIIabc")
        with self.assertRaises(SanitizationFailed):
            publisher.run(records=[dirty])
        self.assertEqual(uploader.uploads, [])
        rows = self.db.dataset_uploads()
        self.assertEqual(rows[0]["status"], "refused")
        self.assertIn("residual_leak", rows[0]["detail"])

    def test_missing_token_refuses(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, token=None)
        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()])
        self.assertEqual(context.exception.reason, "missing_token")
        self.assertEqual(uploader.uploads, [])

    def test_missing_repo_id_refuses(self):
        self.db.set_setting(SETTING_REPO_ID, "")
        publisher = self._publisher()
        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()])
        self.assertEqual(context.exception.reason, "missing_repo_id")

    def test_no_eligible_records_refuses(self):
        publisher = self._publisher()
        with self.assertRaises(SanitizationFailed):
            publisher.run(records=[])

    def test_disallowed_file_type_refuses(self):
        uploader = FakeUploader()
        publisher = LeakyFileNamePublisher(
            self.db,
            uploader=uploader,
            token_provider=lambda: TOKEN,
        )
        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()])
        self.assertEqual(context.exception.reason, "disallowed_file_type")
        self.assertEqual(uploader.uploads, [])

    def test_stop_event_blocks_upload(self):
        stop = threading.Event()
        stop.set()
        publisher = self._publisher(stop_event=stop)
        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()])
        self.assertEqual(context.exception.reason, "stopped")

    def test_settings_persist_across_instances(self):
        publisher = self._publisher()
        publisher.set_repo_id("nubl/other-dataset")
        publisher.set_auto_upload(False)
        publisher.set_visibility("public")
        fresh = HuggingFacePublisher(
            self.db,
            uploader=FakeUploader(),
            token_provider=lambda: TOKEN,
        )
        self.assertEqual(fresh.repo_id(), "nubl/other-dataset")
        self.assertFalse(fresh.auto_upload_enabled())
        self.assertFalse(fresh.is_private())

    def test_set_visibility_rejects_unknown_value(self):
        with self.assertRaises(ValueError):
            self._publisher().set_visibility("secret")

    def test_upload_stops_when_repo_setting_changes_datatype(self):
        # تغيير المستودع لا يوسّع أنواع البيانات: ملف غير منظّم يبقى مرفوضاً.
        self.db.set_setting(SETTING_REPO_ID, "nubl/another-repo")
        publisher = LeakyFileNamePublisher(
            self.db,
            uploader=FakeUploader(),
            token_provider=lambda: TOKEN,
        )
        with self.assertRaises(HfUploadRefused):
            publisher.run(records=[record()])


class PlanGateTests(PublisherBase):
    def _publish_step(self, step_id="s1", tool="hf_publish_dataset"):
        return PlanStep(
            id=step_id,
            title="نشر مجموعة منقّحة",
            tool=tool,
            technique_class="hf-publish",
            risk=RiskLevel.HIGH,
            impact=ImpactKind.STATE_CHANGING,
            expected_requests=1,
            sends_data_externally=True,
            rollback="حذف الملفات المرفوعة من المستودع الخاص",
            expected_outcome="مجموعة منقّحة منشورة في مستودع خاص",
        )

    def test_requires_gate_when_plan_needs_approval(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)  # بلا بوابة
        plan = self._plan([self._publish_step()])
        with self.assertRaises(HfUploadRefused) as context:
            publisher.run(records=[record()], plan=plan)
        self.assertEqual(context.exception.reason, "missing_approval_gate")
        self.assertEqual(uploader.uploads, [])

    def test_approved_plan_passes_gate(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        plan = self._plan([self._publish_step()], approved=True)
        result = publisher.run(records=[record()], plan=plan)
        self.assertEqual(result["status"], "uploaded")

    def test_unapproved_plan_is_refused(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        plan = self._plan([self._publish_step()], approved=False)
        with self.assertRaises(ApprovalRefused):
            publisher.run(records=[record()], plan=plan)
        self.assertEqual(uploader.uploads, [])

    def test_edited_plan_invalidates_approval(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        plan = self._plan([self._publish_step()], approved=True)
        revised = self.gate.revise(plan, [self._publish_step()])
        with self.assertRaises(ApprovalRefused):
            publisher.run(records=[record()], plan=revised)
        self.assertEqual(uploader.uploads, [])


class EndToEndTests(PublisherBase):
    def test_end_to_end_from_local_findings(self):
        self.db.add_finding(
            self.program_id,
            "security header missing",
            "وصف مع https://internal.example.com/panel و nginx/1.18.0",
            "verified",
            "high",
            severity="medium",
        )
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader)
        result = publisher.run()
        self.assertEqual(result["status"], "uploaded")
        self.assertEqual(result["record_count"], 1)
        text = Path(uploader.uploads[0]["path"]).read_text(encoding="utf-8")
        self.assertIn("configuration", text)
        self.assertNotIn("internal.example.com", text)
        self.assertNotIn("nginx/1.18.0", text)
        payload = [json.loads(line) for line in text.splitlines() if line.strip()]
        self.assertEqual(len(payload), 1)
        self.assertEqual(len(self.db.dataset_uploads()), 1)


class OrchestratorIntegrationTests(PublisherBase):
    def setUp(self):
        super().setUp()
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)
        self.db.add_finding(
            self.program_id,
            "security header missing",
            "وصف محلي بلا أسرار",
            "verified",
            "high",
            severity="medium",
        )

    def _publish_step(self, step_id="s1", tool="hf_publish_dataset"):
        return PlanStep(
            id=step_id,
            title="نشر مجموعة منقّحة",
            tool=tool,
            technique_class="hf-publish",
            risk=RiskLevel.HIGH,
            impact=ImpactKind.STATE_CHANGING,
            expected_requests=1,
            sends_data_externally=True,
            rollback="حذف الملفات المرفوعة",
            expected_outcome="مجموعة منشورة",
        )

    def _orchestrator(self, publisher):
        return Orchestrator(
            self.db,
            self.registry,
            threading.Event(),
            human_approval=lambda *args: True,
            hf_publisher=publisher,
        )

    def test_execute_hf_publish_requires_plan(self):
        publisher = self._publisher(uploader=FakeUploader(), gate=self.gate)
        orchestrator = self._orchestrator(publisher)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نشر")
        with self.assertRaises(PermissionError):
            orchestrator.execute_hf_publish(run_id, None, "s1", {})

    def test_execute_hf_publish_uploads_and_audits(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        orchestrator = self._orchestrator(publisher)
        plan = self._plan([self._publish_step()], approved=True)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نشر")
        result = orchestrator.execute_hf_publish(run_id, plan, "s1", {})
        self.assertEqual(result["status"], "uploaded")
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("hf_publish_run", actions)

    def test_execute_hf_publish_rejects_wrong_step_tool(self):
        publisher = self._publisher(uploader=FakeUploader(), gate=self.gate)
        orchestrator = self._orchestrator(publisher)
        plan = self._plan([self._publish_step(tool="openclaw_read_page")], approved=True)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نشر")
        with self.assertRaises(PermissionError):
            orchestrator.execute_hf_publish(run_id, plan, "s1", {})

    def test_execute_hf_publish_refused_without_approval(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        orchestrator = self._orchestrator(publisher)
        plan = self._plan([self._publish_step()], approved=False)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نشر")
        with self.assertRaises(PermissionError):
            orchestrator.execute_hf_publish(run_id, plan, "s1", {})
        self.assertEqual(uploader.uploads, [])

    def test_registry_blocks_direct_hf_execution(self):
        with self.assertRaises(PermissionError):
            self.registry.execute("hf_publish_dataset", {}, threading.Event())

    def test_nlp_prepare_accepts_hf_publish(self):
        nlp = NLPOrchestrator()
        prepared, rejected = nlp.prepare_tool_calls(
            [{"name": "hf_publish_dataset", "arguments": {}}],
            self.registry,
        )
        self.assertEqual(rejected, [])
        self.assertEqual(prepared[0]["name"], "hf_publish_dataset")

    def test_nlp_routes_hf_publish_to_orchestrator(self):
        uploader = FakeUploader()
        publisher = self._publisher(uploader=uploader, gate=self.gate)
        orchestrator = self._orchestrator(publisher)
        nlp = NLPOrchestrator()
        plan = self._plan([self._publish_step()], approved=True)
        run_id = orchestrator.plan(self.db.create_conversation(), "passive", "نشر")
        prepared, _ = nlp.prepare_tool_calls(
            [{"name": "hf_publish_dataset", "arguments": {}}],
            self.registry,
        )
        results = nlp.execute_approved(
            run_id,
            prepared,
            orchestrator,
            approved=True,
            plan=plan,
        )
        self.assertEqual(results[0]["result"]["status"], "uploaded")


if __name__ == "__main__":
    unittest.main()
