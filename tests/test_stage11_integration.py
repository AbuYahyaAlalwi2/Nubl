"""اختبارات تكامل القسم الحادي عشر (نُبل).

تتحقّق من تكامل مكوّنات القسم الحادي عشر مجتمعةً:

1. البنية القابلة للتوسّع: تسجيل أداة جديدة وتنفيذها دون تعديل النواة.
2. محرّك السياسات المستقل عن النموذج: مرجع التنفيذ النهائي في المنسّق.
3. نظام الموافقات الذكي: توقّف الخطوات الحسّاسة واستئنافها بعد موافقة مستقلة.
4. وكيل المتصفح OpenClaw: القراءة والزحف والنقر داخل النطاق عبر المنسّق.
5. نظام التعافي الذكي: إعادة محاولة الحواجز العابرة والتوقّف عند الصارمة.
6. الأمان: الإيقاف الطارئ وسلامة سلسلة التدقيق.

كل القراءة/النقل مزيفة محلياً؛ لا يتصل أي اختبار بشبكة حقيقية.
"""

import json
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from core.policy_engine import PolicyEngine
from core.runner.coordinator import TaskCoordinator
from core.runner.openclaw import (
    BarrierDetected,
    FetchResult,
    OpenClawNavigator,
)
from core.runner.plan_approval import (
    ImpactKind,
    PlanApprovalGate,
    PlanStep,
    RiskLevel,
    TaskPlan,
)
from orchestrator import Orchestrator
from storage import Database
from tool_registry import ToolDefinition, ToolRegistry

IN_SCOPE_URL = "https://example.com/"
ABOUT_URL = "https://example.com/about"
OUT_OF_SCOPE_URL = "https://evil.example.net/"

PAGE_HTML = (
    "<html><head><title>صفحة</title></head><body>"
    "<h1>مرحبا</h1>"
    '<a href="/about">About us</a>'
    '<a href="https://evil.example.net/">خارجي</a>'
    "</body></html>"
)
ABOUT_HTML = (
    "<html><head><title>عن الموقع</title></head>"
    "<body><h1>About</h1></body></html>"
)
CAPTCHA_HTML = "<html><body>Please complete the reCAPTCHA to continue</body></html>"
RATE_LIMITED_LINE = "HTTP/1.1 429 Too Many Requests"


def page(url, *, html="", title="صفحة", text="محتوى", links=(), status_line=""):
    return FetchResult(
        url=url,
        final_url=url,
        title=title,
        text=text,
        links=tuple(links),
        html=html,
        status_line=status_line,
    )


def read_step(step_id="s1", tool="list_saved_assets"):
    return PlanStep(
        id=step_id,
        title="خطوة قراءة",
        tool=tool,
        technique_class="passive",
        risk=RiskLevel.LOW,
        impact=ImpactKind.READ_ONLY,
        expected_requests=0,
        expected_outcome="قراءة محلية",
    )


def sensitive_step(step_id="s2", tool="reversible_marker"):
    return PlanStep(
        id=step_id,
        title="خطوة حسّاسة",
        tool=tool,
        technique_class="state-changing",
        risk=RiskLevel.MEDIUM,
        impact=ImpactKind.STATE_CHANGING,
        expected_requests=2,
        rollback="حذف العلامة",
        expected_outcome="علامة قابلة للتراجع",
    )


class FakeReader:
    def __init__(self, pages):
        self.pages = pages
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        if url not in self.pages:
            raise AssertionError("طلب قراءة غير متوقع: " + url)
        return self.pages[url]


class SequenceReader:
    """يعيد نتائج متتالية أو يرفع استثناءات لتغطية مسارات التعافي."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        outcome = self.outcomes.pop(0) if self.outcomes else None
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def fake_transport(url, fields):
    return {"url": url, "status_line": "HTTP/1.1 200 OK", "field_names": sorted(fields)}


class IntegrationBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Section11 Lab")
        self.db.add_asset(self.program_id, "domain", "example.com", "in_scope")
        self.gate = PlanApprovalGate(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _plan(self, steps, *, approved=True, asset="example.com"):
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة القسم 11",
            steps=tuple(steps),
            scope_assets=(asset,),
        )
        submitted = self.gate.submit(plan)
        if approved:
            self.gate.decide(submitted, "approved")
        return submitted

    def _registry(self):
        registry = ToolRegistry()
        registry.bind_database(self.db)
        return registry

    def _navigator(self, reader, *, stop_event=None, max_retries=2, sleeper=None):
        return OpenClawNavigator(
            self.db,
            approval_gate=self.gate,
            reader=reader,
            transport=fake_transport,
            stop_event=stop_event,
            max_retries=max_retries,
            sleeper=sleeper,
        )

    def _orchestrator(self, navigator=None, *, registry=None, stop_event=None):
        registry = registry or self._registry()
        return Orchestrator(
            self.db,
            registry,
            stop_event or threading.Event(),
            openclaw_runner=navigator,
        )


class ModularExtensibilityTests(IntegrationBase):
    def test_new_tool_runs_end_to_end_without_core_changes(self):
        """أداة جديدة تُسجَّل في السجل وتُنفَّذ عبر المنسّق دون تعديل النواة."""
        registry = self._registry()
        seen = []

        def handler(arguments):
            seen.append(arguments)
            return {"handled": True}

        registry.register(
            ToolDefinition(
                name="custom_probe_tool",
                description="أداة مخصّصة مضافة عبر التسجيل فقط.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1}
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            handler,
        )

        class StubOrchestrator:
            def __init__(self, registry):
                self.registry = registry

            def execute_passive(self, run_id, tool_name, arguments):
                return self.registry.execute(tool_name, arguments)

        coordinator = TaskCoordinator(
            self.db,
            orchestrator=StubOrchestrator(registry),
            registry=registry,
        )
        plan = self._plan([read_step(tool="custom_probe_tool")])
        outcome = coordinator.execute(
            "run-1",
            plan,
            step_arguments={"s1": {"program_id": self.program_id}},
        )

        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(seen, [{"program_id": self.program_id}])
        self.assertEqual(outcome["results"][0]["result"], {"handled": True})


class PolicyAuthorityTests(IntegrationBase):
    def test_manual_mode_pauses_read_only_step(self):
        """محرّك السياسات (لا النموذج) يقرّر توقّف حتى الخطوة منخفضة المخاطر."""
        coordinator = TaskCoordinator(self.db)
        coordinator.policy.update({"automation_mode": "manual"})
        plan = self._plan([read_step("s1")], approved=False)

        view = coordinator.decide(plan, "approved")

        self.assertEqual(view["steps"][0]["state"], "awaiting_approval")
        calls = []
        outcome = coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(outcome["status"], "awaiting_approval")
        self.assertEqual(calls, [])

    def test_sensitive_step_pauses_and_resumes_after_independent_approval(self):
        coordinator = TaskCoordinator(self.db)
        plan = self._plan([read_step("s1"), sensitive_step("s2")], approved=False)
        coordinator.decide(plan, "approved")
        calls = []

        def executor(run_id, plan_, step, arguments):
            calls.append(step.id)
            return {"step": step.id}

        first = coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(first["status"], "awaiting_approval")
        self.assertEqual(first["blocked_step"], "s2")
        self.assertEqual(calls, ["s1"])

        coordinator.approve_step(plan, "s2", reason="موافقة مستقلة")
        second = coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(second["status"], "completed")
        self.assertEqual(calls, ["s1", "s2"])

    def test_forbidden_tool_fails_without_execution(self):
        coordinator = TaskCoordinator(self.db)
        forbidden = PlanStep(
            id="s1",
            title="حذف بيانات",
            tool="delete_data",
            technique_class="state-changing",
            risk=RiskLevel.CRITICAL,
            impact=ImpactKind.STATE_CHANGING,
            expected_requests=1,
            rollback="",
            expected_outcome="حذف",
        )
        plan = self._plan([forbidden], approved=False)
        coordinator.decide(plan, "approved")
        calls = []
        outcome = coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )

        self.assertEqual(outcome["status"], "failed")
        self.assertTrue(outcome["results"][0]["forbidden"])
        self.assertEqual(calls, [])

    def test_pre_delegated_tool_is_auto_within_approved_plan(self):
        engine = PolicyEngine(self.db)
        # الأداة المفوَّضة مسبقاً تتجاوز شرط الحساسية (تغيير الحالة/الإرسال الخارجي).
        sensitive_bypass = engine.evaluate(
            {
                "tool": "hf_publish_dataset",
                "risk": "low",
                "impact": "state_changing",
                "sends_data_externally": True,
            }
        )
        self.assertTrue(sensitive_bypass["auto"])
        self.assertFalse(sensitive_bypass["requires_approval"])

        # وللتنفيذ التلقائي عند الخطر العالي يُستخدم تجاوز أداة صريح، كما توضّحه
        # واجهة إعدادات الموافقات (hf_publish_dataset=auto).
        engine.update({"tool_overrides": {"hf_publish_dataset": "auto"}})

        coordinator = TaskCoordinator(self.db)
        publish = PlanStep(
            id="s1",
            title="نشر خاص",
            tool="hf_publish_dataset",
            technique_class="hf-publish",
            risk=RiskLevel.HIGH,
            impact=ImpactKind.STATE_CHANGING,
            expected_requests=1,
            sends_data_externally=True,
            expected_outcome="نشر خاص",
        )
        plan = self._plan([publish])
        calls = []
        outcome = coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(calls, ["s1"])


class OpenClawIntegrationTests(IntegrationBase):
    def test_openclaw_read_masks_secrets_and_audits(self):
        reader = FakeReader(
            {
                IN_SCOPE_URL: page(
                    IN_SCOPE_URL,
                    html=PAGE_HTML,
                    text="welcome api_key=SECRETVALUE123456 end",
                )
            }
        )
        navigator = self._navigator(reader)
        orchestrator = self._orchestrator(navigator)
        run_id = orchestrator.plan(
            self.db.create_conversation(), "passive", "قراءة صفحة"
        )
        plan = self._plan([read_step("s1", tool="openclaw_read_page")])

        result = orchestrator.execute_openclaw_read(
            run_id,
            plan,
            "s1",
            {
                "program_id": self.program_id,
                "asset": "example.com",
                "url": IN_SCOPE_URL,
            },
            "example.com",
        )

        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(result["dom"]["title"], "صفحة")
        self.assertNotIn("SECRETVALUE123456", result["text"])
        self.assertGreaterEqual(len(result["secret_findings"]), 1)
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_run", actions)

    def test_openclaw_crawl_via_coordinator_stays_in_scope(self):
        reader = FakeReader(
            {
                IN_SCOPE_URL: page(
                    IN_SCOPE_URL,
                    html=PAGE_HTML,
                    links=(ABOUT_URL, OUT_OF_SCOPE_URL),
                ),
                ABOUT_URL: page(ABOUT_URL, html=ABOUT_HTML),
            }
        )
        navigator = self._navigator(reader)
        orchestrator = self._orchestrator(navigator)
        coordinator = TaskCoordinator(
            self.db, orchestrator=orchestrator, registry=orchestrator.registry
        )
        run_id = orchestrator.plan(
            self.db.create_conversation(), "passive", "زحف داخل النطاق"
        )
        plan = self._plan([read_step("s1", tool="openclaw_crawl")])

        outcome = coordinator.execute(
            run_id,
            plan,
            step_arguments={
                "s1": {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "start_url": IN_SCOPE_URL,
                }
            },
        )

        self.assertEqual(outcome["status"], "completed")
        visited = [item["url"] for item in outcome["results"][0]["result"]["pages"]]
        self.assertIn(IN_SCOPE_URL, visited)
        self.assertIn(ABOUT_URL, visited)
        self.assertNotIn(OUT_OF_SCOPE_URL, visited)

    def test_openclaw_click_via_coordinator_navigates_in_scope(self):
        reader = FakeReader(
            {
                IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML),
                ABOUT_URL: page(ABOUT_URL, html=ABOUT_HTML),
            }
        )
        navigator = self._navigator(reader)
        orchestrator = self._orchestrator(navigator)
        coordinator = TaskCoordinator(
            self.db, orchestrator=orchestrator, registry=orchestrator.registry
        )
        run_id = orchestrator.plan(
            self.db.create_conversation(), "passive", "نقر رابط"
        )
        plan = self._plan([read_step("s1", tool="openclaw_click_target")])

        outcome = coordinator.execute(
            run_id,
            plan,
            step_arguments={
                "s1": {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": IN_SCOPE_URL,
                    "target": "About us",
                }
            },
        )

        self.assertEqual(outcome["status"], "completed")
        result = outcome["results"][0]["result"]
        self.assertEqual(result["clicked_target"]["by"], "text")
        self.assertEqual(result["url"], ABOUT_URL)

    def test_openclaw_barrier_stops_step_and_is_audited(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=CAPTCHA_HTML)})
        navigator = self._navigator(reader)
        orchestrator = self._orchestrator(navigator)
        run_id = orchestrator.plan(
            self.db.create_conversation(), "passive", "قراءة محجوبة"
        )
        plan = self._plan([read_step("s1", tool="openclaw_read_page")])

        with self.assertRaises(BarrierDetected) as ctx:
            orchestrator.execute_openclaw_read(
                run_id,
                plan,
                "s1",
                {
                    "program_id": self.program_id,
                    "asset": "example.com",
                    "url": IN_SCOPE_URL,
                },
                "example.com",
            )

        self.assertEqual(ctx.exception.category, "captcha")
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "stopped")
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_barrier", actions)


class SmartRecoveryIntegrationTests(IntegrationBase):
    def test_recoverable_rate_limit_is_retried_through_orchestrator(self):
        reader = SequenceReader(
            [page(IN_SCOPE_URL, status_line=RATE_LIMITED_LINE), page(IN_SCOPE_URL, html=PAGE_HTML)]
        )
        navigator = self._navigator(reader, sleeper=lambda _seconds: None)
        orchestrator = self._orchestrator(navigator)
        run_id = orchestrator.plan(
            self.db.create_conversation(), "passive", "قراءة مع تعافٍ"
        )
        plan = self._plan([read_step("s1", tool="openclaw_read_page")])

        result = orchestrator.execute_openclaw_read(
            run_id,
            plan,
            "s1",
            {
                "program_id": self.program_id,
                "asset": "example.com",
                "url": IN_SCOPE_URL,
            },
            "example.com",
        )

        self.assertEqual(result["url"], IN_SCOPE_URL)
        self.assertEqual(len(reader.calls), 2)
        self.assertEqual(self.gate.step_states(plan)["s1"]["state"], "completed")

    def test_hard_captcha_barrier_is_not_retried(self):
        reader = SequenceReader([page(IN_SCOPE_URL, html=CAPTCHA_HTML)])
        navigator = self._navigator(reader, sleeper=lambda _seconds: None)
        plan = self._plan([read_step("s1", tool="openclaw_read_page")])

        with self.assertRaises(BarrierDetected) as ctx:
            navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)

        self.assertEqual(ctx.exception.category, "captcha")
        self.assertEqual(len(reader.calls), 1)


class SafetyIntegrationTests(IntegrationBase):
    def test_emergency_stop_marks_remaining_steps_stopped(self):
        stop_event = threading.Event()
        stop_event.set()
        coordinator = TaskCoordinator(self.db, stop_event=stop_event)
        plan = self._plan([read_step("s1")], approved=False)
        coordinator.decide(plan, "approved")

        calls = []
        outcome = coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )

        self.assertEqual(calls, [])
        self.assertEqual(outcome["view"]["steps"][0]["state"], "stopped")

    def test_audit_chain_remains_valid_after_mixed_operations(self):
        reader = FakeReader({IN_SCOPE_URL: page(IN_SCOPE_URL, html=PAGE_HTML)})
        navigator = self._navigator(reader)
        plan = self._plan([read_step("s1", tool="openclaw_read_page")])
        navigator.read(plan, "s1", IN_SCOPE_URL, program_id=self.program_id)
        PolicyEngine(self.db).update({"automation_mode": "manual"}, actor="tester")

        self.assertTrue(self.db.verify_audit_chain()["ok"])
        actions = [row["action"] for row in self.db.audit_entries()]
        self.assertIn("openclaw_read", actions)
        self.assertIn("policy_update", actions)


class ApprovalPageIntegrationTests(IntegrationBase):
    @classmethod
    def setUpClass(cls):
        from PySide6.QtWidgets import QApplication

        cls.app = QApplication.instance() or QApplication([])

    def test_page_save_changes_coordinator_decision(self):
        from workspace import PolicyPage

        page = PolicyPage(self.db)
        page.mode.setCurrentIndex(page.mode.findData("manual"))
        with patch("workspace.QMessageBox.information"):
            page.save()
        page.deleteLater()

        coordinator = TaskCoordinator(self.db)
        plan = self._plan([read_step("s1")], approved=False)
        view = coordinator.decide(plan, "approved")

        self.assertEqual(view["steps"][0]["state"], "awaiting_approval")
        self.assertEqual(
            json.loads(self.db.get_setting("nubl.automation_policy.v1"))[
                "automation_mode"
            ],
            "manual",
        )


if __name__ == "__main__":
    unittest.main()
