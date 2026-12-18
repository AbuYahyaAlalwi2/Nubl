"""اختبارات منسّق المهام: الحالات الثمانية، الموافقة، الإبطال، والتوقّف عند الحسّاس."""

import http.client
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from core.local_api_bridge import LocalApiBridge
from core.runner.coordinator import (
    STEP_STATE_LABELS,
    TaskCoordinator,
    plan_view,
    step_view,
)
from core.runner.plan_approval import (
    ApprovalRefused,
    ImpactKind,
    PlanApprovalGate,
    PlanError,
    PlanStep,
    RiskLevel,
    StepState,
    TaskPlan,
)
from storage import Database
from tool_registry import ToolRegistry


def read_step(step_id="s1", title="قراءة"):
    return PlanStep(
        id=step_id,
        title=title,
        tool="list_saved_assets",
        technique_class="passive",
        risk=RiskLevel.LOW,
        impact=ImpactKind.READ_ONLY,
        expected_requests=0,
        expected_outcome="قراءة محلية",
    )


def sensitive_step(step_id="s2", title="تغيير حالة"):
    return PlanStep(
        id=step_id,
        title=title,
        tool="reversible_marker",
        technique_class="state-changing",
        risk=RiskLevel.MEDIUM,
        impact=ImpactKind.STATE_CHANGING,
        expected_requests=2,
        sends_data_externally=False,
        rollback="حذف العلامة",
        expected_outcome="علامة قابلة للتراجع",
    )


def external_step(step_id="s3", title="إجراء خارجي"):
    return PlanStep(
        id=step_id,
        title=title,
        tool="openclaw_external_action",
        technique_class="openclaw-external",
        risk=RiskLevel.HIGH,
        impact=ImpactKind.STATE_CHANGING,
        expected_requests=1,
        sends_data_externally=True,
        rollback="",
        expected_outcome="إجراء خارجي",
    )


class CoordinatorBase(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Coordinator Lab")
        self.coordinator = TaskCoordinator(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _plan(self, steps, *, scope_assets=("example.com",)):
        return TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة تجريبية",
            steps=tuple(steps),
            scope_assets=scope_assets,
        )


class StepStateTests(CoordinatorBase):
    def test_eight_states_are_labelled(self):
        self.assertEqual(len(STEP_STATE_LABELS), 8)
        self.assertEqual(STEP_STATE_LABELS["planned"], "مخطط لها")
        self.assertEqual(STEP_STATE_LABELS["awaiting_approval"], "بانتظار الموافقة")
        self.assertEqual(STEP_STATE_LABELS["approved"], "تمت الموافقة")
        self.assertEqual(STEP_STATE_LABELS["running"], "قيد التنفيذ")
        self.assertEqual(STEP_STATE_LABELS["completed"], "مكتملة")
        self.assertEqual(STEP_STATE_LABELS["rejected"], "مرفوضة")
        self.assertEqual(STEP_STATE_LABELS["stopped"], "متوقفة")
        self.assertEqual(STEP_STATE_LABELS["failed"], "فشلت")

    def test_submit_sets_all_steps_awaiting_approval(self):
        plan = self._plan([read_step()])
        view = self.coordinator.submit(plan)
        self.assertEqual(view["steps"][0]["state"], "awaiting_approval")
        self.assertEqual(view["steps"][0]["state_label"], "بانتظار الموافقة")
        self.assertFalse(view["approved"])
        self.assertIsNone(view["decision"])

    def test_step_view_marks_sensitive_steps(self):
        plan = self.coordinator.gate.submit(
            self._plan([read_step(), sensitive_step(), external_step()])
        )
        rows = step_view(plan, self.coordinator.gate)
        by_id = {row["id"]: row for row in rows}
        self.assertFalse(by_id["s1"]["requires_independent_approval"])
        self.assertTrue(by_id["s2"]["requires_independent_approval"])
        self.assertTrue(by_id["s3"]["requires_independent_approval"])
        self.assertTrue(rows[2]["sends_data_externally"])


class ApprovalLifecycleTests(CoordinatorBase):
    def test_plan_cannot_disable_its_approval_gate(self):
        unguarded = replace(
            self._plan([read_step()]),
            requires_human_approval=False,
        )
        with self.assertRaises(PlanError):
            self.coordinator.gate.submit(unguarded)

        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        self.coordinator.gate.decide(plan, "approved")
        forged = replace(plan, requires_human_approval=False)
        with self.assertRaises(ApprovalRefused):
            self.coordinator.gate.guard(forged)

    def test_rejected_plan_is_not_executed(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        self.coordinator.decide(plan, "rejected", reason="غير مرغوب")
        with self.assertRaises(ApprovalRefused):
            self.coordinator.execute(
                "run-1", plan, executor=lambda *_: {"ok": True}
            )
        current = self.coordinator.status(plan.plan_id)
        self.assertEqual(current["decision"], "rejected")
        self.assertFalse(current["approved"])

    def test_not_approved_plan_raises(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        with self.assertRaises(ApprovalRefused):
            self.coordinator.execute(
                "run-1", plan, executor=lambda *_: {"ok": True}
            )

    def test_revise_requires_fresh_approval_for_new_version(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        self.coordinator.decide(plan, "approved")
        self.assertTrue(self.coordinator.gate.is_approved(plan))
        revised, view = self.coordinator.revise(
            plan, [read_step(), read_step("s2", "قراءة ثانية")]
        )
        self.assertEqual(revised.version, plan.version + 1)
        self.assertEqual(view["version"], 2)
        # الإصدار الجديد يبدأ بلا موافقة، ولا يجوز تنفيذه قبل موافقة جديدة.
        self.assertFalse(self.coordinator.gate.is_approved(revised))
        with self.assertRaises(ApprovalRefused):
            self.coordinator.execute(
                "run-1", revised, executor=lambda *_: {"ok": True}
            )
        # موافقة الإصدار الأول تبقى مرتبطة بإصدارها فقط (سجل غير قابل للتعديل).
        self.assertTrue(self.coordinator.gate.is_approved(plan))

    def test_scope_expansion_after_approval_is_refused(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        self.coordinator.decide(plan, "approved")
        expanded = replace(
            plan,
            scope_assets=("example.com", "evil.example.net"),
        )
        self.assertFalse(self.coordinator.gate.is_approved(expanded))
        with self.assertRaises(ApprovalRefused):
            self.coordinator.execute(
                "run-1", expanded, executor=lambda *_: {"ok": True}
            )
        with self.assertRaises(ApprovalRefused):
            self.coordinator.gate.assert_asset_allowed(
                plan, "evil.example.net"
            )

    def test_decision_must_match_fingerprint(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        tampered = replace(plan, description="وصف مختلف")
        with self.assertRaises(ApprovalRefused):
            self.coordinator.gate.decide(tampered, "approved")

    def test_invalid_decision_value_rejected(self):
        plan = self.coordinator.gate.submit(self._plan([read_step()]))
        with self.assertRaises(PlanError):
            self.coordinator.gate.decide(plan, "maybe")


class ExecutionTests(CoordinatorBase):
    def test_approved_plan_executes_read_only_steps(self):
        plan = self.coordinator.gate.submit(
            self._plan([read_step("s1"), read_step("s2", "قراءة ثانية")])
        )
        self.coordinator.decide(plan, "approved")
        calls = []

        def executor(run_id, plan_, step, arguments):
            calls.append(step.id)
            return {"step": step.id}

        outcome = self.coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(calls, ["s1", "s2"])
        states = {row["id"]: row["state"] for row in outcome["view"]["steps"]}
        self.assertEqual(states, {"s1": "completed", "s2": "completed"})

    def test_sensitive_step_pauses_for_independent_approval(self):
        plan = self.coordinator.gate.submit(
            self._plan([read_step("s1"), sensitive_step("s2")])
        )
        self.coordinator.decide(plan, "approved")
        calls = []

        def executor(run_id, plan_, step, arguments):
            calls.append(step.id)
            return {"step": step.id}

        outcome = self.coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(outcome["status"], "awaiting_approval")
        self.assertEqual(outcome["blocked_step"], "s2")
        self.assertEqual(calls, ["s1"])
        states = {row["id"]: row["state"] for row in outcome["view"]["steps"]}
        self.assertEqual(states["s1"], "completed")
        self.assertEqual(states["s2"], "awaiting_approval")

        self.coordinator.approve_step(plan, "s2", reason="موافقة مستقلة")
        resumed = self.coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(resumed["status"], "completed")
        self.assertEqual(calls, ["s1", "s2"])
        states = {row["id"]: row["state"] for row in resumed["view"]["steps"]}
        self.assertEqual(states["s2"], "completed")

    def test_failed_step_is_recorded(self):
        plan = self.coordinator.gate.submit(self._plan([read_step("s1")]))
        self.coordinator.decide(plan, "approved")

        def executor(run_id, plan_, step, arguments):
            raise RuntimeError("عطل محلي")

        outcome = self.coordinator.execute("run-1", plan, executor=executor)
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(outcome["failed_step"], "s1")
        self.assertEqual(outcome["view"]["steps"][0]["state"], "failed")

    def test_emergency_stop_marks_steps_stopped(self):
        import threading

        stop_event = threading.Event()
        coordinator = TaskCoordinator(self.db, stop_event=stop_event)
        plan = coordinator.gate.submit(self._plan([read_step("s1")]))
        coordinator.decide(plan, "approved")
        stop_event.set()
        outcome = coordinator.execute(
            "run-1", plan, executor=lambda *_: {"ok": True}
        )
        self.assertEqual(outcome["status"], "completed")
        self.assertEqual(outcome["view"]["steps"][0]["state"], "stopped")

    def test_status_restores_from_database(self):
        plan = self.coordinator.gate.submit(self._plan([read_step("s1")]))
        self.coordinator.decide(plan, "approved")
        restored = self.coordinator.status(plan.plan_id)
        self.assertIsNotNone(restored)
        self.assertEqual(restored["version"], 1)
        self.assertEqual(restored["steps"][0]["state"], "approved")
        self.assertIsNone(self.coordinator.status("missing-plan"))


class BridgePlanEndpointTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temporary.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Bridge plan fixture", "Local")
        self.bridge = LocalApiBridge(self.db)
        self.connection = http.client.HTTPConnection(
            "127.0.0.1", self.bridge.port, timeout=5
        )
        coordinator = TaskCoordinator(self.db)
        self.plan = coordinator.gate.submit(
            TaskPlan(
                program_id=str(self.program_id),
                scope_reference="scope-ref",
                description="خطة عبر الجسر",
                steps=(read_step("s1"), sensitive_step("s2")),
                scope_assets=("example.com",),
            )
        )

    def tearDown(self):
        self.connection.close()
        self.bridge.stop()
        self.temporary.cleanup()

    def request(self, method, path, body=None):
        headers = {
            "Authorization": "Bearer " + self.bridge._token,
            "Origin": self.bridge.url.rstrip("/"),
        }
        encoded = None
        if body is not None:
            encoded = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(encoded))
        self.connection.request(method, path, body=encoded, headers=headers)
        response = self.connection.getresponse()
        return response.status, response.read()

    def test_list_plans_returns_step_states(self):
        status, body = self.request(
            "GET", f"/api/task-plans?program_id={self.program_id}"
        )
        self.assertEqual(status, 200)
        plans = json.loads(body)
        self.assertEqual(len(plans), 1)
        self.assertEqual(plans[0]["plan_id"], self.plan.plan_id)
        self.assertEqual(plans[0]["steps"][0]["state_label"], "بانتظار الموافقة")
        self.assertTrue(plans[0]["steps"][1]["requires_independent_approval"])

    def test_post_decision_approves_plan(self):
        status, body = self.request(
            "POST",
            "/api/task-plans/decision",
            {"plan_id": self.plan.plan_id, "decision": "approved", "reason": ""},
        )
        self.assertEqual(status, 200)
        view = json.loads(body)
        self.assertTrue(view["approved"])
        self.assertEqual(view["steps"][0]["state"], "approved")

    def test_post_decision_rejects_unknown_plan(self):
        status, _body = self.request(
            "POST",
            "/api/task-plans/decision",
            {"plan_id": "nope", "decision": "approved"},
        )
        self.assertEqual(status, 404)

    def test_post_decision_rejects_bad_value(self):
        status, _body = self.request(
            "POST",
            "/api/task-plans/decision",
            {"plan_id": self.plan.plan_id, "decision": "maybe"},
        )
        self.assertEqual(status, 400)

    def test_post_step_decision_records_independent_approval(self):
        self.coordinator = TaskCoordinator(self.db)
        self.coordinator.decide(self.plan, "approved")
        status, body = self.request(
            "POST",
            "/api/task-plans/step-decision",
            {
                "plan_id": self.plan.plan_id,
                "step_id": "s2",
                "decision": "approved",
            },
        )
        self.assertEqual(status, 200)
        view = json.loads(body)
        step = next(item for item in view["steps"] if item["id"] == "s2")
        self.assertEqual(step["state"], "approved")
        self.assertTrue(step["note"].startswith("human_operation_approved:"))

    def test_plan_view_matches_gate_state(self):
        gate = PlanApprovalGate(self.db)
        view = plan_view(self.plan, gate)
        self.assertTrue(view["approval_card"]["options"])

    def test_get_policy_returns_defaults(self):
        status, body = self.request("GET", "/api/policy")
        self.assertEqual(status, 200)
        data = json.loads(body)
        self.assertEqual(data["policy"]["automation_mode"], "semi_auto")
        self.assertIn("manual", data["modes"])
        self.assertFalse(data["network_enabled"])

    def test_post_policy_updates_and_audits(self):
        status, body = self.request(
            "POST",
            "/api/policy",
            {"patch": {"automation_mode": "manual"}, "reason": "اختبار"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["policy"]["automation_mode"], "manual")
        status, body = self.request("GET", "/api/policy")
        data = json.loads(body)
        self.assertEqual(data["policy"]["automation_mode"], "manual")
        self.assertTrue(data["history"])

    def test_post_policy_rejects_invalid(self):
        status, _body = self.request(
            "POST", "/api/policy", {"patch": {"automation_mode": "wild"}}
        )
        self.assertEqual(status, 400)


class PolicyIntegrationTests(CoordinatorBase):
    def test_manual_mode_pauses_even_read_only_steps(self):
        self.coordinator.policy.update({"automation_mode": "manual"})
        plan = self.coordinator.gate.submit(self._plan([read_step("s1")]))
        view = self.coordinator.decide(plan, "approved")
        self.assertEqual(view["steps"][0]["state"], "awaiting_approval")
        calls = []
        outcome = self.coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(outcome["status"], "awaiting_approval")
        self.assertEqual(calls, [])
        self.coordinator.approve_step(plan, "s1")
        resumed = self.coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(resumed["status"], "completed")
        self.assertEqual(calls, ["s1"])

    def test_auto_mode_approves_only_offline_local_review_plans(self):
        self.coordinator.policy.update(
            {"automation_mode": "auto_within_delegation"}
        )
        local_plan = self._plan(
            [
                PlanStep(
                    id="local",
                    title="مراجعة محلية",
                    tool="analyze_saved_policy",
                    technique_class="local_review",
                    risk=RiskLevel.LOW,
                    impact=ImpactKind.READ_ONLY,
                    expected_requests=0,
                )
            ]
        )
        local_view = self.coordinator.submit(local_plan)
        self.assertTrue(local_view["approved"])
        self.assertTrue(local_view["auto_approved"])
        self.assertEqual(
            self.db.plan_decision(local_view["plan_id"])["approver"],
            "automation_policy",
        )

        active_plan = self._plan(
            [
                PlanStep(
                    id="active",
                    title="فحص نشط",
                    tool="active_probe",
                    technique_class="active-safe",
                    risk=RiskLevel.LOW,
                    impact=ImpactKind.READ_ONLY,
                    expected_requests=1,
                )
            ]
        )
        active_view = self.coordinator.submit(active_plan)
        self.assertFalse(active_view["approved"])
        self.assertFalse(active_view["auto_approved"])

    def test_auto_approval_is_invalidated_when_the_mode_changes(self):
        self.coordinator.policy.update(
            {"automation_mode": "auto_within_delegation"}
        )
        plan = self._plan(
            [
                PlanStep(
                    id="local",
                    title="مراجعة محلية",
                    tool="analyze_saved_policy",
                    technique_class="local_review",
                    risk=RiskLevel.LOW,
                    impact=ImpactKind.READ_ONLY,
                    expected_requests=0,
                )
            ]
        )
        view = self.coordinator.submit(plan)
        self.assertTrue(view["auto_approved"])
        stored_plan = self.coordinator.gate.restore(view["plan_id"])["plan"]
        self.coordinator.policy.update({"automation_mode": "semi_auto"})
        with self.assertRaises(ApprovalRefused):
            self.coordinator.execute(
                "run-1", stored_plan, executor=lambda *_: {"ok": True}
            )

    def test_rejecting_an_operation_stops_the_plan(self):
        plan = self.coordinator.gate.submit(self._plan([read_step("s1")]))
        self.coordinator.policy.update({"automation_mode": "manual"})
        self.coordinator.decide(plan, "approved")
        self.coordinator.decide_step(plan, "s1", "rejected")
        calls = []
        outcome = self.coordinator.execute(
            "run-1",
            plan,
            executor=lambda *args: calls.append(args[2].id),
        )
        self.assertEqual(outcome["status"], "cancelled")
        self.assertEqual(outcome["reason"], "operation_rejected")
        self.assertEqual(calls, [])

    def test_forbidden_tool_fails_without_execution(self):
        plan = self.coordinator.gate.submit(
            self._plan(
                [
                    PlanStep(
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
                ]
            )
        )
        self.coordinator.decide(plan, "approved")
        calls = []
        outcome = self.coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(outcome["status"], "failed")
        self.assertEqual(outcome["failed_step"], "s1")
        self.assertEqual(calls, [])
        self.assertEqual(outcome["view"]["steps"][0]["state"], "failed")

    def test_default_policy_executes_allowed_and_pauses_sensitive(self):
        plan = self.coordinator.gate.submit(
            self._plan([read_step("s1"), sensitive_step("s2")])
        )
        self.coordinator.decide(plan, "approved")
        calls = []
        outcome = self.coordinator.execute(
            "run-1",
            plan,
            executor=lambda run, p, s, a: calls.append(s.id) or {"ok": True},
        )
        self.assertEqual(calls, ["s1"])
        self.assertEqual(outcome["status"], "awaiting_approval")


class OpenClawStepRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.program_id = self.db.add_program("Routing Lab")
        self.db.add_asset(self.program_id, "domain", "example.com", "in_scope")
        self.registry = ToolRegistry()
        self.registry.bind_database(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_default_executor_routes_click_to_orchestrator(self):
        calls = []

        class StubOrchestrator:
            def __init__(self, registry):
                self.registry = registry

            def execute_openclaw_click(self, run_id, plan, step_id, arguments, scope):
                calls.append(step_id)
                return {
                    "url": "https://example.com/about",
                    "clicked_target": {"by": "text"},
                }

        coordinator = TaskCoordinator(
            self.db,
            orchestrator=StubOrchestrator(self.registry),
            registry=self.registry,
        )
        plan = TaskPlan(
            program_id=str(self.program_id),
            scope_reference="scope-ref",
            description="خطة نقر",
            steps=(
                PlanStep(
                    id="s1",
                    title="نقر رابط",
                    tool="openclaw_click_target",
                    technique_class="openclaw-read",
                    risk=RiskLevel.LOW,
                    impact=ImpactKind.READ_ONLY,
                    expected_requests=2,
                    expected_outcome="صفحة مقروءة بعد النقر",
                ),
            ),
            scope_assets=("example.com",),
        )
        result = coordinator._default_executor(
            "run-1", plan, plan.steps[0], {"asset": "example.com"}
        )
        self.assertEqual(calls, ["s1"])
        self.assertEqual(result["url"], "https://example.com/about")


if __name__ == "__main__":
    unittest.main()
