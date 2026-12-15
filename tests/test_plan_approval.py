import sqlite3
import tempfile
import unittest
from pathlib import Path

from core.runner.plan_approval import (
    ApprovalDecision,
    ApprovalRefused,
    ImpactKind,
    PlanApprovalGate,
    PlanError,
    PlanStep,
    RiskLevel,
    StepState,
    TaskPlan,
    approval_card,
    asset_matches,
)
from storage import Database


def make_step(step_id="s1", tool="check_security_headers", **overrides):
    data = {
        "id": step_id,
        "title": "فحص تجريبي",
        "tool": tool,
        "technique_class": "active-safe",
        "risk": RiskLevel.LOW,
        "impact": ImpactKind.READ_ONLY,
        "expected_requests": 1,
        "sends_data_externally": False,
        "rollback": "",
        "expected_outcome": "نتيجة محجورة",
    }
    data.update(overrides)
    return PlanStep(**data)


def make_plan(**overrides):
    data = {
        "program_id": "1",
        "scope_reference": "برنامج تجريبي",
        "description": "خطة فحص تجريبية",
        "steps": (make_step(),),
        "scope_assets": ("example.com",),
    }
    data.update(overrides)
    return TaskPlan(**data)


class PlanCardTests(unittest.TestCase):
    def test_card_exposes_all_required_fields(self):
        plan = make_plan()
        card = approval_card(plan)
        for key in (
            "description",
            "program_id",
            "scope_reference",
            "tools",
            "steps",
            "expected_requests_total",
            "max_risk",
            "has_state_changing",
            "sends_data_externally",
            "rollback_available",
            "expected_outcomes",
            "options",
        ):
            self.assertIn(key, card)
        self.assertEqual(card["options"], ["approved", "rejected", "edit_requested"])
        self.assertFalse(card["has_state_changing"])

    def test_card_flags_state_changing_without_rollback(self):
        plan = make_plan(
            steps=(
                make_step(
                    impact=ImpactKind.STATE_CHANGING,
                    risk=RiskLevel.HIGH,
                    rollback="",
                ),
            )
        )
        card = approval_card(plan)
        self.assertTrue(card["has_state_changing"])
        self.assertFalse(card["rollback_available"])
        self.assertEqual(card["max_risk"], "high")

    def test_asset_matching(self):
        self.assertTrue(asset_matches("example.com", "example.com"))
        self.assertTrue(asset_matches("*.example.com", "app.example.com"))
        self.assertFalse(asset_matches("*.example.com", "example.com"))
        self.assertFalse(asset_matches("example.com", "other.com"))


class PlanApprovalGateTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.temp.name) / "nubl.sqlite3")
        self.gate = PlanApprovalGate(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def test_sensitive_step_requires_approval(self):
        plan = self.gate.submit(make_plan())
        with self.assertRaises(ApprovalRefused) as ctx:
            self.gate.guard(plan)
        self.assertEqual(ctx.exception.reason, "not_approved")

    def test_rejected_plan_is_not_executable(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.REJECTED, reason="مرفوض")
        self.assertEqual(self.gate.decision_of(plan), "rejected")
        with self.assertRaises(ApprovalRefused):
            self.gate.guard(plan)

    def test_approved_plan_is_executable(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.APPROVED)
        self.gate.guard(plan)  # لا يرفع
        self.gate.guard(plan, asset="example.com")

    def test_revision_invalidates_previous_approval(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.APPROVED)
        revised = self.gate.revise(
            plan,
            (make_step("s1"), make_step("s2", tool="check_tls_config")),
            reason="تعديل الخطة",
        )
        self.assertEqual(revised.version, 2)
        self.assertFalse(self.gate.is_approved(revised))
        with self.assertRaises(ApprovalRefused) as ctx:
            self.gate.guard(revised)
        self.assertEqual(ctx.exception.reason, "not_approved")

    def test_approved_version_stays_valid_after_revision(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.APPROVED)
        self.gate.revise(plan, (make_step("s1"),), reason="تعديل")
        # الموافقة الأصلية ما زالت مرتبطة بإصدارها الأول فقط.
        self.assertTrue(self.gate.is_approved(plan))

    def test_content_change_without_version_is_refused(self):
        plan = self.gate.submit(make_plan())
        tampered = make_plan(
            steps=(make_step("s1", tool="different_tool"),),
            plan_id=plan.plan_id,
            version=plan.version,
        )
        self.assertFalse(self.gate.is_approved(tampered))
        with self.assertRaises(ApprovalRefused) as ctx:
            self.gate.decide(tampered, ApprovalDecision.APPROVED)
        self.assertEqual(ctx.exception.reason, "plan_modified")

    def test_scope_expansion_after_approval_is_refused(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.APPROVED)
        with self.assertRaises(ApprovalRefused) as ctx:
            self.gate.guard(plan, asset="evil.example.net")
        self.assertEqual(ctx.exception.reason, "scope_expansion")

    def test_step_state_machine_and_restore(self):
        plan = self.gate.submit(make_plan())
        self.gate.decide(plan, ApprovalDecision.APPROVED)
        self.gate.set_step_state(plan, "s1", StepState.RUNNING)
        self.gate.set_step_state(plan, "s1", StepState.COMPLETED, note="تم")

        restored = PlanApprovalGate(self.db).restore(plan.plan_id)
        self.assertIsNotNone(restored)
        self.assertEqual(restored["plan"].version, plan.version)
        self.assertTrue(self.gate.is_approved(restored["plan"]))
        self.assertEqual(restored["steps"]["s1"]["state"], "completed")
        self.assertEqual(restored["decision"]["decision"], "approved")

    def test_invalid_step_state_is_refused(self):
        plan = self.gate.submit(make_plan())
        with self.assertRaises(PlanError):
            self.gate.set_step_state(plan, "s1", "not_a_state")

    def test_plans_are_append_only(self):
        plan = self.gate.submit(make_plan())
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.connect(write=True) as connection:
                connection.execute(
                    "UPDATE task_plans SET status = 'x' WHERE plan_id = ?",
                    (plan.plan_id,),
                )

    def test_empty_plan_is_refused(self):
        with self.assertRaises(PlanError):
            self.gate.submit(make_plan(steps=()))


if __name__ == "__main__":
    unittest.main()
