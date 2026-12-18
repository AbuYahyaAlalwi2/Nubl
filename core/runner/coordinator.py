"""منسّق المهام المركزي في نُبل.

يوحّد دورة حياة أي مهمة بين المكوّنات:

    فهم المهمة ← التحقق من التفويض ← إعداد الخطة ← عرض الخطة للموافقة
    ← تنفيذ الخطوات الموافق عليها ← طلب موافقة مستقلة عند ظهور خطوة حسّاسة
    ← متابعة التقدّم ← حفظ النتائج ← التقرير النهائي.

يعتمد على ``PlanApprovalGate`` لربط الموافقة بالخطة وإصدارها وبصمتها وإبطالها
عند أي تعديل، ويُظهر كل خطوة بإحدى الحالات الثمانية المعرّفة في
``StepState``. المحرّك هو المرجع للتنفيذ لا قرار النموذج اللغوي.
"""

import json

from core.policy_engine import PolicyEngine
from core.runner.plan_approval import (
    ApprovalRefused,
    PlanApprovalGate,
    PlanError,
    StepState,
    approval_card,
    step_requires_independent_approval,
)

VERSION = "1.0"

#: تعريب الحالات الثمانية المعروضة في المحادثة والواجهة.
STEP_STATE_LABELS = {
    StepState.PLANNED.value: "مخطط لها",
    StepState.AWAITING_APPROVAL.value: "بانتظار الموافقة",
    StepState.APPROVED.value: "تمت الموافقة",
    StepState.RUNNING.value: "قيد التنفيذ",
    StepState.COMPLETED.value: "مكتملة",
    StepState.REJECTED.value: "مرفوضة",
    StepState.STOPPED.value: "متوقفة",
    StepState.FAILED.value: "فشلت",
}

#: ترتيب عرض الحالات في الواجهة.
STEP_STATE_ORDER = tuple(STEP_STATE_LABELS)

#: حالات نهائية لا يُعاد تنفيذها.
TERMINAL_STATES = frozenset(
    {
        StepState.COMPLETED.value,
        StepState.REJECTED.value,
        StepState.STOPPED.value,
        StepState.FAILED.value,
    }
)

#: الأدوات التي تُنفَّذ عبر OpenClaw قارئاً أو زاحفاً أو ناقراً (قراءة فقط).
_OPENCLAW_READ_TOOLS = frozenset(
    {"openclaw_read_page", "openclaw_crawl", "openclaw_click_target"}
)


def state_label(state):
    return STEP_STATE_LABELS.get(state, "غير معروفة")


def requires_independent_approval(step):
    """الخطوة الحسّاسة: مغيّرة للحالة أو ترسل بيانات خارج الجهاز."""
    return step_requires_independent_approval(step)


def step_view(plan, gate):
    """يبني عرضاً لكل خطوة مع حالتها الحالية وتعريبها."""
    states = gate.step_states(plan)
    rows = []
    for step in plan.steps:
        record = states.get(step.id) or {}
        state = record.get("state") or StepState.PLANNED.value
        rows.append(
            {
                "id": step.id,
                "title": step.title,
                "tool": step.tool,
                "technique_class": step.technique_class,
                "risk": step.risk.value,
                "impact": step.impact.value,
                "expected_requests": step.expected_requests,
                "sends_data_externally": step.sends_data_externally,
                "requires_independent_approval": requires_independent_approval(step),
                "rollback": step.rollback,
                "expected_outcome": step.expected_outcome,
                "state": state,
                "state_label": state_label(state),
                "note": record.get("note", ""),
            }
        )
    return rows


def plan_view(plan, gate):
    """عرض كامل للخطة: بطاقة الموافقة + الخطوات وحالاتها + القرار."""
    decision_row = gate.db.plan_decision(plan.plan_id, plan.version)
    steps = step_view(plan, gate)
    return {
        "plan_id": plan.plan_id,
        "version": plan.version,
        "fingerprint": plan.fingerprint(),
        "description": plan.description,
        "program_id": plan.program_id,
        "scope_reference": plan.scope_reference,
        "scope_assets": list(plan.scope_assets),
        "decision": decision_row["decision"] if decision_row else None,
        "approved": gate.is_approved(plan),
        "auto_approved": bool(
            decision_row
            and decision_row.get("approver") == "automation_policy"
            and gate.is_approved(plan)
        ),
        "approval_card": approval_card(plan),
        "steps": steps,
        "state_counts": _state_counts(steps),
        "all_terminal": all(row["state"] in TERMINAL_STATES for row in steps),
    }


def _state_counts(steps):
    counts = {state: 0 for state in STEP_STATE_ORDER}
    for row in steps:
        counts[row["state"]] = counts.get(row["state"], 0) + 1
    return counts


class TaskCoordinator:
    """يدير خطط المهام عبر بوابة الموافقة ويشغّل خطواتها بترتيب آمن."""

    VERSION = VERSION

    def __init__(
        self, db, *, orchestrator=None, registry=None, stop_event=None, policy=None
    ):
        self.db = db
        self.gate = PlanApprovalGate(db)
        self.orchestrator = orchestrator
        self.registry = registry or getattr(orchestrator, "registry", None)
        self.stop_event = stop_event
        # محرّك السياسات هو المرجع النهائي للتنفيذ، لا قرار النموذج اللغوي.
        self.policy = policy if policy is not None else PolicyEngine(db)

    # ------------------------------------------------------------- دورة الحياة
    def submit(self, plan):
        """يسجّل الخطة، مع اعتماد تلقائي محصور بالمراجعة المحلية الآمنة."""
        submitted = self.gate.submit(plan)
        if self.policy.can_auto_approve_plan(submitted):
            self.gate.decide(
                submitted,
                "approved",
                reason="اعتماد تلقائي لخطوات مراجعة محلية بلا شبكة.",
                approver="automation_policy",
            )
            self.db.record_audit(
                "task_plan_auto_approved",
                "task_plan",
                submitted.plan_id,
                json.dumps(
                    {
                        "version": submitted.version,
                        "fingerprint": submitted.fingerprint(),
                        "technique": "local_review",
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        return plan_view(submitted, self.gate)

    def decide(self, plan, decision, *, reason=""):
        """يسجّل قرار المستخدم (موافقة/رفض/تعديل) ويحدّث حالات الخطوات."""
        self.gate.decide(plan, decision, reason=reason)
        # موافقة الخطة لا تغطي الخطوات التي تفرض سياستها موافقة مستقلة.
        if str(decision) == "approved":
            for step in plan.steps:
                if self._needs_independent_approval(step):
                    self.gate.set_step_state(
                        plan,
                        step.id,
                        StepState.AWAITING_APPROVAL.value,
                        "خطوة تتطلب موافقة بشرية مستقلة وفق السياسة.",
                    )
        return plan_view(plan, self.gate)

    def revise(self, plan, steps, *, description=None, reason=""):
        """ينشئ إصداراً جديداً ويُبطل موافقة الإصدار السابق تلقائياً."""
        revised = self.gate.revise(
            plan, steps, description=description, reason=reason
        )
        return revised, plan_view(revised, self.gate)

    def approve_step(self, plan, step_id, *, reason=""):
        return self.decide_step(plan, step_id, "approved", reason=reason)

    def decide_step(self, plan, step_id, decision, *, reason=""):
        """يسجّل موافقة أو رفضاً مستقلاً لعملية واحدة بعد اعتماد الخطة."""
        if decision not in {"approved", "rejected"}:
            raise PlanError("قرار العملية غير صالح.")
        self.gate.guard(plan)
        if not any(step.id == step_id for step in plan.steps):
            raise PlanError("العملية غير موجودة في الخطة.")
        state = self.gate.step_states(plan).get(step_id, {}).get("state")
        if state != StepState.AWAITING_APPROVAL.value:
            raise PlanError("العملية ليست بانتظار الموافقة.")
        approved = decision == "approved"
        self.gate.set_step_state(
            plan,
            step_id,
            StepState.APPROVED.value if approved else StepState.REJECTED.value,
            "human_operation_approved: " + reason
            if approved
            else "human_operation_rejected: " + reason,
        )
        self.db.record_audit(
            "plan_step_approval" if approved else "plan_step_rejection",
            "task_plan",
            plan.plan_id,
            json.dumps(
                {
                    "step_id": step_id,
                    "version": plan.version,
                    "decision": decision,
                    "reason": reason,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return plan_view(plan, self.gate)

    def status(self, plan_id):
        """يستعيد خطة وإصدارها وحالاتها من قاعدة البيانات."""
        restored = self.gate.restore(plan_id)
        if restored is None:
            return None
        view = plan_view(restored["plan"], self.gate)
        view["stored_status"] = restored["status"]
        return view

    # --------------------------------------------------------------- التنفيذ
    def execute(self, run_id, plan, *, step_arguments=None, executor=None):
        """ينفّذ خطوات الخطة بالترتيب، ويتوقف عند أي خطوة تحتاج موافقة مستقلة.

        يُنفّذ تلقائياً الخطوات غير الحسّاسة ضمن خطة معتمدة. عند الوصول إلى خطوة
        حسّاسة غير معتمدة بعد، تُعلَّم ``awaiting_approval`` ويتوقف التنفيذ مع
        حفظ حالة المهمة والخطوات السابقة، دون تنفيذ الخطوة الحسّاسة.
        """
        if plan is None or not getattr(plan, "plan_id", ""):
            raise PlanError("يلزم وجود خطة مسجّلة للتنفيذ.")
        decision_row = self.db.plan_decision(plan.plan_id, plan.version)
        if (
            decision_row
            and decision_row.get("approver") == "automation_policy"
            and not self.policy.can_auto_approve_plan(plan)
        ):
            self.gate.decide(
                plan,
                "edit_requested",
                reason="تغيّرت السياسة؛ يلزم اعتماد بشري جديد.",
                approver="automation_policy",
            )
            raise ApprovalRefused(
                "automatic_approval_no_longer_valid",
                plan.plan_id,
                plan.version,
            )
        # بوابة التنفيذ: ترفض الخطة غير المعتمدة أو الموسّعة النطاق.
        try:
            self.gate.guard(plan)
        except ApprovalRefused as error:
            if error.reason != "external_scope_changed":
                raise
            return self._stop_for_external_scope(run_id, plan, [])

        execute_step = executor or self._default_executor
        arguments = step_arguments or {}
        results = []
        states = self.gate.step_states(plan)

        for step in plan.steps:
            step_state = states.get(step.id) or {}
            current = step_state.get("state")
            if current == StepState.REJECTED.value:
                return {
                    "status": "cancelled",
                    "reason": "operation_rejected",
                    "blocked_step": step.id,
                    "results": results,
                    "view": plan_view(plan, self.gate),
                }
            if current in TERMINAL_STATES:
                continue
            try:
                self.gate.guard(plan)
            except ApprovalRefused as error:
                if error.reason != "external_scope_changed":
                    raise
                return self._stop_for_external_scope(run_id, plan, results)
            if self._stopped():
                self.gate.set_step_state(
                    plan, step.id, StepState.STOPPED.value, "إيقاف طارئ."
                )
                results.append({"step_id": step.id, "state": "stopped"})
                continue
            decision = self._step_decision(step)
            if decision.get("forbidden"):
                self.gate.set_step_state(
                    plan, step.id, StepState.FAILED.value, decision["reason"]
                )
                results.append(
                    {
                        "step_id": step.id,
                        "state": "failed",
                        "error": decision["reason"],
                        "forbidden": True,
                    }
                )
                return {
                    "status": "failed",
                    "failed_step": step.id,
                    "results": results,
                    "view": plan_view(plan, self.gate),
                }
            has_explicit_approval = str(step_state.get("note", "")).startswith(
                "human_operation_approved:"
            )
            if decision["requires_approval"] and (
                current != StepState.APPROVED.value or not has_explicit_approval
            ):
                self.gate.set_step_state(
                    plan,
                    step.id,
                    StepState.AWAITING_APPROVAL.value,
                    "خطوة حسّاسة تتطلب موافقة بشرية مستقلة قبل التنفيذ.",
                )
                results.append(
                    {
                        "step_id": step.id,
                        "state": "awaiting_approval",
                        "requires_independent_approval": True,
                        "reason": decision["reason"],
                    }
                )
                return {
                    "status": "awaiting_approval",
                    "blocked_step": step.id,
                    "results": results,
                    "view": plan_view(plan, self.gate),
                }
            self.gate.set_step_state(plan, step.id, StepState.RUNNING.value)
            try:
                result = execute_step(
                    run_id, plan, step, arguments.get(step.id, {})
                )
            except ApprovalRefused:
                raise
            except (PermissionError, RuntimeError, ValueError, OSError) as error:
                self.gate.set_step_state(
                    plan, step.id, StepState.FAILED.value, str(error)
                )
                results.append(
                    {"step_id": step.id, "state": "failed", "error": str(error)}
                )
                return {
                    "status": "failed",
                    "failed_step": step.id,
                    "results": results,
                    "view": plan_view(plan, self.gate),
                }
            self.gate.set_step_state(plan, step.id, StepState.COMPLETED.value)
            results.append(
                {"step_id": step.id, "state": "completed", "result": result}
            )

        return {
            "status": "completed",
            "results": results,
            "view": plan_view(plan, self.gate),
        }

    def _stop_for_external_scope(self, run_id, plan, results):
        states = self.gate.step_states(plan)
        for step in plan.steps:
            current = (states.get(step.id) or {}).get("state")
            if current in TERMINAL_STATES:
                continue
            self.gate.set_step_state(
                plan,
                step.id,
                StepState.STOPPED.value,
                "External scope/access changed; re-review authorization.",
            )
        if run_id is not None:
            self.db.update_run(
                run_id,
                "cancelled",
                "External scope/access changed; tasks stopped for review.",
            )
        return {
            "status": "cancelled",
            "reason": "external_scope_changed",
            "results": results,
            "view": plan_view(plan, self.gate),
        }

    def _stopped(self):
        return self.stop_event is not None and self.stop_event.is_set()

    def _step_decision(self, step):
        """قرار السياسة لعملية خطوة واحدة؛ مرجع التنفيذ النهائي."""
        if self.policy is not None:
            return self.policy.evaluate_step(step)
        requires = step_requires_independent_approval(step)
        return {
            "auto": not requires,
            "requires_approval": requires,
            "forbidden": False,
            "reason": "حساسية بنيوية للخطوة." if requires else "",
        }

    def _needs_independent_approval(self, step):
        return bool(self._step_decision(step)["requires_approval"])

    def _default_executor(self, run_id, plan, step, arguments):
        """يوجّه التنفيذ إلى المنسّق حسب مستوى صلاحية الأداة، لا حسب قرار النموذج."""
        if self.orchestrator is None or self.registry is None:
            raise PermissionError("محرّك التنفيذ غير مهيأ.")
        definition = self.registry.get(step.tool)
        if definition is None:
            raise PermissionError("الأداة غير مسجلة.")
        level = definition.permission_level
        arguments = dict(arguments or {})
        if level == "passive":
            return self.orchestrator.execute_passive(run_id, step.tool, arguments)
        if level == "human_approved_local":
            return self.orchestrator.execute_human_approved_local(
                run_id, step.tool, arguments, approved=True
            )
        if level == "active_safe":
            return self.orchestrator.execute_active_safe(
                run_id,
                step.tool,
                arguments,
                str(arguments.get("asset", "")),
            )
        if level == "tier3":
            return self.orchestrator.execute_tier3(
                run_id,
                plan,
                step.id,
                arguments,
                str(arguments.get("asset", "")),
            )
        if level == "state_changing":
            return self.orchestrator.execute_state_change(
                run_id,
                plan,
                step.id,
                arguments,
                str(arguments.get("asset", "")),
            )
        if level == "openclaw_read":
            method_name = {
                "openclaw_crawl": "execute_openclaw_crawl",
                "openclaw_click_target": "execute_openclaw_click",
            }.get(step.tool, "execute_openclaw_read")
            method = getattr(self.orchestrator, method_name)
            return method(
                run_id,
                plan,
                step.id,
                arguments,
                str(arguments.get("asset", "")),
            )
        if level == "openclaw_external":
            return self.orchestrator.execute_openclaw_action(
                run_id,
                plan,
                step.id,
                arguments,
                str(arguments.get("asset", "")),
            )
        if level == "hf_publish":
            return self.orchestrator.execute_hf_publish(
                run_id, plan, step.id, arguments
            )
        raise PermissionError("مستوى صلاحية الأداة غير مدعوم في المنسّق.")
