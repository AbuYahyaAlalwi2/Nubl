"""نواة الموافقات الموحّدة في نُبل.

تربط الموافقة بالخطة وإصدارها وبصمة محتواها، وتُبطلها عند أي تعديل،
وتعرض بطاقة موافقة موحّدة لكل القدرات (سلبية، نشطة آمنة، Tier3، OpenClaw، الرفع).
"""

import hashlib
import json
import uuid
from dataclasses import dataclass, replace
from enum import Enum


class PlanError(ValueError):
    """خطأ في تعريف الخطة أو بصمتها."""


class ApprovalRefused(PermissionError):
    def __init__(self, reason, plan_id="", version=0):
        self.reason = reason
        self.plan_id = plan_id
        self.version = version
        super().__init__(reason)


class StepState(str, Enum):
    PLANNED = "planned"
    AWAITING_APPROVAL = "awaiting_approval"
    APPROVED = "approved"
    RUNNING = "running"
    COMPLETED = "completed"
    REJECTED = "rejected"
    STOPPED = "stopped"
    FAILED = "failed"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ImpactKind(str, Enum):
    READ_ONLY = "read_only"
    STATE_CHANGING = "state_changing"


class ApprovalDecision(str, Enum):
    APPROVED = "approved"
    REJECTED = "rejected"
    EDIT_REQUESTED = "edit_requested"


RISK_ORDER = {
    RiskLevel.LOW: 0,
    RiskLevel.MEDIUM: 1,
    RiskLevel.HIGH: 2,
    RiskLevel.CRITICAL: 3,
}
TERMINAL_STATES = frozenset(
    {
        StepState.COMPLETED,
        StepState.REJECTED,
        StepState.STOPPED,
        StepState.FAILED,
    }
)
SENSITIVE_IMPACTS = frozenset({ImpactKind.STATE_CHANGING})
_FINGERPRINT_LENGTH = 64


def step_requires_independent_approval(step):
    """خطوة تتطلب موافقة بشرية مستقلة: مغيّرة للحالة أو ترسل بيانات خارج الجهاز."""
    return step.impact in SENSITIVE_IMPACTS or bool(step.sends_data_externally)


def _canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _sha256(payload):
    return hashlib.sha256(_canonical(payload)).hexdigest()


def _normalize_host(asset):
    if not isinstance(asset, str) or not asset.strip():
        raise PlanError("الأصل غير صالح.")
    value = asset.strip().lower().rstrip(".")
    if "://" in value:
        from urllib.parse import urlsplit

        parsed = urlsplit(value)
        if not parsed.hostname:
            raise PlanError("الأصل غير صالح.")
        value = parsed.hostname
    return value


def asset_matches(pattern, asset):
    """يطابق أصلاً واحداً مع نمط (مطابقة تامة أو wildcard لاحقة واحدة)."""
    host = _normalize_host(asset)
    candidate = _normalize_host(pattern)
    if candidate.startswith("*."):
        suffix = candidate[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == candidate


@dataclass(frozen=True)
class PlanStep:
    id: str
    title: str
    tool: str
    technique_class: str
    risk: RiskLevel = RiskLevel.LOW
    impact: ImpactKind = ImpactKind.READ_ONLY
    expected_requests: int = 0
    sends_data_externally: bool = False
    rollback: str = ""
    expected_outcome: str = ""

    def as_dict(self):
        return {
            "id": str(self.id),
            "title": self.title,
            "tool": self.tool,
            "technique_class": self.technique_class,
            "risk": self.risk.value,
            "impact": self.impact.value,
            "expected_requests": self.expected_requests,
            "sends_data_externally": self.sends_data_externally,
            "rollback": self.rollback,
            "expected_outcome": self.expected_outcome,
        }

    @classmethod
    def from_dict(cls, data):
        return cls(
            id=str(data["id"]),
            title=str(data["title"]),
            tool=str(data["tool"]),
            technique_class=str(data["technique_class"]),
            risk=RiskLevel(data.get("risk", "low")),
            impact=ImpactKind(data.get("impact", "read_only")),
            expected_requests=int(data.get("expected_requests", 0) or 0),
            sends_data_externally=bool(data.get("sends_data_externally", False)),
            rollback=str(data.get("rollback", "") or ""),
            expected_outcome=str(data.get("expected_outcome", "") or ""),
        )


@dataclass(frozen=True)
class TaskPlan:
    program_id: str
    scope_reference: str
    description: str
    steps: tuple
    scope_assets: tuple = ()
    plan_id: str = ""
    version: int = 1
    requires_human_approval: bool = True

    def content(self):
        return {
            "program_id": str(self.program_id),
            "scope_reference": self.scope_reference,
            "description": self.description,
            "scope_assets": list(self.scope_assets),
            "steps": [step.as_dict() for step in self.steps],
            "requires_human_approval": self.requires_human_approval,
        }

    def fingerprint(self):
        return _sha256(self.content())

    def max_risk(self):
        if not self.steps:
            return RiskLevel.LOW
        return max((step.risk for step in self.steps), key=RISK_ORDER.__getitem__)

    def has_state_changing(self):
        return any(step.impact in SENSITIVE_IMPACTS for step in self.steps)

    def sends_data_externally(self):
        return any(step.sends_data_externally for step in self.steps)

    def expected_requests_total(self):
        return sum(step.expected_requests for step in self.steps)

    def with_steps(self, steps, *, description=None, scope_assets=None):
        return replace(
            self,
            steps=tuple(steps),
            description=self.description if description is None else description,
            scope_assets=(
                self.scope_assets if scope_assets is None else tuple(scope_assets)
            ),
            version=self.version + 1,
        )


def approval_card(plan):
    """يبني بطاقة الموافقة الموحّدة المعروضة قبل التنفيذ."""
    return {
        "plan_id": plan.plan_id,
        "version": plan.version,
        "fingerprint": plan.fingerprint(),
        "description": plan.description,
        "program_id": plan.program_id,
        "scope_reference": plan.scope_reference,
        "scope_assets": list(plan.scope_assets),
        "tools": sorted({step.tool for step in plan.steps}),
        "steps": [step.as_dict() for step in plan.steps],
        "expected_requests_total": plan.expected_requests_total(),
        "max_risk": plan.max_risk().value,
        "has_state_changing": plan.has_state_changing(),
        "sends_data_externally": plan.sends_data_externally(),
        "rollback_available": all(
            bool(step.rollback) for step in plan.steps if step.impact in SENSITIVE_IMPACTS
        ),
        "expected_outcomes": [step.expected_outcome for step in plan.steps],
        "requires_human_approval": plan.requires_human_approval,
        "options": [
            ApprovalDecision.APPROVED.value,
            ApprovalDecision.REJECTED.value,
            ApprovalDecision.EDIT_REQUESTED.value,
        ],
    }


class PlanApprovalGate:
    """يخزّن الخطط وإصداراتها وقرارات المستخدم ويحوّل الموافقة إلى بوابة تنفيذ."""

    VERSION = "1.0"

    def __init__(self, db):
        self.db = db

    def submit(self, plan):
        if not isinstance(plan, TaskPlan):
            raise PlanError("الخطة غير صالحة.")
        self._validate(plan)
        plan = replace(
            plan,
            plan_id=plan.plan_id or uuid.uuid4().hex,
            version=1,
        )
        self.db.add_task_plan(
            plan.plan_id,
            plan.program_id,
            plan.scope_reference,
            plan.version,
            plan.fingerprint(),
            plan.content(),
            status=StepState.AWAITING_APPROVAL.value,
        )
        for step in plan.steps:
            self.db.set_plan_step_state(
                plan.plan_id,
                plan.version,
                step.id,
                StepState.AWAITING_APPROVAL.value,
            )
        return plan

    def decide(self, plan, decision, *, reason="", approver="user"):
        if not isinstance(plan, TaskPlan) or not plan.plan_id:
            raise PlanError("الخطة غير مسجّلة.")
        try:
            decision = ApprovalDecision(decision)
        except (TypeError, ValueError) as error:
            raise PlanError("قرار الموافقة غير صالح.") from error
        stored = self.db.task_plan(plan.plan_id, plan.version)
        if stored is None:
            raise PlanError("إصدار الخطة غير مسجّل.")
        if stored["fingerprint"] != plan.fingerprint():
            raise ApprovalRefused("plan_modified", plan.plan_id, plan.version)
        self.db.record_plan_decision(
            plan.plan_id,
            plan.version,
            plan.fingerprint(),
            decision.value,
            reason,
            approver,
        )
        if decision is ApprovalDecision.APPROVED:
            state = StepState.APPROVED
        elif decision is ApprovalDecision.REJECTED:
            state = StepState.REJECTED
        else:
            state = StepState.PLANNED
        for step in plan.steps:
            # موافقة الخطة تعتمد الخطوات غير الحسّاسة فقط؛ أما الخطوات الحسّاسة
            # (المغيّرة للحالة أو المرسلة للبيانات خارج الجهاز) فتبقى بانتظار
            # موافقة بشرية مستقلة عبر ``TaskCoordinator.approve_step``.
            if (
                decision is ApprovalDecision.APPROVED
                and step_requires_independent_approval(step)
            ):
                self.db.set_plan_step_state(
                    plan.plan_id,
                    plan.version,
                    step.id,
                    StepState.AWAITING_APPROVAL.value,
                    "خطوة حسّاسة تتطلب موافقة بشرية مستقلة قبل التنفيذ.",
                )
                continue
            self.db.set_plan_step_state(
                plan.plan_id,
                plan.version,
                step.id,
                state.value,
                reason,
            )
        return decision

    def revise(self, plan, steps, *, description=None, reason=""):
        """ينشئ إصداراً جديداً ويُبطل موافقة الإصدار السابق تلقائياً."""
        revised = plan.with_steps(steps, description=description)
        self._validate(revised)
        self.db.add_task_plan(
            revised.plan_id,
            revised.program_id,
            revised.scope_reference,
            revised.version,
            revised.fingerprint(),
            revised.content(),
            status=StepState.AWAITING_APPROVAL.value,
        )
        for step in revised.steps:
            self.db.set_plan_step_state(
                revised.plan_id,
                revised.version,
                step.id,
                StepState.AWAITING_APPROVAL.value,
                reason,
            )
        return revised

    def decision_of(self, plan):
        row = self.db.plan_decision(plan.plan_id, plan.version)
        return row["decision"] if row else None

    def is_approved(self, plan):
        if not plan.plan_id:
            return False
        stored = self.db.task_plan(plan.plan_id, plan.version)
        if stored is None or stored["fingerprint"] != plan.fingerprint():
            return False
        row = self.db.plan_decision(plan.plan_id, plan.version)
        if row is None or row["decision"] != ApprovalDecision.APPROVED.value:
            return False
        return row["fingerprint"] == plan.fingerprint()

    def assert_asset_allowed(self, plan, asset):
        integration_check = getattr(self.db, "integration_scope_blocked", None)
        if integration_check and integration_check(plan.program_id, asset):
            raise ApprovalRefused("external_scope_changed", plan.plan_id, plan.version)
        if not plan.scope_assets:
            return
        if not any(asset_matches(pattern, asset) for pattern in plan.scope_assets):
            raise ApprovalRefused("scope_expansion", plan.plan_id, plan.version)

    def guard(self, plan, *, asset=None):
        """بوابة تنفيذ: ترفض بلا موافقة صالحة، وترفض توسيع النطاق."""
        if not self.is_approved(plan):
            raise ApprovalRefused("not_approved", plan.plan_id, plan.version)
        if asset is not None:
            self.assert_asset_allowed(plan, asset)
        else:
            integration_check = getattr(self.db, "integration_scope_blocked", None)
            if integration_check and any(
                integration_check(plan.program_id, planned_asset)
                for planned_asset in plan.scope_assets
            ):
                raise ApprovalRefused(
                    "external_scope_changed", plan.plan_id, plan.version
                )

    def set_step_state(self, plan, step_id, state, note=""):
        try:
            state = StepState(state).value
        except (TypeError, ValueError) as error:
            raise PlanError("حالة الخطوة غير صالحة.") from error
        self.db.set_plan_step_state(plan.plan_id, plan.version, step_id, state, note)

    def step_states(self, plan):
        return self.db.plan_step_states(plan.plan_id, plan.version)

    def restore(self, plan_id, version=None):
        """يستعيد الخطة وإصدارها وقراراتها وحالات خطواتها من قاعدة البيانات."""
        stored = self.db.task_plan(plan_id, version=version)
        if stored is None:
            return None
        content = json.loads(stored["content_json"])
        plan = TaskPlan(
            program_id=content["program_id"],
            scope_reference=content["scope_reference"],
            description=content["description"],
            steps=tuple(PlanStep.from_dict(step) for step in content["steps"]),
            scope_assets=tuple(content.get("scope_assets", ())),
            plan_id=stored["plan_id"],
            version=stored["version"],
            requires_human_approval=bool(content.get("requires_human_approval", True)),
        )
        return {
            "plan": plan,
            "status": stored["status"],
            "decision": self.db.plan_decision(plan.plan_id, plan.version),
            "steps": self.db.plan_step_states(plan.plan_id, plan.version),
        }

    @staticmethod
    def _validate(plan):
        if not str(plan.program_id).strip():
            raise PlanError("معرّف البرنامج مطلوب.")
        if not str(plan.scope_reference).strip():
            raise PlanError("مرجع النطاق مطلوب.")
        if plan.requires_human_approval is not True:
            raise PlanError("لا يمكن للخطة تعطيل بوابة الموافقة.")
        if not plan.steps:
            raise PlanError("الخطة يجب أن تتضمن خطوة واحدة على الأقل.")
        seen = set()
        for step in plan.steps:
            if not isinstance(step, PlanStep):
                raise PlanError("خطوة الخطة غير صالحة.")
            if not step.id or not step.tool:
                raise PlanError("كل خطوة يجب أن تحمل معرّفاً وأداة.")
            if step.id in seen:
                raise PlanError("معرّف الخطوة مكرر.")
            seen.add(step.id)
            if step.expected_requests < 0:
                raise PlanError("عدد الطلبات لا يمكن أن يكون سالباً.")
        for pattern in plan.scope_assets:
            _normalize_host(pattern)
        if len(plan.fingerprint()) != _FINGERPRINT_LENGTH:
            raise PlanError("بصمة الخطة غير صالحة.")
