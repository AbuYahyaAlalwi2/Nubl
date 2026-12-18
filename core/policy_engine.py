"""محرّك السياسات المركزي في نُبل (م7).

مرجع نهائي مستقل تماماً عن قرار النموذج اللغوي: يحدّد ما يُنفَّذ تلقائياً وما
يتطّلب موافقة بشرية، وحدود الطلبات والوقت وإعادة المحاولة، وصلاحيات كل أداة.
السياسة قابلة للتعديل من الواجهة وتُخزَّن في ``app_settings`` بصيغة JSON، مع
سجل تدقيق لكل تغيير.

قيود إلزامية لا يمكن لأي إعداد تجاوزها:
- العمليات الحسّاسة (مغيّرة للحالة أو المرسلة للبيانات خارج الجهاز) تتطلب
  موافقة بشرية مستقلة دائماً، إلا أداة واحدة مفوَّضة مسبقاً صراحةً من المستخدم
  (``PRE_DELEGATED_TOOLS`` مثل الرفع الخاص إلى Hugging Face بعد التنقية).
- العمليات المحظورة (``FORBIDDEN_TOOLS``) لا تُنفَّذ تلقائياً أبداً.
- مستوى الخطر الحرج يبقى دائماً بموافقة صريحة.
"""

import copy
import json

#: مفتاح تخزين السياسة في جدول app_settings.
POLICY_KEY = "nubl.automation_policy.v1"

#: أوضاع الأتمتة المدعومة.
AUTOMATION_MODES = ("auto_within_delegation", "semi_auto", "manual")
DEFAULT_MODE = "semi_auto"
AUTO_APPROVAL_TECHNIQUE = "local_review"
AUTO_APPROVAL_TOOLS = frozenset(
    {
        "list_saved_assets",
        "analyze_saved_policy",
        "analyze_policy_contradictions",
        "draft_finding_chains",
        "draft_local_report",
    }
)

#: مستويات الخطر.
RISK_LEVELS = ("low", "medium", "high", "critical")

#: أنواع الأثر.
READ_ONLY = "read_only"
STATE_CHANGING = "state_changing"

#: قيم تجاوز الأداة.
TOOL_OVERRIDE_VALUES = ("auto", "approval", "forbidden")

#: عمليات محظورة دائماً: لا تُنفَّذ تلقائياً ولا بموافقة (تخريبية/غير قابلة للتراجع).
FORBIDDEN_TOOLS = frozenset(
    {
        "delete_data",
        "drop_table",
        "disable_service",
        "privilege_escalation",
        "bypass_authentication",
    }
)

#: أدوات مفوَّض بها مسبقاً صراحةً من المستخدم: تُنفَّذ تلقائياً حتى لو أرسلت
#: بيانات خارج الجهاز، ضمن ضوابطها الخاصة (مستودع خاص + تنقية إلزامية).
PRE_DELEGATED_TOOLS = frozenset({"hf_publish_dataset"})

#: مفاتيح الموافقة القائمة على مستوى الخطر.
RISK_APPROVAL_KEYS = {
    "low": "low_risk",
    "medium": "medium_risk",
    "high": "high_risk",
    "critical": "critical_risk",
}


class PolicyError(ValueError):
    """خطأ في تعريف السياسة أو تحديثها."""


def default_policy():
    """السياسة الافتراضية: اعتماد كل خطة بشرياً ومراجعة الخطوات الحسّاسة."""
    return {
        "schema_version": 1,
        "automation_mode": DEFAULT_MODE,
        "require_approval": {
            "low_risk": False,
            "medium_risk": False,
            "high_risk": True,
            "critical_risk": True,
        },
        "limits": {
            "max_requests_per_task": 200,
            "max_seconds_per_task": 600,
            "max_retries": 3,
        },
        "tool_overrides": {},
    }


def _decision(
    *,
    auto,
    requires_approval,
    forbidden=False,
    reason="",
    mode=DEFAULT_MODE,
    request=None,
):
    return {
        "auto": bool(auto),
        "requires_approval": bool(requires_approval),
        "forbidden": bool(forbidden),
        "reason": reason,
        "mode": mode,
        "request": dict(request or {}),
    }


def _deep_merge(base, patch):
    result = copy.deepcopy(base)
    for key, value in (patch or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


class PolicyEngine:
    """يقرأ ويعدّل سياسة الأتمتة، ويصدر قراراً قابلاً للتدقيق لكل عملية."""

    VERSION = "1.0"

    def __init__(self, db):
        self.db = db

    # ------------------------------------------------------------- القراءة
    def load(self):
        """يحمل السياسة الفعّالة = الافتراضية مدموجةً بالمخزّنة والمُتحقَّق منها."""
        stored = self.db.get_setting(POLICY_KEY)
        policy = default_policy()
        if stored:
            try:
                patch = json.loads(stored)
            except (TypeError, ValueError) as error:
                raise PolicyError("السياسة المخزّنة غير صالحة.") from error
            if not isinstance(patch, dict):
                raise PolicyError("السياسة المخزّنة غير صالحة.")
            policy = _deep_merge(policy, patch)
        self.validate(policy)
        return policy

    def current(self):
        return self.load()

    # ----------------------------------------------------------- التعديل
    def update(self, patch, *, actor="user", reason=""):
        """يدمج التعديل، يتحقق من صلاحيته، يحفظه، ويسجّله في التدقيق."""
        if not isinstance(patch, dict):
            raise PolicyError("التعديل يجب أن يكون كائناً.")
        merged = _deep_merge(self.load(), patch)
        if "tool_overrides" in patch:
            # تجاوزات الأدوات خريطة كاملة تُستبدل، لتمكين حذف تجاوز بعرضها كاملة.
            overrides = patch["tool_overrides"]
            merged["tool_overrides"] = (
                copy.deepcopy(overrides) if isinstance(overrides, dict) else overrides
            )
        self.validate(merged)
        self.db.set_setting(POLICY_KEY, json.dumps(merged, ensure_ascii=False, sort_keys=True))
        self.db.record_audit(
            "policy_update",
            "app_setting",
            POLICY_KEY,
            json.dumps(
                {"actor": actor, "reason": reason, "patch": patch, "policy": merged},
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return merged

    def reset(self, *, actor="user", reason=""):
        """يعيد السياسة إلى الافتراضي ويسجّل ذلك في التدقيق."""
        policy = default_policy()
        self.db.set_setting(POLICY_KEY, json.dumps(policy, ensure_ascii=False, sort_keys=True))
        self.db.record_audit(
            "policy_reset",
            "app_setting",
            POLICY_KEY,
            json.dumps({"actor": actor, "reason": reason}, ensure_ascii=False),
        )
        return policy

    def can_auto_approve_plan(self, plan):
        """Only auto-approve offline, read-only local reviews with no requests."""
        if self.load()["automation_mode"] != "auto_within_delegation":
            return False
        steps = getattr(plan, "steps", ())
        if not steps:
            return False
        for step in steps:
            expected_requests = getattr(step, "expected_requests", 0)
            if (
                getattr(step, "technique_class", "") != AUTO_APPROVAL_TECHNIQUE
                or getattr(step, "tool", "") not in AUTO_APPROVAL_TOOLS
                or isinstance(expected_requests, bool)
                or not isinstance(expected_requests, int)
                or expected_requests != 0
                or getattr(getattr(step, "impact", None), "value", None)
                != READ_ONLY
                or bool(getattr(step, "sends_data_externally", False))
            ):
                return False
            decision = self.evaluate_step(step)
            if decision["forbidden"] or decision["requires_approval"]:
                return False
        return True

    def history(self, limit=50):
        """يعيد إدخالات التدقيق المتعلقة بالسياسة (الأحدث أولاً)."""
        entries = []
        for row in self.db.audit_entries(limit=max(int(limit) * 4, 200)):
            action = row.get("action")
            if action in ("policy_update", "policy_reset"):
                entries.append(row)
                if len(entries) >= limit:
                    break
        return entries

    # ------------------------------------------------------------ التحقق
    @staticmethod
    def validate(policy):
        if not isinstance(policy, dict):
            raise PolicyError("السياسة يجب أن تكون كائناً.")
        mode = policy.get("automation_mode")
        if mode not in AUTOMATION_MODES:
            raise PolicyError("وضع الأتمتة غير مدعوم.")
        approvals = policy.get("require_approval")
        if not isinstance(approvals, dict):
            raise PolicyError("قسم الموافقات غير صالح.")
        for key, value in approvals.items():
            if key not in RISK_APPROVAL_KEYS.values():
                raise PolicyError("مفتاح موافقة غير معروف: {}".format(key))
            if not isinstance(value, bool):
                raise PolicyError("قيم الموافقات يجب أن تكون منطقية.")
        # خطر حرج: موافقة إلزامية لا يمكن تعطيلها.
        if approvals.get("critical_risk") is False:
            raise PolicyError("لا يمكن تعطيل الموافقة على الخطر الحرج.")
        limits = policy.get("limits")
        if not isinstance(limits, dict):
            raise PolicyError("قسم الحدود غير صالح.")
        for key in ("max_requests_per_task", "max_seconds_per_task", "max_retries"):
            value = limits.get(key)
            if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
                raise PolicyError("قيمة الحد {} غير صالحة.".format(key))
        overrides = policy.get("tool_overrides")
        if not isinstance(overrides, dict):
            raise PolicyError("تجاوزات الأدوات غير صالحة.")
        for tool, value in overrides.items():
            if not str(tool).strip():
                raise PolicyError("اسم أداة في التجاوزات غير صالح.")
            if value not in TOOL_OVERRIDE_VALUES:
                raise PolicyError("قيمة تجاوز غير صالحة للأداة {}.".format(tool))
        return True

    # ------------------------------------------------------------ القرار
    def evaluate(self, request):
        """يصدر قراراً مستقلاً عن النموذج لعملية واحدة قابلة للتدقيق."""
        if not isinstance(request, dict):
            raise PolicyError("وصف العملية غير صالح.")
        policy = self.load()
        mode = policy["automation_mode"]
        tool = str(request.get("tool", "") or "")
        risk = str(request.get("risk", "low") or "low")
        impact = str(request.get("impact", READ_ONLY) or READ_ONLY)
        external = bool(request.get("sends_data_externally", False))
        technique_class = str(request.get("technique_class", "") or "")
        expected_requests = request.get("expected_requests", 0)
        overrides = policy["tool_overrides"]

        # 1) المحظور دائماً: لا تنفيذ تلقائي ولا موافقة.
        if tool in FORBIDDEN_TOOLS or overrides.get(tool) == "forbidden":
            return _decision(
                auto=False,
                requires_approval=True,
                forbidden=True,
                reason="العملية محظورة (تخريبية أو غير قابلة للتراجع).",
                mode=mode,
                request=request,
            )

        # 2) الحسّاس: موافقة مستقلة إلزامية إلا أداة مفوَّضة مسبقاً صراحةً.
        sensitive = impact == STATE_CHANGING or external
        if sensitive and tool not in PRE_DELEGATED_TOOLS:
            return _decision(
                auto=False,
                requires_approval=True,
                reason="عملية حسّاسة تتطلب موافقة بشرية مستقلة.",
                mode=mode,
                request=request,
            )

        # 3) الخطر الحرج: موافقة صريحة إلزامية.
        if risk == "critical":
            return _decision(
                auto=False,
                requires_approval=True,
                reason="مستوى الخطر الحرج يتطلب موافقة صريحة.",
                mode=mode,
                request=request,
            )

        # Active, unknown, and externally interacting techniques never auto-run.
        if technique_class not in {"passive", AUTO_APPROVAL_TECHNIQUE}:
            return _decision(
                auto=False,
                requires_approval=True,
                reason="نوع التقنية يتطلب موافقة بشرية مستقلة.",
                mode=mode,
                request=request,
            )

        if mode == "auto_within_delegation" and (
            technique_class != AUTO_APPROVAL_TECHNIQUE
            or tool not in AUTO_APPROVAL_TOOLS
            or isinstance(expected_requests, bool)
            or not isinstance(expected_requests, int)
            or expected_requests != 0
        ):
            return _decision(
                auto=False,
                requires_approval=True,
                reason="الموافقة التلقائية تقتصر على المراجعات المحلية بلا شبكة.",
                mode=mode,
                request=request,
            )

        # Manual mode requires approval for every individual operation.
        if mode == "manual":
            return _decision(
                auto=False,
                requires_approval=True,
                reason="وضع الإذن لكل عملية يتطلب موافقة بشرية.",
                mode=mode,
                request=request,
            )

        # 4) الموافقة القائمة على مستوى الخطر.
        risk_key = RISK_APPROVAL_KEYS.get(risk)
        if risk_key and policy["require_approval"].get(risk_key):
            return _decision(
                auto=False,
                requires_approval=True,
                reason="سياسة مستوى الخطر تتطلب موافقة.",
                mode=mode,
                request=request,
            )

        # 5) تجاوز الأداة الصريح.
        override = overrides.get(tool)
        if override == "approval":
            return _decision(
                auto=False,
                requires_approval=True,
                reason="سياسة الأداة تتطلب موافقة صريحة.",
                mode=mode,
                request=request,
            )
        if override == "auto":
            return _decision(
                auto=True,
                requires_approval=False,
                reason="تجاوز الأداة يسمح بالتنفيذ التلقائي.",
                mode=mode,
                request=request,
            )

        # 6) تنفيذ تلقائي فقط بعد اجتياز جميع قيود الموافقة.
        return _decision(
            auto=True,
            requires_approval=False,
            reason="عملية مسموح بها ضمن التفويض الحالي.",
            mode=mode,
            request=request,
        )

    def evaluate_step(self, step):
        """قرار لعملية مبنية على ``PlanStep`` (يقرأ الوصف من الخطوة)."""
        return self.evaluate(
            {
                "tool": step.tool,
                "technique_class": getattr(step, "technique_class", ""),
                "risk": getattr(step.risk, "value", str(step.risk)),
                "impact": getattr(step.impact, "value", str(step.impact)),
                "sends_data_externally": bool(
                    getattr(step, "sends_data_externally", False)
                ),
                "expected_requests": getattr(step, "expected_requests", 0),
                "rollback": getattr(step, "rollback", ""),
            }
        )
