"""محرك تفسير الثقة — Confidence Engine (المرحلة الثانية).

يحسب درجة الثقة من الأسباب والأوزان المخزنة في قاعدة البيانات.
الدرجة مشتقة عند الطلب وليست قيمة ثابتة مخزنة.

المبادئ:
- لا يُنشئ نتيجة بلا أسباب.
- وكيل التحقق يُضيف أسبابه ولا يمسح الأسباب السابقة.
- تغيير وزن السبب يغيّر النتيجة عند إعادة الحساب.
- عند قبول الباحث أو رفضه، يُسجّل النظام الملاحظة والدرجة السابقة والوقت.
- generate_why يُنتج تفسيراً مبنياً على الأسباب المسجلة فقط.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# الأوزان الافتراضية — تُستخدم إذا لم تُوجد قاعدة بيانات أو جدول reason_weights
DEFAULT_WEIGHTS: dict[str, float] = {
    "rule_match":         0.40,
    "control_diff":       0.30,
    "entropy":            0.15,
    "provenance":         0.10,
    "policy_check":       0.05,
    "reviewer_note":      0.00,
    "verifier_confirmed": 0.20,
    "verifier_rejected": -0.50,
}

ALLOWED_TAXONOMIES = frozenset(DEFAULT_WEIGHTS.keys())

# الحد الأدنى للدرجة (0) والأقصى (1)
SCORE_MIN = 0.0
SCORE_MAX = 1.0


@dataclass
class ConfidenceReason:
    """سبب واحد يساهم في درجة الثقة."""
    taxonomy: str
    text: str
    weight: float | None = None  # None = استخدم وزن التصنيف الافتراضي

    def __post_init__(self):
        if self.taxonomy not in ALLOWED_TAXONOMIES:
            raise ValueError("taxonomy غير مدعوم: {}".format(self.taxonomy))
        if not isinstance(self.text, str) or not self.text.strip():
            raise ValueError("نص السبب مطلوب.")
        if self.weight is not None:
            if isinstance(self.weight, bool) or not isinstance(self.weight, (int, float)):
                raise ValueError("وزن السبب يجب أن يكون رقماً.")

    def effective_weight(self, weights: dict[str, float]) -> float:
        """يُعيد الوزن الفعلي: الوزن الصريح إن وُجد، وإلا وزن التصنيف."""
        if self.weight is not None:
            return float(self.weight)
        return weights.get(self.taxonomy, DEFAULT_WEIGHTS.get(self.taxonomy, 0.0))


@dataclass
class ReviewerDecision:
    """قرار الباحث على نتيجة محجورة."""
    decision: str            # "accepted" | "rejected"
    note: str
    previous_score: float
    decided_at: str          # UTC ISO8601

    def __post_init__(self):
        if self.decision not in {"accepted", "rejected"}:
            raise ValueError("قرار الباحث يجب أن يكون accepted أو rejected.")
        if not isinstance(self.note, str):
            raise ValueError("ملاحظة الباحث يجب أن تكون نصاً.")
        if not isinstance(self.previous_score, (int, float)):
            raise ValueError("الدرجة السابقة يجب أن تكون رقماً.")

    def to_dict(self) -> dict:
        return {
            "decision": self.decision,
            "note": self.note,
            "previous_score": self.previous_score,
            "decided_at": self.decided_at,
        }


class ConfidenceEngine:
    """محرك تفسير الثقة.

    الاستخدام الأساسي::

        engine = ConfidenceEngine(db)
        score = engine.score(pending_id)
        explanation = engine.generate_why(pending_id)
        engine.record_reviewer_decision(pending_id, "accepted", "confirmed manually")
    """

    def __init__(self, db: Any):
        """
        :param db: كائن Database من storage.py
        """
        self.db = db

    # ------------------------------------------------------------------
    # قراءة الأوزان
    # ------------------------------------------------------------------

    def _weights(self) -> dict[str, float]:
        """يُعيد الأوزان من قاعدة البيانات مع fallback للافتراضيات."""
        try:
            stored = self.db.reason_weights()
            if stored:
                # دمج الافتراضيات مع المخزنة (المخزنة تُقدَّم)
                merged = dict(DEFAULT_WEIGHTS)
                merged.update(stored)
                return merged
        except Exception:
            pass
        return dict(DEFAULT_WEIGHTS)

    # ------------------------------------------------------------------
    # قراءة الأسباب
    # ------------------------------------------------------------------

    def _reasons(self, pending_id: int) -> list[ConfidenceReason]:
        """يُحوّل سجلات الأسباب من قاعدة البيانات إلى كائنات ConfidenceReason."""
        rows = self.db.pending_finding_reasons(pending_id)
        result = []
        for row in rows:
            try:
                reason = ConfidenceReason(
                    taxonomy=row["taxonomy"],
                    text=row["text"],
                    weight=row.get("weight"),
                )
                result.append(reason)
            except ValueError:
                # سبب تالف في قاعدة البيانات — نتجاهله
                continue
        return result

    # ------------------------------------------------------------------
    # حساب الدرجة
    # ------------------------------------------------------------------

    def score(self, pending_id: int) -> float:
        """يحسب درجة الثقة من الأسباب المسجلة بين 0.0 و1.0.

        الدرجة مشتقة عند الطلب — أي تغيير في الأوزان يظهر فوراً.
        تُرفض النتيجة بلا أسباب (ترفع ValueError).
        """
        reasons = self._reasons(pending_id)
        return self.score_from_reasons(reasons)

    def score_from_reasons(
        self,
        reasons: list[ConfidenceReason],
        weights: dict[str, float] | None = None,
    ) -> float:
        """يحسب الدرجة من قائمة أسباب وأوزان.

        يرفض قائمة أسباب فارغة.
        """
        if not reasons:
            raise ValueError("لا يمكن حساب درجة الثقة بلا أسباب مسجلة.")
        if weights is None:
            weights = self._weights()
        total = 0.0
        for reason in reasons:
            total += reason.effective_weight(weights)
        # نُقيّد النتيجة بين 0 و1
        return max(SCORE_MIN, min(SCORE_MAX, total))

    def score_with_weights(
        self,
        pending_id: int,
        weights: dict[str, float],
    ) -> float:
        """يحسب الدرجة بأوزان مخصصة (للاختبار أو المعاينة)."""
        reasons = self._reasons(pending_id)
        return self.score_from_reasons(reasons, weights)

    # ------------------------------------------------------------------
    # التفسير
    # ------------------------------------------------------------------

    def generate_why(self, pending_id: int) -> str:
        """يُنتج تفسيراً من 2 إلى 4 جمل مبنياً على الأسباب المسجلة فقط.

        لا يخترع معلومات — يستخدم نصوص الأسباب وتصنيفاتها.
        يُرجع تفسيراً فارغاً إذا لم توجد أسباب.
        """
        reasons = self._reasons(pending_id)
        if not reasons:
            return ""

        weights = self._weights()
        score = self.score_from_reasons(reasons, weights)

        parts: list[str] = []

        # الجملة الأولى: ملخص الدرجة
        if score >= 0.7:
            level = "مرتفعة"
        elif score >= 0.4:
            level = "متوسطة"
        else:
            level = "منخفضة"
        parts.append(
            "درجة الثقة {level} ({score:.2f}) بناءً على {count} سبب مسجّل.".format(
                level=level, score=score, count=len(reasons)
            )
        )

        # الجملة الثانية: أعلى سبب تأثيراً
        sorted_reasons = sorted(
            reasons,
            key=lambda r: abs(r.effective_weight(weights)),
            reverse=True,
        )
        top = sorted_reasons[0]
        parts.append("أبرز سبب: {} — {}.".format(
            _taxonomy_label(top.taxonomy), top.text.rstrip(".")
        ))

        # الجملة الثالثة: أسباب التحقق إن وُجدت
        confirmed = [r for r in reasons if r.taxonomy == "verifier_confirmed"]
        rejected = [r for r in reasons if r.taxonomy == "verifier_rejected"]
        if confirmed:
            parts.append("وكيل التحقق أضاف {} تأكيد.".format(len(confirmed)))
        elif rejected:
            parts.append("وكيل التحقق أضاف {} رفض.".format(len(rejected)))

        # الجملة الرابعة: تحذير إذا كانت الدرجة منخفضة
        if score < 0.3:
            parts.append(
                "تحذير: الدرجة المنخفضة تعني أن هذه النتيجة تحتاج مراجعة بشرية إضافية."
            )

        return " ".join(parts[:4])

    # ------------------------------------------------------------------
    # قرار الباحث
    # ------------------------------------------------------------------

    def record_reviewer_decision(
        self,
        pending_id: int,
        decision: str,
        note: str = "",
    ) -> ReviewerDecision:
        """يُسجّل قرار الباحث (قبول أو رفض) مع الدرجة السابقة والوقت.

        يُضيف سبباً جديداً (verifier_confirmed أو verifier_rejected)
        دون مسح الأسباب السابقة.
        """
        if decision not in {"accepted", "rejected"}:
            raise ValueError("القرار يجب أن يكون accepted أو rejected.")

        # احسب الدرجة السابقة قبل إضافة سبب جديد
        try:
            previous_score = self.score(pending_id)
        except ValueError:
            previous_score = 0.0

        taxonomy = "verifier_confirmed" if decision == "accepted" else "verifier_rejected"
        reason_text = note.strip() if note.strip() else (
            "قبل الباحث النتيجة." if decision == "accepted" else "رفض الباحث النتيجة."
        )

        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": taxonomy, "text": reason_text}],
        )

        decided_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        return ReviewerDecision(
            decision=decision,
            note=reason_text,
            previous_score=previous_score,
            decided_at=decided_at,
        )

    # ------------------------------------------------------------------
    # التحقق من وجود أسباب قبل إنشاء النتيجة
    # ------------------------------------------------------------------

    @staticmethod
    def require_reasons(reasons: list[dict]) -> None:
        """يرفع ValueError إذا كانت قائمة الأسباب فارغة أو غير صالحة.

        يُستدعى من ScanImporter ووكلاء التحليل قبل استدعاء add_pending_finding.
        """
        if not reasons:
            raise ValueError("لا يمكن إنشاء نتيجة معلقة بلا أسباب ثقة.")
        for reason in reasons:
            if not isinstance(reason, dict):
                raise ValueError("كل سبب يجب أن يكون dict.")
            taxonomy = reason.get("taxonomy")
            if taxonomy not in ALLOWED_TAXONOMIES:
                raise ValueError("taxonomy غير مدعوم: {}".format(taxonomy))
            text = reason.get("text", "")
            if not isinstance(text, str) or not text.strip():
                raise ValueError("نص السبب مطلوب.")


# ------------------------------------------------------------------
# دوال مساعدة
# ------------------------------------------------------------------

def _taxonomy_label(taxonomy: str) -> str:
    """يُحوّل taxonomy إلى نص عربي قابل للقراءة."""
    labels = {
        "rule_match":         "تطابق قاعدة",
        "control_diff":       "فرق في الضوابط",
        "entropy":            "إنتروبيا",
        "provenance":         "مصدر الدليل",
        "policy_check":       "فحص السياسة",
        "reviewer_note":      "ملاحظة مراجع",
        "verifier_confirmed": "تأكيد وكيل التحقق",
        "verifier_rejected":  "رفض وكيل التحقق",
    }
    return labels.get(taxonomy, taxonomy)
