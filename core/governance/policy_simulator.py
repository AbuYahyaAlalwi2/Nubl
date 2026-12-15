"""محاكي تعارض السياسات — Policy Contradiction Simulator (المرحلة السابعة).

يتحقق محلياً من توافق النتيجة مع نسخة السياسة المخزنة للبرنامج.

المبادئ:
- يستخدم PolicyEngine الحالي للتحقق من النطاق (لا يُعيد بناء المنطق).
- يُظهر النص الحرفي ورقم السطر من نسخة السياسة المخزنة.
- إذا لم توجد نسخة سياسة: يُعيد needs_human_review.
- لا يُحوّل نتيجة غير واضحة إلى in_scope.
- هذا المحرك مساعد للمراجعة ولا يتجاوز نظام الموافقات.
- لا اتصال شبكي.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from core.agents.scope_guard import PolicyScopeGuard

# ------------------------------------------------------------------
# جدول CWE-to-keyword قابل للتعديل
# ------------------------------------------------------------------
# يربط CWE بكلمات مفتاحية تُشير إلى استثنائه في السياسة.
CWE_KEYWORDS: dict[str, list[str]] = {
    "CWE-79":  ["xss", "cross-site scripting", "برمجة عابرة للمواقع"],
    "CWE-89":  ["sql injection", "حقن sql", "sql"],
    "CWE-352": ["csrf", "cross-site request forgery"],
    "CWE-918": ["ssrf", "server-side request forgery"],
    "CWE-287": ["authentication bypass", "تجاوز المصادقة"],
    "CWE-285": ["idor", "insecure direct object", "وصول غير مصرح"],
    "CWE-200": ["information disclosure", "كشف معلومات"],
    "CWE-434": ["file upload", "رفع ملف"],
    "CWE-611": ["xxe", "xml external entity"],
    "CWE-601": ["open redirect", "إعادة توجيه"],
}

# عبارات تُشير إلى منع الاختبار أو المكافأة أو الأتمتة
_PROHIBITION_PATTERNS = (
    re.compile(r"\bno\s+reward\b", re.IGNORECASE),
    re.compile(r"\bout\s+of\s+scope\b", re.IGNORECASE),
    re.compile(r"\bnot\s+eligible\b", re.IGNORECASE),
    re.compile(r"\bexcluded\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+test\b", re.IGNORECASE),
    re.compile(r"\bno\s+testing\b", re.IGNORECASE),
    re.compile(r"\bautomated\s+scanning\b", re.IGNORECASE),
    re.compile(r"\bno\s+automated\b", re.IGNORECASE),
    re.compile(r"\bغير\s+مؤهل\b"),
    re.compile(r"\bغير\s+داخل\s+النطاق\b"),
    re.compile(r"\bمستبعد\b"),
    re.compile(r"\bلا\s+تختبر\b"),
)


# ------------------------------------------------------------------
# بنيات النتيجة
# ------------------------------------------------------------------

@dataclass
class PolicyClause:
    """بند سياسة واحد متطابق."""
    text: str          # النص الحرفي من نسخة السياسة
    line_number: int   # رقم السطر (1-indexed)
    clause_type: str   # scope_exclusion | vulnerability_exclusion | prohibition | general

    def to_dict(self) -> dict:
        return {
            "text": self.text,
            "line_number": self.line_number,
            "clause_type": self.clause_type,
        }


@dataclass
class PolicyVerdict:
    """نتيجة تحقق السياسة."""
    verdict: str       # in_scope | excluded | needs_human_review
    clauses: list[PolicyClause] = field(default_factory=list)
    reason: str = ""

    def to_dict(self) -> dict:
        return {
            "verdict": self.verdict,
            "clauses": [c.to_dict() for c in self.clauses],
            "reason": self.reason,
        }


# ------------------------------------------------------------------
# المحرك الرئيسي
# ------------------------------------------------------------------

class PolicySimulator:
    """يتحقق من توافق النتيجة مع السياسة المخزنة.

    الاستخدام::

        simulator = PolicySimulator(db)
        verdict = simulator.check(finding_id)
    """

    def __init__(self, db: Any, scope_guard: PolicyScopeGuard | None = None):
        self.db = db
        self.scope_guard = scope_guard or PolicyScopeGuard()

    # ------------------------------------------------------------------
    # الدالة الرئيسية
    # ------------------------------------------------------------------

    def check(self, finding_id: int) -> PolicyVerdict:
        """يتحقق من توافق النتيجة مع السياسة.

        :param finding_id: معرّف النتيجة (من جدول findings).
        :returns: PolicyVerdict.
        """
        # جلب النتيجة
        findings = [f for f in self.db.findings() if f["id"] == finding_id]
        if not findings:
            return PolicyVerdict(
                verdict="needs_human_review",
                reason="النتيجة {} غير موجودة.".format(finding_id),
            )
        finding = findings[0]
        program_id = finding.get("program_id")

        # جلب نسخة السياسة
        policies = self.db.policies(program_id)
        if not policies:
            return PolicyVerdict(
                verdict="needs_human_review",
                reason="لا توجد نسخة سياسة محفوظة للبرنامج — يتطلب مراجعة بشرية.",
            )

        policy_content = policies[0]["content"]  # الأحدث أولاً

        # تقسيم السياسة إلى أسطر
        policy_lines = policy_content.splitlines()

        clauses: list[PolicyClause] = []

        # 1. فحص النطاق عبر PolicyScopeGuard الحالي
        scope_reference = str(finding.get("scope_reference", "")).strip()
        if scope_reference:
            try:
                scope_result = self.scope_guard.check_url(
                    program_id, scope_reference, self.db
                )
                scope_status = scope_result.get("status", "")
                if scope_status == "out_of_scope":
                    # ابحث عن البنود المتطابقة في السياسة
                    asset_clauses = self._find_asset_clauses(
                        scope_reference, policy_lines
                    )
                    clauses.extend(asset_clauses)
                    return PolicyVerdict(
                        verdict="excluded",
                        clauses=sorted(clauses, key=lambda c: c.line_number),
                        reason="الأصل '{}' مسجّل خارج النطاق.".format(scope_reference[:128]),
                    )
            except Exception:
                pass

        # 2. فحص أنواع الثغرات المستثناة
        cwe = str(finding.get("cwe", "")).strip().upper()
        category = str(finding.get("category", "other")).lower()
        title = str(finding.get("title", "")).lower()
        description = str(finding.get("description", "")).lower()

        exclusion_clauses = self._find_vulnerability_exclusions(
            cwe, category, title, description, policy_lines
        )
        if exclusion_clauses:
            clauses.extend(exclusion_clauses)
            return PolicyVerdict(
                verdict="excluded",
                clauses=sorted(clauses, key=lambda c: c.line_number),
                reason="نوع الثغرة مستثنى في السياسة (CWE: {}).".format(cwe or "غير محدد"),
            )

        # 3. البحث عن عبارات المنع
        prohibition_clauses = self._find_prohibitions(policy_lines)
        if prohibition_clauses:
            clauses.extend(prohibition_clauses)
            return PolicyVerdict(
                verdict="needs_human_review",
                clauses=sorted(clauses, key=lambda c: c.line_number),
                reason="السياسة تحتوي على قيود تتطلب مراجعة بشرية.",
            )

        # 4. النتيجة داخل النطاق (لم يُكتشف استثناء)
        return PolicyVerdict(
            verdict="in_scope",
            clauses=[],
            reason="لم يُكتشف ما يستثني هذه النتيجة من النطاق.",
        )

    # ------------------------------------------------------------------
    # البحث عن البنود
    # ------------------------------------------------------------------

    def _find_asset_clauses(
        self,
        asset: str,
        lines: list[str],
    ) -> list[PolicyClause]:
        """يبحث عن أسطر السياسة التي تذكر الأصل."""
        result = []
        asset_lower = asset.lower()
        # استخرج المضيف من الرابط
        try:
            from urllib.parse import urlsplit
            parsed = urlsplit(asset)
            hostname = (parsed.hostname or asset_lower).lower()
        except Exception:
            hostname = asset_lower

        for idx, line in enumerate(lines, 1):
            line_lower = line.lower()
            if hostname in line_lower or asset_lower in line_lower:
                result.append(PolicyClause(
                    text=line.strip(),
                    line_number=idx,
                    clause_type="scope_exclusion",
                ))
        return result

    def _find_vulnerability_exclusions(
        self,
        cwe: str,
        category: str,
        title: str,
        description: str,
        lines: list[str],
    ) -> list[PolicyClause]:
        """يبحث عن أسطر تستثني نوع الثغرة."""
        result = []
        keywords_to_check: list[str] = []

        # كلمات مفتاحية من CWE
        if cwe in CWE_KEYWORDS:
            keywords_to_check.extend(CWE_KEYWORDS[cwe])

        # كلمات من الفئة والعنوان
        keywords_to_check.extend([category, title[:64], description[:128]])

        for idx, line in enumerate(lines, 1):
            line_lower = line.lower()
            # يجب أن يحتوي السطر على مؤشر استثناء
            if not any(
                pat.search(line)
                for pat in _PROHIBITION_PATTERNS
            ):
                continue
            # يجب أن يتطابق مع نوع الثغرة
            for keyword in keywords_to_check:
                if keyword and len(keyword) > 2 and keyword.lower() in line_lower:
                    result.append(PolicyClause(
                        text=line.strip(),
                        line_number=idx,
                        clause_type="vulnerability_exclusion",
                    ))
                    break

        return result

    def _find_prohibitions(self, lines: list[str]) -> list[PolicyClause]:
        """يبحث عن عبارات المنع العامة في السياسة."""
        result = []
        for idx, line in enumerate(lines, 1):
            if any(pat.search(line) for pat in _PROHIBITION_PATTERNS):
                result.append(PolicyClause(
                    text=line.strip(),
                    line_number=idx,
                    clause_type="prohibition",
                ))
        return result[:10]  # حد 10 بنود للتقرير

    # ------------------------------------------------------------------
    # التحقق من نتيجة pending_finding
    # ------------------------------------------------------------------

    def check_pending(self, pending_id: int) -> PolicyVerdict:
        """يتحقق من توافق نتيجة محجورة مع السياسة.

        يستخدم scope_reference وcategory من pending_finding.
        """
        pending_list = self.db.pending_findings()
        pending = next((p for p in pending_list if p["id"] == pending_id), None)
        if pending is None:
            return PolicyVerdict(
                verdict="needs_human_review",
                reason="النتيجة المحجورة {} غير موجودة.".format(pending_id),
            )

        program_id = pending.get("program_id")
        policies = self.db.policies(program_id)
        if not policies:
            return PolicyVerdict(
                verdict="needs_human_review",
                reason="لا توجد نسخة سياسة محفوظة — يتطلب مراجعة بشرية.",
            )

        policy_content = policies[0]["content"]
        policy_lines = policy_content.splitlines()
        clauses: list[PolicyClause] = []

        # فحص النطاق
        location = str(pending.get("location", "")).strip()
        if location:
            try:
                scope_result = self.scope_guard.check_url(program_id, location, self.db)
                if scope_result.get("status") == "out_of_scope":
                    asset_clauses = self._find_asset_clauses(location, policy_lines)
                    clauses.extend(asset_clauses)
                    return PolicyVerdict(
                        verdict="excluded",
                        clauses=sorted(clauses, key=lambda c: c.line_number),
                        reason="الموقع '{}' خارج النطاق.".format(location[:128]),
                    )
            except Exception:
                pass

        # فحص نوع الثغرة
        category = str(pending.get("category", "")).lower()
        title = str(pending.get("title", "")).lower()
        exclusions = self._find_vulnerability_exclusions(
            "", category, title, "", policy_lines
        )
        if exclusions:
            return PolicyVerdict(
                verdict="excluded",
                clauses=sorted(exclusions, key=lambda c: c.line_number),
                reason="نوع الثغرة مستثنى.",
            )

        prohibitions = self._find_prohibitions(policy_lines)
        if prohibitions:
            return PolicyVerdict(
                verdict="needs_human_review",
                clauses=sorted(prohibitions, key=lambda c: c.line_number),
                reason="قيود في السياسة تتطلب مراجعة.",
            )

        return PolicyVerdict(
            verdict="in_scope",
            clauses=[],
            reason="لم يُكتشف ما يستثني هذه النتيجة.",
        )
