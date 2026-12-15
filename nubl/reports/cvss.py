"""حساب CVSS 3.1 Base Score — بدون اعتماد خارجي.

المصدر: CVSS v3.1 Specification Document
https://www.first.org/cvss/v3.1/specification-document
(نسخة مرجعية محلية — لا اتصال شبكي)

المتجهات المدعومة:
AV: N/A/L/P
AC: L/H
PR: N/L/H
UI: N/R
S: U/C
C/I/A: N/L/H
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# ------------------------------------------------------------------
# جداول القيم الرقمية (من مواصفة CVSS 3.1)
# ------------------------------------------------------------------

_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}   # Scope Unchanged
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}   # Scope Changed
_UI = {"N": 0.85, "R": 0.62}
_S_CHANGED = {"U": False, "C": True}
_CIA = {"N": 0.00, "L": 0.22, "H": 0.56}

_SEVERITY_THRESHOLDS = [
    (9.0, "Critical"),
    (7.0, "High"),
    (4.0, "Medium"),
    (0.1, "Low"),
    (0.0, "None"),
]

_VECTOR_PREFIX = "CVSS:3.1/"


@dataclass
class CVSSResult:
    base_score: float
    severity: str
    vector_string: str
    av: str
    ac: str
    pr: str
    ui: str
    s: str
    c: str
    i: str
    a: str


class CVSSError(ValueError):
    pass


def _validate_metric(name: str, value: str, allowed: dict) -> str:
    v = str(value).upper().strip()
    if v not in allowed:
        raise CVSSError(
            "قيمة {} غير صالحة: '{}'. المقبولة: {}".format(
                name, value, list(allowed.keys())
            )
        )
    return v


def _severity(score: float) -> str:
    for threshold, label in _SEVERITY_THRESHOLDS:
        if score >= threshold:
            return label
    return "None"


def calculate(
    av: str, ac: str, pr: str, ui: str, s: str,
    c: str, i: str, a: str,
) -> CVSSResult:
    """يحسب CVSS 3.1 Base Score.

    :param av: Attack Vector (N/A/L/P)
    :param ac: Attack Complexity (L/H)
    :param pr: Privileges Required (N/L/H)
    :param ui: User Interaction (N/R)
    :param s:  Scope (U/C)
    :param c:  Confidentiality Impact (N/L/H)
    :param i:  Integrity Impact (N/L/H)
    :param a:  Availability Impact (N/L/H)
    :returns: CVSSResult مع الدرجة والشدة والمتجه.
    """
    av = _validate_metric("AV", av, _AV)
    ac = _validate_metric("AC", ac, _AC)
    pr_v = str(pr).upper().strip()
    if pr_v not in _PR_U:
        raise CVSSError("قيمة PR غير صالحة: '{}'.".format(pr))
    pr = pr_v
    ui = _validate_metric("UI", ui, _UI)
    s = _validate_metric("S", s, _S_CHANGED)
    c = _validate_metric("C", c, _CIA)
    i = _validate_metric("I", i, _CIA)
    a = _validate_metric("A", a, _CIA)

    scope_changed = _S_CHANGED[s]
    pr_table = _PR_C if scope_changed else _PR_U

    iss = 1 - (1 - _CIA[c]) * (1 - _CIA[i]) * (1 - _CIA[a])
    if iss == 0.0:
        iss_scoped = 0.0
    elif scope_changed:
        iss_scoped = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    else:
        iss_scoped = 6.42 * iss

    exploitability = 8.22 * _AV[av] * _AC[ac] * pr_table[pr] * _UI[ui]

    if iss_scoped <= 0:
        base_score = 0.0
    elif scope_changed:
        base_score = min(1.08 * (iss_scoped + exploitability), 10.0)
    else:
        base_score = min(iss_scoped + exploitability, 10.0)

    # تقريب إلى أعلى رقم عشري (ceiling × 10 / 10)
    import math
    base_score = math.ceil(base_score * 10) / 10

    vector = "{}AV:{}/AC:{}/PR:{}/UI:{}/S:{}/C:{}/I:{}/A:{}".format(
        _VECTOR_PREFIX, av, ac, pr, ui, s, c, i, a
    )

    return CVSSResult(
        base_score=base_score,
        severity=_severity(base_score),
        vector_string=vector,
        av=av, ac=ac, pr=pr, ui=ui, s=s, c=c, i=i, a=a,
    )


def parse_vector(vector_string: str) -> CVSSResult:
    """يُحلّل متجه CVSS 3.1 ويُعيد CVSSResult."""
    s = vector_string.strip()
    if not s.startswith(_VECTOR_PREFIX):
        raise CVSSError("المتجه يجب أن يبدأ بـ CVSS:3.1/")
    s = s[len(_VECTOR_PREFIX):]
    parts = {}
    for token in s.split("/"):
        if ":" not in token:
            raise CVSSError("رمز متجه غير صالح: '{}'".format(token))
        key, _, value = token.partition(":")
        parts[key.upper()] = value.upper()
    required = {"AV", "AC", "PR", "UI", "S", "C", "I", "A"}
    missing = required - set(parts.keys())
    if missing:
        raise CVSSError("متجه CVSS ناقص — مفقود: {}".format(missing))
    return calculate(
        parts["AV"], parts["AC"], parts["PR"], parts["UI"],
        parts["S"], parts["C"], parts["I"], parts["A"],
    )


# ------------------------------------------------------------------
# الاقتراح من النتيجة
# ------------------------------------------------------------------

_CATEGORY_SUGGESTIONS = {
    "authentication": {
        "av": "N", "ac": "L", "pr": "N", "ui": "N",
        "s": "C", "c": "H", "i": "H", "a": "N",
    },
    "access_control": {
        "av": "N", "ac": "L", "pr": "L", "ui": "N",
        "s": "U", "c": "H", "i": "H", "a": "N",
    },
    "data_exposure": {
        "av": "N", "ac": "L", "pr": "N", "ui": "N",
        "s": "U", "c": "H", "i": "N", "a": "N",
    },
    "configuration": {
        "av": "N", "ac": "L", "pr": "N", "ui": "N",
        "s": "U", "c": "L", "i": "N", "a": "N",
    },
    "api": {
        "av": "N", "ac": "L", "pr": "L", "ui": "N",
        "s": "U", "c": "L", "i": "L", "a": "N",
    },
    "other": {
        "av": "N", "ac": "H", "pr": "N", "ui": "R",
        "s": "U", "c": "L", "i": "N", "a": "N",
    },
}


def suggest_from_finding(finding: dict) -> dict:
    """يقترح قيم CVSS بناءً على النتيجة وفئتها.

    **كل اقتراح موسوم بأنه اقتراح ويتطلب تأكيداً بشرياً.**
    لا تعرض الاقتراح باعتباره تقييماً مؤكداً.
    """
    category = str(finding.get("category", "other")).lower()
    severity = str(finding.get("severity", "unknown")).lower()

    base = dict(_CATEGORY_SUGGESTIONS.get(category, _CATEGORY_SUGGESTIONS["other"]))

    # تعديل بناءً على شدة النتيجة المسجّلة
    if severity == "critical":
        base.update({"c": "H", "i": "H", "a": "H", "pr": "N"})
    elif severity == "high":
        base.update({"c": "H", "i": "H", "a": "N"})
    elif severity in {"low", "info"}:
        base.update({"c": "L", "i": "N", "a": "N", "ac": "H"})

    try:
        result = calculate(**base)
        suggested_score = result.base_score
        suggested_severity = result.severity
        suggested_vector = result.vector_string
    except CVSSError:
        suggested_score = 0.0
        suggested_severity = "Unknown"
        suggested_vector = ""

    return {
        "is_suggestion": True,
        "requires_human_confirmation": True,
        "note": "هذا اقتراح تلقائي غير مؤكد. يجب مراجعة القيم وتعديلها بناءً على التحقيق الفعلي.",
        "suggested_metrics": base,
        "suggested_score": suggested_score,
        "suggested_severity": suggested_severity,
        "suggested_vector": suggested_vector,
        "finding_category": category,
        "finding_severity": severity,
    }
