"""كاشف التكرار قبل التصدير — Duplicate Pre-check."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any


def _normalize_asset(asset: str) -> str:
    """يُنظّف مرجع الأصل للمقارنة."""
    s = str(asset).lower().strip()
    # أزل المعاملات
    s = re.sub(r"\?.*$", "", s)
    # أزل المنافذ الافتراضية
    s = re.sub(r":(?:80|443)(?=/|$)", "", s)
    return s


def _normalize_steps(steps) -> list[str]:
    if not isinstance(steps, (list, tuple)):
        return []
    return sorted(str(s).strip().lower() for s in steps if str(s).strip())


def finding_fingerprint(finding: dict) -> str:
    """يحسب بصمة النتيجة للكشف عن التكرار.

    تعتمد على:
    - program_id
    - normalized_asset
    - cwe
    - rule_id
    - أسماء أنماط الأدلة مرتبة
    """
    canonical = {
        "program_id": str(finding.get("program_id", "")),
        "asset": _normalize_asset(str(finding.get("asset", finding.get("scope_reference", "")))),
        "cwe": str(finding.get("cwe", "")).upper().strip(),
        "rule_id": str(finding.get("rule_id", "")).lower().strip(),
        "evidence_patterns": sorted(
            str(p).lower().strip()
            for p in finding.get("evidence_patterns", [])
            if str(p).strip()
        ),
    }
    payload = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def check_duplicate(
    finding: dict,
    existing_findings: list[dict],
) -> dict:
    """يتحقق من تكرار النتيجة مقارنةً بالنتائج الموجودة.

    :returns: قاموس بـ:
        - is_duplicate: True إذا وُجد تطابق
        - match: النتيجة المطابقة (أو None)
        - warning: رسالة تحذير (فارغة إذا لم يكن تكراراً)

    **لا يمنع التصدير تلقائياً — يعرض تحذيراً فقط.**
    """
    fp = finding_fingerprint(finding)

    for existing in existing_findings:
        existing_fp = finding_fingerprint(existing)
        if fp == existing_fp:
            return {
                "is_duplicate": True,
                "fingerprint": fp,
                "match": {
                    "id": existing.get("id"),
                    "title": existing.get("title", ""),
                    "created_at": existing.get("created_at", ""),
                    "status": existing.get("status", ""),
                },
                "warning": (
                    "تحذير: نتيجة مشابهة موجودة بالفعل (ID: {}, بتاريخ: {}). "
                    "يُنصح بمراجعتها قبل التصدير.".format(
                        existing.get("id", "?"),
                        existing.get("created_at", "غير معروف"),
                    )
                ),
            }

    return {
        "is_duplicate": False,
        "fingerprint": fp,
        "match": None,
        "warning": "",
    }
