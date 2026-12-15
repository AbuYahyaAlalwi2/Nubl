"""كاشف انحراف الأصول — Asset Drift Fingerprint (المرحلة السادسة).

يكتشف تغيّر السلوك الأمني لنقاط النهاية بين لقطتَي أدلة.
كل تغيير مهم يُنتج pending_finding مع confidence_reasons.

**لا يُعتبر التغيير دليلاً قاطعاً على وجود ثغرة.**
النتائج المُنتجة candidate وتتطلب مراجعة بشرية.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

# ------------------------------------------------------------------
# الترويسات الأمنية المهمة
# ------------------------------------------------------------------
SECURITY_HEADERS = frozenset({
    "content-security-policy",
    "strict-transport-security",
    "x-frame-options",
    "x-content-type-options",
    "referrer-policy",
})

# تسميات مختصرة للتقرير
_HEADER_LABELS = {
    "content-security-policy": "CSP",
    "strict-transport-security": "HSTS",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
}

# ------------------------------------------------------------------
# أنماط Debug (ثابتة ومُسمّاة)
# ------------------------------------------------------------------
_DEBUG_PATTERNS = (
    re.compile(r"stack\s+trace", re.IGNORECASE),
    re.compile(r"traceback\s+\(most recent", re.IGNORECASE),
    re.compile(r"exception\s+in", re.IGNORECASE),
    re.compile(r"sqlstate\[", re.IGNORECASE),
    re.compile(r"you have an error in your sql syntax", re.IGNORECASE),
    re.compile(r"/debug/", re.IGNORECASE),
    re.compile(r"fatal error:", re.IGNORECASE),
    re.compile(r"unhandled exception", re.IGNORECASE),
    re.compile(r"at\s+[\w.$]+\s*\([\w.:/\\]+:\d+:\d+\)"),  # JS stack frame
)

# ------------------------------------------------------------------
# تصنيف حجم الاستجابة
# ------------------------------------------------------------------

def _size_bucket(size_bytes: int | None) -> str:
    if size_bytes is None:
        return "unknown"
    if size_bytes < 1024:
        return "<1KB"
    if size_bytes < 10 * 1024:
        return "1-10KB"
    if size_bytes < 100 * 1024:
        return "10-100KB"
    return ">100KB"


# ------------------------------------------------------------------
# تصنيف نوع المحتوى
# ------------------------------------------------------------------

def _content_type_family(content_type: str) -> str:
    ct = content_type.lower()
    if "json" in ct:
        return "json"
    if "html" in ct:
        return "html"
    if "xml" in ct:
        return "xml"
    if "text/" in ct:
        return "text"
    if any(x in ct for x in ("octet-stream", "binary", "image/", "audio/", "video/")):
        return "binary"
    return "other"


# ------------------------------------------------------------------
# تصنيف حالة المصادقة
# ------------------------------------------------------------------

def _auth_state(record: dict) -> str:
    status = str(record.get("status", "")).strip()
    # 401 أو 403 = auth_required
    if status in {"401", "403", 401, 403}:
        return "auth_required"
    # وجود WWW-Authenticate أو تحديات مصادقة
    headers = record.get("response_headers", record.get("headers", {}))
    if isinstance(headers, dict):
        for key in headers:
            if str(key).lower() in {"www-authenticate", "x-auth-required"}:
                return "auth_required"
    if status in {"200", "201", "204", 200, 201, 204}:
        return "public"
    return "unknown"


# ------------------------------------------------------------------
# كاشف أنماط Debug
# ------------------------------------------------------------------

def _has_debug_patterns(text: str) -> bool:
    for pattern in _DEBUG_PATTERNS:
        if pattern.search(text):
            return True
    return False


# ------------------------------------------------------------------
# بنية بصمة السلوك
# ------------------------------------------------------------------

@dataclass
class BehaviorFingerprint:
    endpoint_identity: str
    status_class: str
    security_headers_present: list[str]
    auth_state: str          # public | auth_required | unknown
    size_bucket: str         # <1KB | 1-10KB | 10-100KB | >100KB | unknown
    content_type_family: str # json | html | xml | text | binary | other
    debug_patterns_present: bool

    def to_dict(self) -> dict:
        return {
            "endpoint_identity": self.endpoint_identity,
            "status_class": self.status_class,
            "security_headers_present": self.security_headers_present,
            "auth_state": self.auth_state,
            "size_bucket": self.size_bucket,
            "content_type_family": self.content_type_family,
            "debug_patterns_present": self.debug_patterns_present,
        }


# ------------------------------------------------------------------
# بنية تغيير الأمان المكتشف
# ------------------------------------------------------------------

@dataclass
class SecurityDrift:
    endpoint_identity: str
    drift_type: str
    description: str
    before: Any
    after: Any
    confidence_reasons: list[dict] = field(default_factory=list)

    def to_pending_finding(self, program_id: int) -> dict:
        return {
            "program_id": program_id,
            "title": "تغيّر أمني مكتشف: {}".format(self.endpoint_identity[:128]),
            "description": self.description,
            "category": "security_drift",
            "location": self.endpoint_identity,
            "severity": "medium",
            "confidence_score": 0.4,
            "confidence": "low",
            "status": "pending",
            "reason": "تغيّر تلقائي مكتشف يتطلب مراجعة بشرية — ليس ثغرة مؤكدة.",
            "confidence_reasons": self.confidence_reasons,
            "is_candidate": True,
            "note": "لا يُعتبر هذا التغيير دليلاً قاطعاً على وجود ثغرة. يتطلب مراجعة بشرية مستقلة.",
        }


# ------------------------------------------------------------------
# بناء البصمة من سجل
# ------------------------------------------------------------------

def compute_fingerprint(record: dict) -> BehaviorFingerprint:
    """يحسب بصمة السلوك الأمني من سجل HAR أو scan_import."""
    from core.analysis.evidence_diff import endpoint_identity as _endpoint_identity

    identity = _endpoint_identity(record)
    status = str(record.get("status", "")).strip()
    status_class = status[:1] + "xx" if status else "?xx"

    # الترويسات الأمنية
    headers = record.get("response_headers", record.get("headers", {}))
    present_headers = []
    if isinstance(headers, dict):
        for header_name in SECURITY_HEADERS:
            if any(str(k).lower() == header_name for k in headers):
                present_headers.append(_HEADER_LABELS.get(header_name, header_name))
    elif isinstance(headers, list):
        header_names = {str(h.get("name", "")).lower() for h in headers if isinstance(h, dict)}
        for header_name in SECURITY_HEADERS:
            if header_name in header_names:
                present_headers.append(_HEADER_LABELS.get(header_name, header_name))

    # حالة المصادقة
    auth = _auth_state(record)

    # حجم الاستجابة
    size = record.get("response_size", record.get("bodySize", record.get("size")))
    if isinstance(size, str):
        try:
            size = int(size)
        except ValueError:
            size = None
    bucket = _size_bucket(size if isinstance(size, int) else None)

    # نوع المحتوى
    ct = ""
    if isinstance(headers, dict):
        for key, value in headers.items():
            if str(key).lower() == "content-type":
                ct = str(value).split(";")[0].strip()
                break
    elif isinstance(headers, list):
        for h in headers:
            if isinstance(h, dict) and str(h.get("name", "")).lower() == "content-type":
                ct = str(h.get("value", "")).split(";")[0].strip()
                break
    ct_family = _content_type_family(ct)

    # أنماط Debug
    body = str(record.get("body", record.get("response_body", record.get("content", ""))))
    debug = _has_debug_patterns(body)

    return BehaviorFingerprint(
        endpoint_identity=identity,
        status_class=status_class,
        security_headers_present=sorted(present_headers),
        auth_state=auth,
        size_bucket=bucket,
        content_type_family=ct_family,
        debug_patterns_present=debug,
    )


# ------------------------------------------------------------------
# المحرك الرئيسي
# ------------------------------------------------------------------

class AssetDriftDetector:
    """يكتشف انحراف السلوك الأمني بين لقطتَي أدلة."""

    def detect(
        self,
        fingerprints_a: list[BehaviorFingerprint],
        fingerprints_b: list[BehaviorFingerprint],
    ) -> list[SecurityDrift]:
        """يُقارن قائمتَي بصمات ويُنتج قائمة انحرافات أمنية.

        :param fingerprints_a: بصمات اللقطة الأقدم (الأساس)
        :param fingerprints_b: بصمات اللقطة الأحدث
        :returns: قائمة SecurityDrift — كل عنصر انحراف مهم.
        """
        index_a = {fp.endpoint_identity: fp for fp in fingerprints_a}
        index_b = {fp.endpoint_identity: fp for fp in fingerprints_b}

        drifts: list[SecurityDrift] = []

        for identity, fp_b in index_b.items():
            fp_a = index_a.get(identity)
            if fp_a is None:
                continue  # نقطة نهاية جديدة — تُكتشف بـ EvidenceDiff

            # 1. تحول من auth_required إلى public
            if fp_a.auth_state == "auth_required" and fp_b.auth_state == "public":
                drifts.append(SecurityDrift(
                    endpoint_identity=identity,
                    drift_type="auth_removed",
                    description=(
                        "نقطة النهاية كانت تتطلب مصادقة وأصبحت عامة: {}"
                    ).format(identity),
                    before="auth_required",
                    after="public",
                    confidence_reasons=[{
                        "taxonomy": "control_diff",
                        "text": "تحولت نقطة النهاية {} من auth_required إلى public.".format(
                            identity[:128]
                        ),
                        "weight": 0.30,
                    }],
                ))

            # 2. اختفاء ترويسة أمنية مهمة
            removed_headers = set(fp_a.security_headers_present) - set(fp_b.security_headers_present)
            if removed_headers:
                drifts.append(SecurityDrift(
                    endpoint_identity=identity,
                    drift_type="security_header_removed",
                    description=(
                        "ترويسات أمنية اختفت من {}: {}".format(
                            identity, ", ".join(sorted(removed_headers))
                        )
                    ),
                    before=sorted(fp_a.security_headers_present),
                    after=sorted(fp_b.security_headers_present),
                    confidence_reasons=[{
                        "taxonomy": "control_diff",
                        "text": "الترويسات {} اختفت من {}.".format(
                            ", ".join(sorted(removed_headers)), identity[:128]
                        ),
                        "weight": 0.30,
                    }],
                ))

            # 3. تحول Content-Type من JSON إلى HTML
            if fp_a.content_type_family == "json" and fp_b.content_type_family == "html":
                drifts.append(SecurityDrift(
                    endpoint_identity=identity,
                    drift_type="content_type_changed",
                    description=(
                        "نوع محتوى نقطة النهاية {} تحوّل من JSON إلى HTML."
                    ).format(identity),
                    before="json",
                    after="html",
                    confidence_reasons=[{
                        "taxonomy": "control_diff",
                        "text": "Content-Type لـ {} تحوّل من json إلى html.".format(
                            identity[:128]
                        ),
                        "weight": 0.20,
                    }],
                ))

            # 4. ارتفاع فئة الحجم
            _size_order = {"<1KB": 0, "1-10KB": 1, "10-100KB": 2, ">100KB": 3, "unknown": -1}
            order_a = _size_order.get(fp_a.size_bucket, -1)
            order_b = _size_order.get(fp_b.size_bucket, -1)
            if order_a >= 0 and order_b >= 0 and order_b > order_a:
                drifts.append(SecurityDrift(
                    endpoint_identity=identity,
                    drift_type="response_size_increased",
                    description=(
                        "حجم استجابة {} ارتفع من {} إلى {}.".format(
                            identity, fp_a.size_bucket, fp_b.size_bucket
                        )
                    ),
                    before=fp_a.size_bucket,
                    after=fp_b.size_bucket,
                    confidence_reasons=[{
                        "taxonomy": "entropy",
                        "text": "حجم الاستجابة لـ {} ارتفع من {} إلى {}.".format(
                            identity[:128], fp_a.size_bucket, fp_b.size_bucket
                        ),
                        "weight": 0.15,
                    }],
                ))

            # 5. ظهور نمط Debug جديد
            if not fp_a.debug_patterns_present and fp_b.debug_patterns_present:
                drifts.append(SecurityDrift(
                    endpoint_identity=identity,
                    drift_type="debug_pattern_appeared",
                    description=(
                        "ظهر نمط Debug في استجابة {}.".format(identity)
                    ),
                    before=False,
                    after=True,
                    confidence_reasons=[{
                        "taxonomy": "rule_match",
                        "text": "نمط Debug اكتُشف في استجابة {} لم يكن موجوداً سابقاً.".format(
                            identity[:128]
                        ),
                        "weight": 0.40,
                    }],
                ))

        return drifts

    def compute_fingerprints(self, records: list[dict]) -> list[BehaviorFingerprint]:
        """يحسب بصمات من قائمة سجلات."""
        from core.analysis.evidence_diff import _is_valid_observation
        result = []
        seen = set()
        for record in records:
            if not _is_valid_observation(record):
                continue
            fp = compute_fingerprint(record)
            if fp.endpoint_identity not in seen:
                seen.add(fp.endpoint_identity)
                result.append(fp)
        return result

    def save_fingerprints(
        self,
        db: Any,
        snapshot_id: int,
        program_id: int,
        fingerprints: list[BehaviorFingerprint],
    ) -> list[int]:
        """يحفظ البصمات في قاعدة البيانات."""
        ids = []
        for fp in fingerprints:
            fp_id = db.add_behavior_fingerprint(
                snapshot_id=snapshot_id,
                program_id=program_id,
                endpoint_identity=fp.endpoint_identity,
                status_class=fp.status_class,
                security_headers_present=fp.security_headers_present,
                auth_state=fp.auth_state,
                size_bucket=fp.size_bucket,
                content_type_family=fp.content_type_family,
                debug_patterns_present=fp.debug_patterns_present,
            )
            ids.append(fp_id)
        return ids
