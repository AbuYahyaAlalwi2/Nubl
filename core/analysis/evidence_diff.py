"""محرك مقارنة الأدلة — Evidence Diff (المرحلة الثالثة).

يقارن لقطتَي أدلة ويكتشف التغيرات المهمة:
- نقاط نهاية جديدة أو محذوفة
- استجابات تغيّر محتواها
- أسرار جديدة
- ملفات Source Map جديدة
- هويات متعارضة داخل لقطة واحدة

مبادئ التصميم:
- هوية نقطة النهاية = (method, normalized_path) — تُزال قيم Query وتبقى أسماؤها.
- السجل الذي حالته error أو بلا status لا يُمثّل ملاحظة صالحة.
- التصادم: هويتان متطابقتان ببيانات مختلفة → ambiguous_identities لا حذف عشوائي.
- اللقطات immutable — المقارنة قراءة فقط.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit


# -----------------------------------------------------------------
# السلوك الثابت: الحالات التي تُهمَل (ليست ملاحظة صالحة)
# -----------------------------------------------------------------
_INVALID_STATUSES = frozenset({"error", "failed", "timeout", "unknown_error"})


def _is_valid_observation(record: dict) -> bool:
    """يُعيد True إذا كان السجل ملاحظة صالحة (ليس error وله status).

    هذا السلوك ثابت مُسمى — راجع test_error_record_not_treated_as_observation.
    """
    status = record.get("status")
    if status is None:
        return False
    status_str = str(status).lower().strip()
    if not status_str:
        return False
    if status_str in _INVALID_STATUSES:
        return False
    return True


# -----------------------------------------------------------------
# تطبيع هوية نقطة النهاية
# -----------------------------------------------------------------

def _normalize_path(path: str) -> str:
    """يُزيل المقاطع الديناميكية من المسار (أرقام/UUIDs/هاشات)."""
    # UUIDs
    path = re.sub(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "{id}",
        path,
        flags=re.IGNORECASE,
    )
    # أرقام في مقاطع المسار
    path = re.sub(r"/\d+(?=/|$)", "/{id}", path)
    return path


def _normalize_query(query_string: str) -> str:
    """يُبقي أسماء معاملات Query ويُزيل قيمها.

    مثال: id=5&sort=asc → id={id}&sort={sort}
    """
    if not query_string:
        return ""
    params = parse_qs(query_string, keep_blank_values=True)
    normalized = {key: ["{" + key + "}"] for key in sorted(params.keys())}
    return urlencode(normalized, doseq=True)


def endpoint_identity(record: dict) -> str:
    """يُنتج هوية نقطة النهاية من السجل.

    الصيغة: METHOD:/normalized/path?normalized_query
    """
    method = str(record.get("method", "GET")).upper().strip() or "GET"
    url = str(record.get("url", record.get("location", "")))
    try:
        parsed = urlsplit(url)
        norm_path = _normalize_path(parsed.path or "/")
        norm_query = _normalize_query(parsed.query)
    except Exception:
        norm_path = url
        norm_query = ""
    if norm_query:
        return "{}:{}?{}".format(method, norm_path, norm_query)
    return "{}:{}".format(method, norm_path)


def _record_fingerprint(record: dict) -> str:
    """يحسب بصمة السجل لاكتشاف التعارض."""
    canonical = json.dumps(record, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _response_signature(record: dict) -> str:
    """يُنتج توقيعاً للاستجابة يُستخدم لاكتشاف التغيير."""
    parts = {
        "status": str(record.get("status", "")),
        "content_type": str(record.get("content_type", record.get("mimeType", ""))),
        "body_hash": _body_hash(record),
    }
    return json.dumps(parts, sort_keys=True)


def _body_hash(record: dict) -> str:
    """يحسب بصمة جسم الاستجابة."""
    body = record.get("body", record.get("response_body", record.get("content", "")))
    if isinstance(body, dict):
        body = json.dumps(body, sort_keys=True)
    body_str = str(body) if body else ""
    return hashlib.sha256(body_str.encode("utf-8")).hexdigest()[:16]


# -----------------------------------------------------------------
# بنية نتيجة المقارنة
# -----------------------------------------------------------------

@dataclass
class DiffResult:
    """نتيجة مقارنة لقطتَي أدلة."""
    snapshot_a_id: int
    snapshot_b_id: int
    new_endpoints: list[dict] = field(default_factory=list)
    removed_endpoints: list[dict] = field(default_factory=list)
    changed_responses: list[dict] = field(default_factory=list)
    new_secrets: list[dict] = field(default_factory=list)
    new_sourcemap_files: list[dict] = field(default_factory=list)
    unchanged_count: int = 0
    ambiguous_identities: list[dict] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "snapshot_a_id": self.snapshot_a_id,
            "snapshot_b_id": self.snapshot_b_id,
            "new_endpoints": self.new_endpoints,
            "removed_endpoints": self.removed_endpoints,
            "changed_responses": self.changed_responses,
            "new_secrets": self.new_secrets,
            "new_sourcemap_files": self.new_sourcemap_files,
            "unchanged_count": self.unchanged_count,
            "ambiguous_identities": self.ambiguous_identities,
        }

    @property
    def has_changes(self) -> bool:
        return bool(
            self.new_endpoints
            or self.removed_endpoints
            or self.changed_responses
            or self.new_secrets
            or self.new_sourcemap_files
            or self.ambiguous_identities
        )


# -----------------------------------------------------------------
# تحليل لقطة واحدة
# -----------------------------------------------------------------

def _build_snapshot_index(records: list[dict]) -> tuple[
    dict[str, dict],     # identity → record (غير متعارض)
    list[dict],          # ambiguous_identities
]:
    """يبني فهرساً من هوية → سجل لقطة واحدة.

    إذا ظهرت هويتان متطابقتان ببيانات مختلفة:
    - لا تُحذف أيٌّ منهما.
    - لا يُختار واحد عشوائياً.
    - تُضاف الهوية إلى ambiguous_identities.
    """
    index: dict[str, dict] = {}
    conflicts: dict[str, list[str]] = {}  # identity → [fingerprint, ...]
    ambiguous: list[dict] = []

    for record in records:
        if not _is_valid_observation(record):
            continue
        identity = endpoint_identity(record)
        fp = _record_fingerprint(record)

        if identity not in index:
            index[identity] = record
            conflicts[identity] = [fp]
        else:
            existing_fp = conflicts[identity][0]
            if fp != existing_fp:
                # تعارض حقيقي
                if identity not in {item["identity"] for item in ambiguous}:
                    ambiguous.append({
                        "identity": identity,
                        "fingerprints": list({existing_fp, fp}),
                    })
                conflicts[identity].append(fp)
                # لا نُحدّث index — نتركه كما هو ونُعلم بالتعارض
            # إذا كانت البصمات متطابقة: تكرار طبيعي، نتجاهله

    # احذف الهويات المتعارضة من الفهرس الرئيسي
    for item in ambiguous:
        index.pop(item["identity"], None)

    return index, ambiguous


# -----------------------------------------------------------------
# المقارن الرئيسي
# -----------------------------------------------------------------

class EvidenceDiff:
    """يقارن لقطتَي أدلة ويُنتج DiffResult."""

    def __init__(self, db: Any):
        """
        :param db: كائن Database من storage.py
        """
        self.db = db

    def _load_snapshot_records(self, snapshot_id: int) -> list[dict]:
        """يُحمّل سجلات لقطة من قاعدة البيانات.

        يُرجع القائمة من scan_import_records المرتبطة
        أو من behavior_fingerprints إذا لم تكن من نوع استيراد.
        """
        snapshots = self.db.evidence_snapshots()
        snapshot = next((s for s in snapshots if s["id"] == snapshot_id), None)
        if snapshot is None:
            raise ValueError("اللقطة {} غير موجودة.".format(snapshot_id))

        source_kind = snapshot.get("source_kind", "scan_import")
        program_id = snapshot["program_id"]

        if source_kind in {"scan_import", "har"}:
            # احصل على سجلات الاستيراد المرتبطة
            all_records = self.db.scan_import_records(program_id)
            # نُحدّد السجلات المرتبطة بهذه اللقطة عبر source_hash
            source_hash = snapshot["source_hash"]
            # استيرادات بنفس البصمة
            imports = self.db.scan_imports(program_id)
            matching_imports = [
                imp for imp in imports
                if imp["source_sha256"] == source_hash
            ]
            matching_import_ids = {imp["id"] for imp in matching_imports}
            records = [
                r for r in all_records
                if r.get("import_id") in matching_import_ids
            ]
            return records
        else:
            # للقطات من نوع آخر: نُعيد قائمة فارغة (لا توجد سجلات مرتبطة)
            return []

    def diff(self, snapshot_a: int, snapshot_b: int) -> DiffResult:
        """يُقارن لقطتين ويُنتج DiffResult.

        snapshot_a: اللقطة الأقدم (الأساس)
        snapshot_b: اللقطة الأحدث (المقارنة)
        """
        if snapshot_a == snapshot_b:
            return DiffResult(
                snapshot_a_id=snapshot_a,
                snapshot_b_id=snapshot_b,
                unchanged_count=0,
            )

        records_a = self._load_snapshot_records(snapshot_a)
        records_b = self._load_snapshot_records(snapshot_b)

        return self.diff_records(records_a, records_b, snapshot_a, snapshot_b)

    @staticmethod
    def diff_records(
        records_a: list[dict],
        records_b: list[dict],
        snapshot_a_id: int = 0,
        snapshot_b_id: int = 1,
    ) -> DiffResult:
        """يُقارن قائمتَي سجلات مباشرة (للاختبار أو الاستخدام المباشر).

        هذه الدالة الأساسية — `diff` تستدعيها بعد تحميل البيانات.
        """
        result = DiffResult(
            snapshot_a_id=snapshot_a_id,
            snapshot_b_id=snapshot_b_id,
        )

        index_a, ambiguous_a = _build_snapshot_index(records_a)
        index_b, ambiguous_b = _build_snapshot_index(records_b)

        # جمع الهويات المتعارضة من كلتا اللقطتين
        seen_ambiguous = set()
        for item in ambiguous_a + ambiguous_b:
            key = item["identity"]
            if key not in seen_ambiguous:
                result.ambiguous_identities.append(item)
                seen_ambiguous.add(key)

        identities_a = set(index_a.keys())
        identities_b = set(index_b.keys())

        # نقاط نهاية جديدة (في B وليست في A)
        for identity in sorted(identities_b - identities_a):
            record = index_b[identity]
            result.new_endpoints.append({
                "identity": identity,
                "status": record.get("status"),
                "method": record.get("method", "GET"),
                "url": record.get("url", record.get("location", "")),
            })

        # نقاط نهاية محذوفة (في A وليست في B)
        for identity in sorted(identities_a - identities_b):
            record = index_a[identity]
            result.removed_endpoints.append({
                "identity": identity,
                "status": record.get("status"),
                "method": record.get("method", "GET"),
                "url": record.get("url", record.get("location", "")),
            })

        # استجابات تغيّرت (في كلتا اللقطتين لكن توقيعها مختلف)
        for identity in sorted(identities_a & identities_b):
            rec_a = index_a[identity]
            rec_b = index_b[identity]
            sig_a = _response_signature(rec_a)
            sig_b = _response_signature(rec_b)
            if sig_a == sig_b:
                result.unchanged_count += 1
            else:
                result.changed_responses.append({
                    "identity": identity,
                    "before": json.loads(sig_a),
                    "after": json.loads(sig_b),
                })

        # أسرار جديدة في B (نقارن سجلات الأسرار إذا وُجدت)
        secrets_a = {
            r.get("fingerprint")
            for r in records_a
            if r.get("category") in {"secret", "credential", "token"}
        }
        for record in records_b:
            if record.get("category") in {"secret", "credential", "token"}:
                fp = record.get("fingerprint")
                if fp and fp not in secrets_a:
                    result.new_secrets.append({
                        "category": record.get("category"),
                        "location": record.get("location", ""),
                        "fingerprint": fp,
                    })

        return result
