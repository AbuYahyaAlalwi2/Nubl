import hashlib
import ipaddress
import json
import re
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path


SECRET_PATTERNS = (
    re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|token|client[_-]?secret|"
        r"secret[_-]?access[_-]?key|private[_-]?key|password|secret|cookie|"
        r"authorization)\b\s*['\"]?\s*[:=]\s*['\"]?[^\s'\",;}]+"
    ),
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._~+/=-]+"),
    re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),
)

PRIVATE_PATTERNS = (
    re.compile(r"(?i)\bhttps?://[^\s<>\"']+"),
    re.compile(r"(?i)\b[A-Z]:[\\/](?:[^\\/\s<>:\"|?*]+[\\/])*[^\\/\s<>:\"|?*]*"),
    re.compile(r"(?<![:\w])/(?:[A-Za-z0-9_.-]+/){2,}[A-Za-z0-9_.-]+"),
    re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    re.compile(
        r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(?\d{2,4}\)?[\s.-]?)?"
        r"\d{3,4}[\s.-]?\d{4}(?!\w)"
    ),
)

# ---------------------------------------------------------------------------
# تنقية عناوين IPv6
# ---------------------------------------------------------------------------
#
# المرحلة 1 — النمط الفضفاض (يُرشَّح للتحقق):
#   يلتقط أي تتابع من خانات سداسية عشرية ونقطتين (وعنوان IPv4 مضمّن اختيارياً)
#   دون أن يعتمد على النمط وحده للقرار.
#
# المرحلة 2 — التحقق بالمحلّل:
#   كل مطابقة تُمرَّر إلى `ipaddress.IPv6Address` الذي يقبل الصيغ المختصرة
#   (::1) والموسّعة والعناوين المضمّنة IPv4-mapped وعناوين zone-id (تُزال قبل
#   التحقق). أي مطابقة لا تجتاز المحلّل تبقى دون تغيير.
#
# المرحلة 3 — عناوين URL تحتوي IPv6 (RFC 2732 / RFC 3986):
#   الصيغة http://[2001:db8::1]:8080/path تحتاج إلى استخراج العنوان من الأقواس
#   المربعة ثم تنقية الرابط كاملاً. PRIVATE_PATTERNS يتولّى تنقية الروابط أولاً
#   فتُزال معها تلك الصيغة، لكن نطبّق نمطاً صريحاً إضافياً كحزام أمان.
#
# تُطبَّق المراحل الثلاث على القيم المفردة لا على JSON مُسلسل، فلا يتأثر
# التهريب (escaping) في السلاسل النصية.

# النمط الفضفاض — يلتقط المرشّحات للتحقق بالمحلّل لاحقاً.
# يشترط نقطتان (:) فأكثر لتجنب الأرقام الصحيحة والمنافذ وعناوين MAC.
IPV6_CANDIDATE = re.compile(
    r"(?<![0-9A-Za-z:])"
    r"[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,}"
    r"(?:(?:\.\d{1,3}){3})?"   # IPv4-mapped optional suffix
    r"(?:%[A-Za-z0-9._~!$&'()*+,;=-]*)?"  # zone-id optional
    r"(?![0-9A-Za-z:])"
)

# نمط RFC 3986: عنوان IPv6 داخل أقواس مربعة كجزء من URL أو مضيف.
# يلتقط [2001:db8::1] أو [::1]:8080 أو http://[fe80::1%25eth0]/
_IPV6_BRACKETED = re.compile(r"\[([^\]]*:[^\]]*)\]")


def is_valid_ipv6(token: str) -> bool:
    """يتحقّق أن الرمز عنوان IPv6 صالح عبر محلّل Python لا عبر Regex.

    يزيل zone-id قبل التحقق لأن ``ipaddress.IPv6Address`` يرفضها في بعض
    إصدارات Python، ثم يُعيد True للعناوين العامة والخاصة والمحلية والمحجوزة.
    """
    # أزل zone-id إن وجد (fe80::1%eth0 → fe80::1)
    clean = token.split("%")[0]
    try:
        ipaddress.IPv6Address(clean)
    except ValueError:
        return False
    return True


def _redact_ipv6_candidate(match: re.Match) -> str:
    """دالة الاستبدال المُمرَّرة إلى re.sub للنمط الفضفاض."""
    if is_valid_ipv6(match.group(0)):
        return "[PRIVATE_DATA_REDACTED]"
    return match.group(0)


def _redact_bracketed_ipv6(text: str) -> str:
    """ينقّي عناوين IPv6 داخل أقواس مربعة (صيغة RFC 3986 للروابط).

    مثال: http://[2001:db8::1]/path → http://[PRIVATE_DATA_REDACTED]/path
    """
    def _replace(match: re.Match) -> str:
        inner = match.group(1)
        # أزل zone-id قبل التحقق
        candidate = inner.split("%")[0]
        if is_valid_ipv6(candidate):
            return "[PRIVATE_DATA_REDACTED]"
        return match.group(0)

    return _IPV6_BRACKETED.sub(_replace, text)


def redact_ipv6(text: str) -> str:
    """يستبدل كل عنوان IPv6 صالح في النص بعلامة تنقية واحدة.

    يغطّي:
    - العناوين المختصرة (::1) والموسّعة (2001:0db8:0000:0000:...)
    - العناوين الخاصة (fc00::/7)، المحلية (fe80::/10)، المحجوزة (::ffff:0:0/96)
    - عناوين IPv4-mapped (::ffff:192.0.2.1)
    - العناوين داخل أقواس مربعة RFC 3986 ([2001:db8::1])
    - العناوين المضمّنة في النصوص الحرة

    يعمل على النص المفرد (لا على JSON مُسلسل) فلا يفسد أي تهريب.
    """
    # أولاً: ننقّي الأقواس المربعة (URL-literal)
    text = _redact_bracketed_ipv6(text)
    # ثانياً: ننقّي بقية العناوين الحرة
    text = IPV6_CANDIDATE.sub(_redact_ipv6_candidate, text)
    return text


def contains_ipv6(text: str) -> bool:
    """يعيد True إذا احتوى النص على عنوان IPv6 صالح واحد على الأقل.

    يفحص كلاً من صيغة الأقواس المربعة وصيغة النص الحر.
    """
    # فحص الأقواس المربعة أولاً
    for match in _IPV6_BRACKETED.finditer(text):
        candidate = match.group(1).split("%")[0]
        if is_valid_ipv6(candidate):
            return True
    # فحص النص الحر
    return any(is_valid_ipv6(m.group(0)) for m in IPV6_CANDIDATE.finditer(text))


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def redact_text(value):
    text = str(value)
    for pattern in SECRET_PATTERNS:
        text = pattern.sub("[REDACTED]", text)
    return text


def redact_private_text(value):
    text = redact_text(value)
    for index, pattern in enumerate(PRIVATE_PATTERNS):
        replacement = "[URL_REDACTED]" if index == 0 else "[PRIVATE_DATA_REDACTED]"
        text = pattern.sub(replacement, text)
    return redact_ipv6(text)


def redact_values(value):
    """يُطبّق تنقية الأسرار والبيانات الخاصة على قيم البنية بشكل تعاودي.

    يعمل على القيم المفردة لا على نص JSON مُسلسل، حتى لا يفسد أي تهريب
    (escaping) في السلاسل النصية عند احتواء المسارات والروابط.
    """
    if isinstance(value, str):
        return redact_private_text(value)
    if isinstance(value, dict):
        return {key: redact_values(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_values(item) for item in value]
    return value


class DatasetExporter:
    def __init__(self, db):
        self.db = db

    def build_records(self, include_unreviewed=False):
        if include_unreviewed:
            raise PermissionError("تصدير السجلات غير المراجعة غير مسموح.")
        records = []
        seen = set()
        for finding in self.db.findings():
            status = finding["status"]
            if status not in {"verified", "reported"}:
                continue
            evidence_refs = []
            if finding.get("evidence_hash"):
                evidence_refs = [finding["evidence_hash"]]
            instruction = "صف نتيجة بحث محفوظة دون إجراء فحص نشط."
            context = {
                "finding_status": status,
                "confidence": finding["confidence"],
                "severity": finding.get("severity", "unknown"),
            }
            result = {
                "category": self._finding_category(
                    "{} {}".format(
                        finding["title"],
                        finding["description"],
                    )
                ),
                "status": status,
                "confidence": finding["confidence"],
                "severity": finding.get("severity", "unknown"),
            }
            record = {
                "instruction": redact_private_text(instruction),
                "context": redact_values(context),
                "tool_calls": [],
                "result": redact_values(result),
                "evidence_references": evidence_refs,
                "verification_status": (
                    "confirmed" if status in {"verified", "reported"} else status
                ),
                "human_feedback": "reviewed" if status in {"verified", "reported"} else "pending",
                "source_provenance": {
                    "source_type": "local_research",
                    "authorized_scope": False,
                },
            }
            canonical = json.dumps(record, ensure_ascii=False, sort_keys=True)
            fingerprint = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            if fingerprint in seen:
                continue
            seen.add(fingerprint)
            record["_deduplication_sha256"] = fingerprint
            records.append(record)
        return records

    def export_jsonl(self, destination, include_unreviewed=False, review_records=True):
        records = self.build_records(include_unreviewed=include_unreviewed)
        if review_records is True:
            raise PermissionError("يلزم اختيار ومراجعة السجلات صراحة.")
        if not isinstance(review_records, (list, set, tuple)):
            raise PermissionError("قائمة مراجعة السجلات مطلوبة.")
        approved = set(review_records)
        available = {record["_deduplication_sha256"] for record in records}
        if not approved.issubset(available):
            raise ValueError("قائمة المراجعة تحتوي سجلاً غير متاح للتصدير.")
        records = [
            record for record in records
            if record["_deduplication_sha256"] in approved
        ]
        destination = Path(destination)
        destination.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=destination.parent) as temp_dir:
            temp_output = Path(temp_dir) / "dataset.jsonl"
            with temp_output.open("w", encoding="utf-8", newline="\n") as output:
                for record in records:
                    line = json.dumps(record, ensure_ascii=False, sort_keys=True)
                    # فحص تسرب IPv6 النهائي: يرفض المجموعة كاملة إذا نجا أي عنوان
                    if contains_ipv6(line):
                        raise ValueError(
                            "فشل فحص تسرب IPv6 النهائي: عنوان IPv6 لم يُنقَّ في السجل "
                            "{}".format(record.get("_deduplication_sha256", "?")[:16])
                        )
                    output.write(line)
                    output.write("\n")
            digest = hashlib.sha256(temp_output.read_bytes()).hexdigest()
            card = {
                "name": "Nubl Local Bug Bounty Research Dataset",
                "license": "Private / local review required",
                "source": "Nubl local operational database",
                "collection_method": "Human-entered and manually reviewed research records",
                "limitations": [
                    "No active authorization is inferred.",
                    "No model output is trusted without verification.",
                    "No automatic upload is performed.",
                    "Sensitive data is redacted with best-effort pattern rules.",
                    "Program names, record IDs, and local file paths are excluded.",
                    "Free-form titles and descriptions are replaced by a controlled category.",
                ],
                "created_at": utc_now(),
                "record_count": len(records),
                "dataset_sha256": digest,
            }
            card_path = destination.with_suffix(".dataset-card.json")
            card_path.write_text(
                json.dumps(card, ensure_ascii=False, sort_keys=True, indent=2),
                encoding="utf-8",
            )
            temp_output.replace(destination)
        with self.db.connect(write=True) as connection:
            cursor = connection.execute(
                "INSERT INTO dataset_exports(output_path, dataset_card_path, record_count, "
                "sha256, source_provenance, reviewed, created_at) "
                "VALUES (?, ?, ?, ?, ?, 1, ?)",
                (
                    str(destination),
                    str(card_path),
                    len(records),
                    digest,
                    json.dumps({"source": "local"}, ensure_ascii=False),
                    utc_now(),
                ),
            )
            export_id = cursor.lastrowid
            self.db._log(
                connection,
                "export",
                "dataset",
                export_id,
                json.dumps(
                    {
                        "record_count": len(records),
                        "dataset_sha256": digest,
                        "reviewed": True,
                    },
                    sort_keys=True,
                ),
            )
        return {
            "path": str(destination),
            "card_path": str(card_path),
            "sha256": digest,
            "record_count": len(records),
        }

    @staticmethod
    def _finding_category(value):
        normalized = value.casefold()
        if any(term in normalized for term in ("auth", "login", "مصادقة", "دخول")):
            return "authentication"
        if any(term in normalized for term in ("idor", "access", "permission", "صلاحية")):
            return "access_control"
        if any(term in normalized for term in ("exposure", "leak", "تسريب", "كشف بيانات")):
            return "data_exposure"
        if any(term in normalized for term in ("header", "config", "ترويسة", "إعداد")):
            return "configuration"
        if any(term in normalized for term in ("api", "endpoint", "نقطة نهاية")):
            return "api"
        return "other"
