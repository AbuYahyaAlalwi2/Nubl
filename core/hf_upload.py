"""مسار الرفع التلقائي إلى Hugging Face بعد التنقية (م4).

ينفّذ عشر مراحل إلزامية قبل أي إرسال خارج الجهاز:

1. اختيار النتائج المؤهلة فقط (verified/reported) عبر مصدّر المجموعات المحلي.
2. إزالة الأسرار ومفاتيح API والرموز وكلمات المرور.
3. إزالة البيانات الشخصية والمعرّفات الخاصة.
4. تنقية عناوين IP والمسارات والروابط وأسماء البرامج.
5. فحص الملفات الناتجة بحثاً عن أي تسريب متبقٍ.
6. رفض المجموعة بالكامل عند فشل التحقق أو وجود أي شك.
7. إنشاء ملفات Dataset منظّمة.
8. حساب SHA-256 لكل ملف.
9. الرفع إلى مستودع Hugging Face **خاص فقط**.
10. حفظ سجل الرفع والإصدار والبصمة والنتيجة.

ضوابط إلزامية: لا تُرفع الأدلة الخام ولا قاعدة البيانات ولا ملفات الإعدادات ولا
الأسرار؛ ولا تُرسل أي بيانات قبل اجتياز فحص التنقية؛ ولا يُرفع إلى مستودع عام
إلا بموافقة بشرية مستقلة صريحة (وجعله عاماً أو تغيير المستودع تفويض منفصل).
"""

import hashlib
import json
import re
import tempfile
import threading
from datetime import datetime, timezone
from pathlib import Path

from core.analyzers.secret_detector import detect_secret_patterns
from dataset_exporter import (
    IPV6_CANDIDATE,
    PRIVATE_PATTERNS,
    SECRET_PATTERNS,
    DatasetExporter,
    contains_ipv6,
    is_valid_ipv6,
)

#: مفتاح تفعيل/تعطيل الرفع التلقائي في جدول app_settings.
SETTING_AUTO_UPLOAD = "hf.auto_upload"
#: معرّف المستودع المستهدف (مثال: user/nubl-dataset).
SETTING_REPO_ID = "hf.repo_id"
#: ظهور المستودع: private فقط مسموح تلقائياً.
SETTING_REPO_VISIBILITY = "hf.repo_visibility"
DEFAULT_VISIBILITY = "private"

KEYRING_SERVICE = "nubl.huggingface"
KEYRING_USERNAME = "hf_token"

#: أنواع الملفات المسموح برفعها (ملفات Dataset منظّمة فقط).
ALLOWED_UPLOAD_SUFFIXES = frozenset({".jsonl", ".json"})
#: الحد الأقصى لعدد الملفات في المجموعة الواحدة.
MAX_FILES = 8

#: مراحل التنقية بالترتيب الإلزامي.
SANITATION_STAGES = (
    "select_eligible_records",
    "strip_secrets",
    "strip_personal_data",
    "redact_infrastructure",
    "zero_leak_scan",
    "refuse_on_doubt",
    "build_dataset_files",
    "hash_files",
    "upload_private_repo",
    "record_upload_log",
)

#: علامات الاستبدال: تُستثنى من فحص التسريب لأنها نتاج التنقية.
PLACEHOLDER_MARKERS = (
    "[REDACTED]",
    "[URL_REDACTED]",
    "[PRIVATE_DATA_REDACTED]",
    "[PRODUCT_REDACTED]",
)

#: البريد الإلكتروني ضمن SECRET_PATTERNS؛ يُصنّف كبيانات شخصية لا كسرّ.
_EMAIL_PATTERN = SECRET_PATTERNS[2]
_SECRET_ONLY = SECRET_PATTERNS[:2]

#: بصمات أسماء البرامج وإصداراتها (مثل nginx/1.18.0) — تُنقّى عند الحاجة.
SOFTWARE_BANNER = re.compile(
    r"(?i)\b([A-Za-z][A-Za-z0-9_.+-]{1,30})/(\d+\.\d+(?:\.\d+)*)\b"
)


class HfUploadRefused(PermissionError):
    """يُرفع عند منع الرفع لأي سبب سياسي أو أمني."""

    def __init__(self, reason, detail=""):
        self.reason = reason
        self.detail = detail
        super().__init__(reason)


class SanitizationFailed(HfUploadRefused):
    """يُرفع عند فشل التنقية أو وجود أي تسريب متبقٍ."""


class AutoUploadDisabled(HfUploadRefused):
    """يُرفع عندما يكون الرفع التلقائي معطّلاً في الإعدادات."""


class PublicRepoRefused(HfUploadRefused):
    """يُرفع عند محاولة الرفع إلى مستودع غير خاص دون موافقة مستقلة."""


def utc_now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def keyring_token_provider():
    """يقرأ رمز Hugging Face من Windows Credential Manager عبر keyring."""
    try:
        import keyring
    except ImportError:
        return None
    try:
        return keyring.get_password(KEYRING_SERVICE, KEYRING_USERNAME)
    except Exception:  # noqa: BLE001 - غياب الرمز ليس خطأً قاتلاً
        return None


def store_token(token):
    """يحفظ رمز Hugging Face في Windows Credential Manager."""
    if not isinstance(token, str) or not token.strip():
        raise ValueError("الرمز غير صالح.")
    import keyring

    keyring.set_password(KEYRING_SERVICE, KEYRING_USERNAME, token.strip())
    return True


def clear_token():
    try:
        import keyring
    except ImportError:
        return False
    try:
        keyring.delete_password(KEYRING_SERVICE, KEYRING_USERNAME)
        return True
    except Exception:  # noqa: BLE001
        return False


def _strip_placeholders(text):
    for marker in PLACEHOLDER_MARKERS:
        text = text.replace(marker, "x")
    return text


def _has_leak(text, pattern):
    """يتجاهل أي مطابقة تقع داخل علامة استبدال (نتاج التنقية نفسه)."""
    for match in pattern.finditer(text):
        if not any(marker in match.group(0) for marker in PLACEHOLDER_MARKERS):
            return True
    return False


def residual_leaks(text):
    """يعيد قائمة أسباب التسريب المتبقي في نص بعد التنقية."""
    if not isinstance(text, str):
        return ["invalid_text"]
    leaks = []
    for pattern in SECRET_PATTERNS:
        if _has_leak(text, pattern):
            leaks.append("secret_pattern")
            break
    for pattern in PRIVATE_PATTERNS:
        if _has_leak(text, pattern):
            leaks.append("private_pattern")
            break
    if contains_ipv6(text):
        leaks.append("ipv6_address")
    try:
        for item in detect_secret_patterns(_strip_placeholders(text)):
            leaks.append("detector:{}".format(item["category"]))
            break
    except ValueError:
        leaks.append("detector:oversized_text")
    return leaks


def _sanitize_text(text, counts):
    value = str(text)
    for pattern in _SECRET_ONLY:
        value, replaced = pattern.subn("[REDACTED]", value)
        counts["secrets"] += replaced
    value, replaced = _EMAIL_PATTERN.subn("[REDACTED]", value)
    counts["private"] += replaced
    for index, pattern in enumerate(PRIVATE_PATTERNS):
        replacement = "[URL_REDACTED]" if index == 0 else "[PRIVATE_DATA_REDACTED]"
        value, replaced = pattern.subn(replacement, value)
        counts["private"] += replaced

    def _replace_ipv6(match):
        if is_valid_ipv6(match.group(0)):
            counts["private"] += 1
            return "[PRIVATE_DATA_REDACTED]"
        return match.group(0)

    value = IPV6_CANDIDATE.sub(_replace_ipv6, value)
    value, replaced = SOFTWARE_BANNER.subn("[PRODUCT_REDACTED]", value)
    counts["software"] += replaced
    return value


def sanitize_value(value, counts=None):
    """ينقّي أي قيمة (نص/قاموس/قائمة) بشكل تعاودي ويعيد النسخة المنقّاة."""
    if counts is None:
        counts = {"secrets": 0, "private": 0, "software": 0}
    if isinstance(value, str):
        return _sanitize_text(value, counts)
    if isinstance(value, dict):
        return {key: sanitize_value(item, counts) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize_value(item, counts) for item in value]
    return value


def sanitize_record(record):
    """ينقّي سجلاً كاملاً ويعيد (السجل المنقّى، إحصاءات الاستبدال)."""
    counts = {"secrets": 0, "private": 0, "software": 0}
    return sanitize_value(record, counts), counts


def _sha256_file(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class HfHubUploader:
    """غلّاف كسول حول huggingface_hub؛ يُستورد فقط عند الرفع الفعلي."""

    VERSION = "1.0"

    def __init__(self, api=None):
        self._api = api

    def _client(self, token=None):
        if self._api is not None:
            return self._api
        from huggingface_hub import HfApi  # استيراد كسول: لا اتصال بلا رفع

        self._api = HfApi(token=token)
        return self._api

    def ensure_repo(self, repo_id, *, private=True, token=None):
        api = self._client(token)
        api.create_repo(
            repo_id=repo_id,
            repo_type="dataset",
            private=bool(private),
            exist_ok=True,
        )

    def upload_file(self, repo_id, path_in_repo, local_path, *, token=None):
        api = self._client(token)
        info = api.upload_file(
            path_or_fileobj=str(local_path),
            path_in_repo=path_in_repo,
            repo_id=repo_id,
            repo_type="dataset",
        )
        return getattr(info, "oid", "") or ""


class HuggingFacePublisher:
    """ينفّذ مسار التنقية والرفع إلى Hugging Face الخاص."""

    VERSION = "1.0"

    def __init__(
        self,
        db,
        *,
        uploader=None,
        token_provider=None,
        exporter=None,
        gate=None,
        stop_event=None,
    ):
        self.db = db
        self.uploader = uploader
        self.token_provider = token_provider or keyring_token_provider
        self.exporter = exporter or DatasetExporter(db)
        self.gate = gate
        self.stop_event = stop_event or threading.Event()

    # ------------------------------------------------------------ الإعدادات
    def auto_upload_enabled(self):
        return str(self.db.get_setting(SETTING_AUTO_UPLOAD, "1")) == "1"

    def set_auto_upload(self, enabled):
        return self.db.set_setting(SETTING_AUTO_UPLOAD, "1" if enabled else "0")

    def repo_id(self):
        return str(self.db.get_setting(SETTING_REPO_ID, "") or "")

    def set_repo_id(self, repo_id):
        return self.db.set_setting(SETTING_REPO_ID, str(repo_id))

    def visibility(self):
        return str(
            self.db.get_setting(SETTING_REPO_VISIBILITY, DEFAULT_VISIBILITY)
            or DEFAULT_VISIBILITY
        )

    def is_private(self):
        return self.visibility().lower() != "public"

    def set_visibility(self, visibility):
        value = str(visibility).strip().lower()
        if value not in {"private", "public"}:
            raise ValueError("ظهور المستودع يجب أن يكون private أو public.")
        return self.db.set_setting(SETTING_REPO_VISIBILITY, value)

    # ------------------------------------------------------------- التنقية
    def prepare(self, records=None):
        """ينفّذ المراحل 1-8 ويعيد حزمة جاهزة للرفع دون أي إرسال خارجي."""
        stages = []

        def stage(name, status, detail=""):
            stages.append({"stage": name, "status": status, "detail": detail})

        if self.stop_event.is_set():
            raise HfUploadRefused("stopped", "الإيقاف الطارئ مُفعَّل؛ لا رفع.")

        if records is None:
            records = self.exporter.build_records()
        records = [dict(record) for record in records]
        stage(
            "select_eligible_records",
            "completed",
            "{} سجلاً مؤهلاً".format(len(records)),
        )
        if not records:
            raise SanitizationFailed("no_eligible_records", "لا توجد نتائج مؤهلة.")

        counts = {"secrets": 0, "private": 0, "software": 0}
        sanitized = []
        for record in records:
            clean, record_counts = sanitize_record(record)
            for key in counts:
                counts[key] += record_counts[key]
            sanitized.append(clean)
        stage("strip_secrets", "completed", "{} استبدال".format(counts["secrets"]))
        stage("strip_personal_data", "completed", "{} استبدال".format(counts["private"]))
        stage("redact_infrastructure", "completed", "{} استبدال".format(counts["software"]))

        files = self._build_files(sanitized)
        stage("build_dataset_files", "completed", "{} ملفاً".format(len(files)))

        leaks = []
        for item in files:
            text = Path(item["path"]).read_text(encoding="utf-8")
            for reason in residual_leaks(text):
                leaks.append({"file": item["name"], "reason": reason})
        if leaks:
            stage("zero_leak_scan", "failed", json.dumps(leaks, ensure_ascii=False))
            stage(
                "refuse_on_doubt",
                "refused",
                "رفض المجموعة بالكامل لوجود تسريب متبقٍ.",
            )
            raise SanitizationFailed(
                "residual_leak",
                json.dumps(leaks, ensure_ascii=False),
            )
        stage("zero_leak_scan", "completed", "لا تسريبات متبقية")
        stage("refuse_on_doubt", "completed", "اجتازت التنقية بلا شك")

        for item in files:
            item["sha256"] = _sha256_file(item["path"])
            item["size_bytes"] = Path(item["path"]).stat().st_size
        stage("hash_files", "completed", "حُسبت بصمات الملفات")

        dataset_sha256 = next(
            (item["sha256"] for item in files if item["name"] == "records.jsonl"),
            files[0]["sha256"],
        )
        return {
            "records": sanitized,
            "files": files,
            "dataset_sha256": dataset_sha256,
            "stages": stages,
        }

    def _build_files(self, records):
        if len(records) == 0:
            raise SanitizationFailed("no_records", "لا توجد سجلات لبناء المجموعة.")
        staging = Path(tempfile.mkdtemp(prefix="nubl-hf-"))
        records_path = staging / "records.jsonl"
        with records_path.open("w", encoding="utf-8", newline="\n") as output:
            for record in records:
                output.write(json.dumps(record, ensure_ascii=False, sort_keys=True))
                output.write("\n")
        card = {
            "name": "Nubl Sanitized Research Dataset",
            "license": "Private / local review required",
            "source": "Nubl local operational database",
            "collection_method": "Human-reviewed research records",
            "sanitization_stages": list(SANITATION_STAGES),
            "limitations": [
                "No active authorization is inferred.",
                "Best-effort automated sanitization was applied.",
                "Raw evidence, databases, and configuration files are excluded.",
            ],
            "created_at": utc_now(),
            "record_count": len(records),
        }
        card_path = staging / "dataset-card.json"
        card_path.write_text(
            json.dumps(card, ensure_ascii=False, sort_keys=True, indent=2),
            encoding="utf-8",
        )
        files = [
            {"name": "records.jsonl", "path": str(records_path)},
            {"name": "dataset-card.json", "path": str(card_path)},
        ]
        if len(files) > MAX_FILES:
            raise SanitizationFailed("too_many_files", "عدد الملفات يتجاوز الحد.")
        return files

    # --------------------------------------------------------------- الرفع
    def upload(self, package, *, human_approved=False, plan=None):
        """ينفّذ المرحلتين 9-10: الرفع إلى مستودع خاص ثم تسجيل النتيجة."""
        if self.stop_event.is_set():
            raise HfUploadRefused("stopped", "الإيقاف الطارئ مُفعَّل؛ لا رفع.")
        if plan is not None and self.gate is not None:
            self.gate.guard(plan)
        elif plan is not None and getattr(plan, "requires_human_approval", False):
            raise HfUploadRefused(
                "missing_approval_gate",
                "يلزم بوابة موافقة معتمدة قبل نشر المجموعة.",
            )

        private = self.is_private()
        if not private and not human_approved:
            raise PublicRepoRefused(
                "public_repo_requires_approval",
                "جعل المستودع عاماً يتطلب موافقة بشرية مستقلة صريحة.",
            )
        repo_id = self.repo_id()
        if not repo_id:
            raise HfUploadRefused("missing_repo_id", "لم يُضبط مستودع الرفع.")
        if self.uploader is None:
            raise HfUploadRefused("uploader_unavailable", "طبقة الرفع غير مهيأة.")
        for item in package["files"]:
            if Path(item["name"]).suffix.lower() not in ALLOWED_UPLOAD_SUFFIXES:
                raise HfUploadRefused(
                    "disallowed_file_type",
                    "نوع ملف غير مسموح بالرفع: " + item["name"],
                )
        if self._already_uploaded(package["dataset_sha256"]):
            raise HfUploadRefused(
                "duplicate_dataset",
                "سبق رفع المجموعة بالبصمة نفسها؛ أُلغيت إعادة الرفع.",
            )
        token = self.token_provider()
        if not token:
            raise HfUploadRefused("missing_token", "لا يوجد رمز Hugging Face محفوظ.")

        self.uploader.ensure_repo(repo_id, private=private, token=token)
        revision = ""
        for item in package["files"]:
            result_revision = self.uploader.upload_file(
                repo_id,
                item["name"],
                item["path"],
                token=token,
            )
            revision = result_revision or revision

        self.db.add_dataset_upload(
            repo_id,
            private=private,
            revision=revision,
            files=[item["name"] for item in package["files"]],
            dataset_sha256=package["dataset_sha256"],
            record_count=len(package["records"]),
            status="uploaded",
            detail="visibility={}".format(self.visibility()),
        )
        return {
            "status": "uploaded",
            "repo_id": repo_id,
            "private": private,
            "revision": revision,
            "dataset_sha256": package["dataset_sha256"],
            "record_count": len(package["records"]),
            "files": [
                {"name": item["name"], "sha256": item["sha256"]}
                for item in package["files"]
            ],
            "stages": [
                {"stage": "upload_private_repo", "status": "completed",
                 "detail": repo_id},
                {"stage": "record_upload_log", "status": "completed",
                 "detail": "revision={}".format(revision)},
            ],
        }

    def run(self, *, human_approved=False, plan=None, records=None):
        """المسار الكامل: تفعيل ← تنقية ← رفع خاص ← سجل."""
        if not self.auto_upload_enabled():
            raise AutoUploadDisabled(
                "hf_auto_upload_disabled",
                "الرفع التلقائي معطّل من الإعدادات.",
            )
        try:
            package = self.prepare(records=records)
            result = self.upload(
                package,
                human_approved=human_approved,
                plan=plan,
            )
        except SanitizationFailed as error:
            self._record_refused(error)
            raise
        except PublicRepoRefused as error:
            self._record_refused(error)
            raise
        result["stages"] = package["stages"] + result["stages"]
        return result

    def _already_uploaded(self, dataset_sha256):
        """يمنع إعادة رفع مجموعة بالبصمة نفسها بعد نجاح رفع سابق."""
        if not dataset_sha256:
            return False
        try:
            uploads = self.db.dataset_uploads()
        except Exception:  # noqa: BLE001 - الفحص لا يجب أن يحجب الرفع
            return False
        return any(
            row.get("status") == "uploaded"
            and row.get("dataset_sha256") == dataset_sha256
            for row in uploads
        )

    def _record_refused(self, error):
        try:
            self.db.add_dataset_upload(
                self.repo_id() or "(unset)",
                private=self.is_private(),
                revision="",
                files=[],
                dataset_sha256="",
                record_count=0,
                status="refused",
                detail="{}: {}".format(error.reason, error.detail),
            )
        except Exception:  # noqa: BLE001 - السجل لا يجب أن يحجب سبب الرفض
            pass
