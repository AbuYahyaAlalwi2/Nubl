"""محلل Source Maps — Source Map Analyzer (المرحلة الرابعة).

يستخرج الشيفرة الأصلية من Source Maps الموجودة بالفعل ضمن الأدلة المحلية.

المبادئ:
- يقبل فقط مسارات محلية أو URLs موجودة في مخزن الأدلة.
- لا ينفذ أي طلب شبكة.
- يحمي من Path Traversal.
- يُشغّل كاشف الأسرار الحالي على كل ملف مستخرج.
- يُسجّل كل ملف في sourcemap_files.
- يُنتج pending_findings لكل سر أو مرجع داخلي مكتشف مع confidence_reasons.
- معاملة ذرية: فشل أي خطوة يُنظّف الملفات الجزئية.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path, PurePosixPath
from typing import Any

from core.analyzers.secret_detector import detect_secret_patterns

# ------------------------------------------------------------------
# الحدود
# ------------------------------------------------------------------
MAX_TOTAL_BYTES = 50 * 1024 * 1024    # 50 MB
MAX_FILES = 500
MAX_SECONDS = 60
MAX_SINGLE_FILE_BYTES = 10 * 1024 * 1024  # 10 MB per file

# ------------------------------------------------------------------
# أنماط المراجع الداخلية
# ------------------------------------------------------------------
_INTERNAL_PATTERNS = (
    re.compile(r"\blocalhost\b", re.IGNORECASE),
    re.compile(r"\b127\.0\.0\.1\b"),
    re.compile(r"\b10\.\d{1,3}\.\d{1,3}\.\d{1,3}\b"),
    re.compile(r"\b172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}\b"),
    re.compile(r"\b192\.168\.\d{1,3}\.\d{1,3}\b"),
    re.compile(r"\.internal\b", re.IGNORECASE),
    re.compile(r"\.local\b", re.IGNORECASE),
    re.compile(r"\bhttp://[^\s'\";]+", re.IGNORECASE),  # HTTP (لا HTTPS)
)

_SOURCEMAPPING_URL = re.compile(
    r"//[#@]\s*sourceMappingURL\s*=\s*(.+)$",
    re.MULTILINE,
)


# ------------------------------------------------------------------
# حماية المسارات
# ------------------------------------------------------------------

def _safe_relative_path(raw: str) -> str | None:
    """يتحقق من أمان مسار المصدر ويُعيده منظفاً، أو None إذا كان خطيراً."""
    if not isinstance(raw, str) or not raw.strip():
        return None
    # رفض المسارات المطلقة
    if raw.startswith("/") or (len(raw) >= 2 and raw[1] == ":"):
        return None
    try:
        path = PurePosixPath(raw)
    except Exception:
        return None
    # رفض أي مقطع يحتوي ".."
    if ".." in path.parts:
        return None
    # رفض المسارات الفارغة
    if not any(p for p in path.parts if p not in (".", "")):
        return None
    return str(path)


def _safe_output_path(base_dir: Path, source_name: str) -> Path | None:
    """يُنشئ مسار خرج آمناً داخل base_dir."""
    safe = _safe_relative_path(source_name)
    if safe is None:
        return None
    candidate = (base_dir / safe).resolve()
    # تحقق من أن المسار داخل base_dir
    try:
        candidate.relative_to(base_dir.resolve())
    except ValueError:
        return None
    return candidate


# ------------------------------------------------------------------
# قراءة Source Map
# ------------------------------------------------------------------

def _parse_source_map(raw: str) -> dict:
    """يُحلّل Source Map ويتحقق من الصحة الأساسية."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError("Source Map JSON تالف: {}".format(error)) from error
    if not isinstance(data, dict):
        raise ValueError("Source Map يجب أن يكون JSON object.")
    # نقبل فقط نسخة 3
    version = data.get("version")
    if version not in (3, "3"):
        raise ValueError("Source Map غير مدعوم (نسخة {}).".format(version))
    if "sources" not in data:
        raise ValueError("Source Map لا يحتوي على sources.")
    return data


def _discover_sourcemap_url(js_content: str) -> str | None:
    """يكتشف رابط Source Map من داخل ملف JavaScript."""
    matches = _SOURCEMAPPING_URL.findall(js_content)
    if not matches:
        return None
    return matches[-1].strip()


# ------------------------------------------------------------------
# كاشف المراجع الداخلية
# ------------------------------------------------------------------

def _find_internal_refs(text: str, program_domain: str = "") -> list[str]:
    """يبحث عن مراجع للشبكة الداخلية في النص.

    إذا وُجد program_domain، يُضيف فحص روابط HTTP التي لا تتطابق معه.
    """
    found = []
    for pattern in _INTERNAL_PATTERNS:
        matches = pattern.findall(text)
        if matches:
            for m in matches:
                ref = m if isinstance(m, str) else m[0]
                # استثناء الروابط التي تطابق النطاق المسموح
                if program_domain and program_domain in ref:
                    continue
                found.append(ref)
    return list(set(found))


# ------------------------------------------------------------------
# المحلل الرئيسي
# ------------------------------------------------------------------

class SourceMapAnalyzer:
    """يستخرج ملفات المصدر من Source Maps المحلية.

    الاستخدام::

        analyzer = SourceMapAnalyzer(db, artifacts_root)
        result = analyzer.extract(evidence_id, map_content, program_id)
    """

    def __init__(self, db: Any, artifacts_root: Path | None = None):
        self.db = db
        if artifacts_root is None:
            # المسار الافتراضي بجانب قاعدة البيانات
            artifacts_root = Path(db.path).parent / "artifacts" / "sourcemaps"
        self.artifacts_root = Path(artifacts_root)

    def _output_dir(self, evidence_id: int) -> Path:
        return self.artifacts_root / str(evidence_id)

    # ------------------------------------------------------------------
    # الاستخراج الرئيسي
    # ------------------------------------------------------------------

    def extract(
        self,
        evidence_id: int,
        map_content: str,
        program_id: int,
        program_domain: str = "",
        snapshot_id: int | None = None,
    ) -> dict:
        """يستخرج ملفات المصدر من Source Map ويُسجّلها.

        :param evidence_id: معرّف الدليل الأصلي (JS) في قاعدة البيانات.
        :param map_content: محتوى ملف .map كنص.
        :param program_id: معرّف البرنامج للربط مع pending_findings.
        :param program_domain: النطاق الأساسي للبرنامج (لفحص المراجع الداخلية).
        :param snapshot_id: معرّف اللقطة الاختيارية.
        :returns: قاموس بنتائج الاستخراج.
        :raises ValueError: عند فشل أي تحقق.
        :raises TimeoutError: عند تجاوز الحد الزمني.
        """
        start_time = time.monotonic()
        data = _parse_source_map(map_content)

        sources = data.get("sources", [])
        sources_content = data.get("sourcesContent")
        has_content = (
            isinstance(sources_content, list)
            and len(sources_content) == len(sources)
        )

        if not has_content:
            # تحذير: لا يوجد sourcesContent — لا نحاول جلب المصادر
            return {
                "evidence_id": evidence_id,
                "extracted_files": [],
                "skipped": True,
                "warning": "Source Map لا يحتوي على sourcesContent — لا يمكن استخراج الملفات.",
                "pending_findings": [],
            }

        output_dir = self._output_dir(evidence_id)
        # استخدام مجلد مؤقت للكتابة الذرية
        with tempfile.TemporaryDirectory(
            dir=self.artifacts_root if self.artifacts_root.exists() else None
        ) as tmp_dir:
            staging = Path(tmp_dir) / str(evidence_id)
            staging.mkdir(parents=True)

            extracted_files = []
            total_bytes = 0
            pending_findings = []

            for idx, (source_name, source_content) in enumerate(
                zip(sources, sources_content)
            ):
                # حد الوقت
                if time.monotonic() - start_time > MAX_SECONDS:
                    raise TimeoutError(
                        "تجاوز الحد الزمني ({} ثانية) أثناء استخراج Source Map.".format(
                            MAX_SECONDS
                        )
                    )

                # حد عدد الملفات
                if len(extracted_files) >= MAX_FILES:
                    break

                if not isinstance(source_name, str) or not source_name.strip():
                    continue
                if source_content is None:
                    continue

                content_str = str(source_content)
                content_bytes = content_str.encode("utf-8")

                # حد حجم ملف واحد
                if len(content_bytes) > MAX_SINGLE_FILE_BYTES:
                    continue

                # حد الحجم الكلي
                total_bytes += len(content_bytes)
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError(
                        "تجاوز الحد الكلي للحجم غير المضغوط ({} MB).".format(
                            MAX_TOTAL_BYTES // (1024 * 1024)
                        )
                    )

                # حماية المسار
                safe_name = _safe_relative_path(source_name)
                if safe_name is None:
                    continue

                out_path = _safe_output_path(staging, safe_name)
                if out_path is None:
                    continue

                # كتابة الملف
                out_path.parent.mkdir(parents=True, exist_ok=True)
                out_path.write_bytes(content_bytes)

                sha256 = hashlib.sha256(content_bytes).hexdigest()

                # كاشف الأسرار
                has_secrets = False
                try:
                    detections = detect_secret_patterns(content_str)
                    if detections:
                        has_secrets = True
                        for detection in detections:
                            pending_findings.append(self._make_pending(
                                program_id, evidence_id, safe_name,
                                detection, "secret",
                            ))
                except Exception:
                    pass

                # كاشف المراجع الداخلية
                internal_refs = _find_internal_refs(content_str, program_domain)
                has_internal = bool(internal_refs)
                for ref in internal_refs[:20]:  # حد 20 مرجع لكل ملف
                    pending_findings.append(self._make_pending(
                        program_id, evidence_id, safe_name,
                        {"pattern": "internal_ref", "value": ref[:256], "line": 0},
                        "internal_ref",
                    ))

                extracted_files.append({
                    "source_name": source_name,
                    "safe_name": safe_name,
                    "staging_path": str(out_path),
                    "sha256": sha256,
                    "size_bytes": len(content_bytes),
                    "has_secrets": has_secrets,
                    "has_internal_refs": has_internal,
                })

            # الانتقال من staging إلى output_dir بشكل ذري
            output_dir.parent.mkdir(parents=True, exist_ok=True)
            if output_dir.exists():
                shutil.rmtree(output_dir)
            shutil.copytree(staging, output_dir)

        # تسجيل الملفات في قاعدة البيانات
        registered_files = []
        for f in extracted_files:
            final_path = output_dir / f["safe_name"]
            relative = str(
                final_path.relative_to(self.artifacts_root)
            ).replace("\\", "/")
            file_id = self.db.add_sourcemap_file(
                evidence_id=evidence_id,
                source_name=f["source_name"],
                source_path=relative,
                sha256=f["sha256"],
                size_bytes=f["size_bytes"],
                has_secrets=f["has_secrets"],
                has_internal_refs=f["has_internal_refs"],
                snapshot_id=snapshot_id,
            )
            registered_files.append({"id": file_id, **f})

        return {
            "evidence_id": evidence_id,
            "extracted_files": registered_files,
            "skipped": False,
            "pending_findings": pending_findings,
            "total_bytes": total_bytes,
        }

    @staticmethod
    def _make_pending(
        program_id: int,
        evidence_id: int,
        source_name: str,
        detection: dict,
        kind: str,
    ) -> dict:
        """يُنشئ قاموس pending_finding مع confidence_reasons."""
        pattern = detection.get("pattern", kind)
        line = detection.get("line", 0)
        value_preview = str(detection.get("value", ""))[:64]
        reason_text = "عُثر على {} في {} (سطر {}).".format(
            pattern, source_name[:128], line
        )
        return {
            "program_id": program_id,
            "evidence_id": evidence_id,
            "source_name": source_name,
            "pattern": pattern,
            "line": line,
            "value_preview": value_preview,
            "kind": kind,
            "confidence_reasons": [
                {
                    "taxonomy": "rule_match",
                    "text": reason_text,
                    "weight": 0.4,
                }
            ],
        }

    # ------------------------------------------------------------------
    # اكتشاف رابط Source Map من ملف JS
    # ------------------------------------------------------------------

    @staticmethod
    def find_sourcemap_url(js_content: str) -> str | None:
        """يكتشف رابط Source Map من ملف JavaScript."""
        return _discover_sourcemap_url(js_content)

    # ------------------------------------------------------------------
    # التحقق من وجود evidence في مخزن الأدلة
    # ------------------------------------------------------------------

    def evidence_exists(self, evidence_id: int) -> bool:
        """يتحقق من وجود الدليل في قاعدة البيانات."""
        try:
            evidence = self.db.evidence()
            return any(e["id"] == evidence_id for e in evidence)
        except Exception:
            return False
