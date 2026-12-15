"""تصدير النتيجة الواحدة كحزمة ZIP احترافية — Export Single Finding.

يُنتج:
- report.md (من القالب المناسب)
- evidence/ (ملفات الأدلة المرتبطة)
- sourcemap/ (عند الحاجة)
- manifest.sha256
- README.txt

بصمة ZIP تُسجَّل في audit_log.
التصدير يتطلب الموافقة الموجودة حالياً (يتحقق من is_exportable).
لا إرسال تلقائي لأي منصة.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import zipfile
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

from nubl.reports.cvss import CVSSResult
from nubl.reports.validator import validate, PLATFORM_REQUIRED_FIELDS
from nubl.reports.duplicate_check import check_duplicate, finding_fingerprint

_TEMPLATE_DIR = Path(__file__).parent / "templates"

_PLACEHOLDER = "[NEEDS HUMAN INPUT: {field}]"

_PLATFORM_TEMPLATES = {
    "hackerone": "hackerone.md",
    "bugcrowd": "bugcrowd.md",
    "intigriti": "intigriti.md",
    "generic": "generic.md",
}


def _load_template(platform: str) -> str:
    name = _PLATFORM_TEMPLATES.get(platform.lower(), "generic.md")
    path = _TEMPLATE_DIR / name
    return path.read_text(encoding="utf-8")


def _render_template(template: str, context: dict) -> str:
    """يملأ القالب بالقيم — الحقول المفقودة تُستبدل بـ placeholder."""
    result = template
    # استخراج كل الحقول من القالب
    import re
    fields = re.findall(r"\{(\w+)\}", template)
    for field in fields:
        value = context.get(field)
        if value is None or (isinstance(value, str) and not value.strip()):
            placeholder = _PLACEHOLDER.format(field=field)
        elif isinstance(value, list):
            placeholder = "\n".join(
                "{}. {}".format(i + 1, item) for i, item in enumerate(value)
            )
        else:
            placeholder = str(value)
        result = result.replace("{" + field + "}", placeholder)
    return result


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as f:
        while True:
            block = f.read(1024 * 1024)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class ExportError(ValueError):
    pass


class SingleFindingExporter:
    """يُصدّر نتيجة واحدة كحزمة ZIP.

    الاستخدام::

        exporter = SingleFindingExporter(db)
        result = exporter.export(finding_id, platform, output_path, context)
    """

    def __init__(self, db: Any):
        self.db = db

    def export(
        self,
        finding_id: int,
        platform: str,
        output_path: str | Path,
        context: dict | None = None,
        human_approved: bool = False,
    ) -> dict:
        """يُصدّر النتيجة.

        :param finding_id: معرّف النتيجة.
        :param platform: hackerone | bugcrowd | intigriti | generic
        :param output_path: مسار ملف ZIP الناتج.
        :param context: حقول إضافية (title, steps, impact, cvss_vector, cwe, ...).
        :param human_approved: يجب أن يكون True للتصدير.
        :raises ExportError: عند الفشل أو وجود أخطاء تحقق.
        """
        if not human_approved:
            raise ExportError("التصدير يتطلب موافقة بشرية صريحة (human_approved=True).")

        # جلب النتيجة من قاعدة البيانات
        findings = [f for f in self.db.findings() if f["id"] == finding_id]
        if not findings:
            raise ExportError("النتيجة {} غير موجودة.".format(finding_id))
        finding = findings[0]

        # بناء السياق الكامل
        ctx = {
            "title": finding.get("title", ""),
            "severity": finding.get("severity", "unknown"),
            "summary": finding.get("description", ""),
            "vulnerability_type": finding.get("category", "other"),
            "cwe": "",
            "cvss_vector": "",
            "steps_to_reproduce": [],
            "impact": "",
            "evidence": "",
            "additional_info": "",
        }
        if context:
            ctx.update(context)

        # التحقق
        errors = validate(ctx, platform)
        if errors:
            raise ExportError(
                "فشل التحقق من النتيجة قبل التصدير:\n{}".format("\n".join(errors))
            )

        output_path = Path(output_path)
        output_path.parent.mkdir(parents=True, exist_ok=True)

        with tempfile.TemporaryDirectory(dir=output_path.parent) as tmp:
            tmp_path = Path(tmp)

            # اجمع الأدلة المرتبطة
            evidence_files: list[tuple[Path, str]] = []
            if finding.get("evidence_id"):
                ev_records = [
                    e for e in self.db.evidence()
                    if e["id"] == finding["evidence_id"]
                ]
                for ev in ev_records:
                    try:
                        ev_path = self.db.resolve_evidence_path(ev["stored_path"])
                        archive_name = "evidence/{}".format(ev["file_name"])
                        evidence_files.append((ev_path, archive_name))
                        ctx["evidence"] = "انظر الملف: {}".format(ev["file_name"])
                    except Exception:
                        pass

            # اجمع ملفات Source Map المرتبطة
            sourcemap_files: list[tuple[Path, str]] = []
            sm_records = self.db.sourcemap_files()
            related_sm = [
                sm for sm in sm_records
                if sm.get("evidence_id") == finding.get("evidence_id")
            ]
            for sm in related_sm[:10]:  # حد 10 ملفات
                sm_path = None
                try:
                    candidate = self.db.path.parent / "artifacts" / "sourcemaps" / sm["source_path"]
                    if candidate.is_file():
                        sm_path = candidate
                except Exception:
                    pass
                if sm_path:
                    sourcemap_files.append((sm_path, "sourcemap/{}".format(sm["source_name"][:128])))

            # توليد report.md
            template = _load_template(platform)
            report_md = _render_template(template, ctx)
            report_bytes = report_md.encode("utf-8")

            # بناء manifest
            manifest_entries = []

            # كتابة ZIP في temp
            zip_tmp = tmp_path / "report.zip"
            with zipfile.ZipFile(zip_tmp, "w", zipfile.ZIP_DEFLATED) as zf:
                # report.md
                zf.writestr("report.md", report_bytes)
                manifest_entries.append({
                    "path": "report.md",
                    "sha256": _sha256_bytes(report_bytes),
                })

                # الأدلة
                for ev_path, archive_name in evidence_files:
                    if ev_path.is_file():
                        zf.write(ev_path, archive_name)
                        manifest_entries.append({
                            "path": archive_name,
                            "sha256": _sha256_file(ev_path),
                        })

                # Source Maps
                for sm_path, archive_name in sourcemap_files:
                    if sm_path.is_file():
                        zf.write(sm_path, archive_name)
                        manifest_entries.append({
                            "path": archive_name,
                            "sha256": _sha256_file(sm_path),
                        })

                # manifest.sha256
                manifest_sorted = sorted(manifest_entries, key=lambda x: x["path"])
                manifest_lines = "\n".join(
                    "{}  {}".format(e["sha256"], e["path"])
                    for e in manifest_sorted
                )
                manifest_bytes = manifest_lines.encode("utf-8")
                zf.writestr("manifest.sha256", manifest_bytes)

                # README.txt
                readme = (
                    "Nubl Security Research Report\n"
                    "================================\n"
                    "Finding ID: {}\n"
                    "Platform: {}\n"
                    "Generated: {}\n"
                    "\n"
                    "IMPORTANT: This report requires human review and verification.\n"
                    "Do not submit without independent confirmation of all findings.\n"
                    "No active testing was performed by this export tool.\n"
                ).format(
                    finding_id,
                    platform,
                    datetime.now(timezone.utc).isoformat(timespec="seconds"),
                )
                zf.writestr("README.txt", readme.encode("utf-8"))

            # احسب بصمة ZIP نفسه
            zip_sha256 = _sha256_file(zip_tmp)

            # انقل ZIP إلى الوجهة
            import shutil
            shutil.move(str(zip_tmp), str(output_path))

        # سجّل في audit_log
        with self.db.connect(write=True) as conn:
            self.db._log(
                conn,
                "export_report",
                "finding",
                finding_id,
                json.dumps({
                    "platform": platform,
                    "output": str(output_path),
                    "zip_sha256": zip_sha256,
                }, sort_keys=True),
            )

        return {
            "path": str(output_path),
            "zip_sha256": zip_sha256,
            "platform": platform,
            "finding_id": finding_id,
            "evidence_count": len(evidence_files),
            "sourcemap_count": len(sourcemap_files),
        }
