"""Candidate-only, metadata-only report text generation.

This module deliberately does not write files or send reports.  It produces a
small Markdown candidate manifest from validated identifiers and digests only.
Redaction is not a security boundary, and this module does not claim to produce
a complete report.
"""
from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from datetime import datetime, timezone
import re
from typing import Any, Iterable, Mapping


class ReportExportError(ValueError):
    """Raised when report input is invalid or exceeds the safe item limit."""


_SHA256 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_RULE_REF = re.compile(
    r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}"
    r"(?:@[A-Za-z0-9][A-Za-z0-9_.:-]{0,127})?\Z"
)
# generated_at is intentionally narrower than datetime.fromisoformat: no
# whitespace, alternate separators, offsets, or Z aliases are accepted.
_GENERATED_AT = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,6})?\+00:00\Z"
)
_MAX_ITEMS = 500


@dataclass(frozen=True)
class EvidenceReference:
    """A validated evidence identifier and digest.

    Source paths, URLs, arbitrary metadata, and ``kind`` are intentionally not
    retained.  ``kind`` remains as a compatibility field but is always empty.
    """

    evidence_id: str
    sha256: str
    kind: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "evidence_id", _require_id(self.evidence_id, "evidence_id"))
        object.__setattr__(self, "sha256", _require_hash(self.sha256, "sha256"))
        if not isinstance(self.kind, str) or any(ord(c) < 32 and c not in "\t" for c in self.kind):
            raise ReportExportError("kind يحتوي محارف غير آمنة")
        # Do not preserve potentially sensitive/free-form metadata, even in
        # the in-memory object where a caller could later render it.
        object.__setattr__(self, "kind", "")


@dataclass(frozen=True)
class LocalReport:
    """A candidate-only metadata manifest; it is not a complete report."""

    report_id: str
    result_id: str | None
    rule_ref: str | None
    result_sha256: str | None
    evidence: tuple[EvidenceReference, ...]
    generated_at: str
    status: str = "candidate"

    def __post_init__(self) -> None:
        object.__setattr__(self, "report_id", _require_id(self.report_id, "report_id"))
        if self.result_id is not None:
            object.__setattr__(self, "result_id", _require_id(self.result_id, "result_id"))
        if self.rule_ref is not None and (
            not isinstance(self.rule_ref, str) or not _RULE_REF.fullmatch(self.rule_ref)
        ):
            raise ReportExportError("rule_ref غير صالح")
        if self.result_sha256 is not None:
            object.__setattr__(
                self, "result_sha256", _require_hash(self.result_sha256, "result_sha256")
            )
        object.__setattr__(self, "generated_at", _require_generated_at(self.generated_at))
        if self.status != "candidate":
            raise ReportExportError("التصدير التجريبي لا ينشئ حالة مؤكدة")
        if not isinstance(self.evidence, tuple) or not self.evidence:
            raise ReportExportError("يجب أن يحتوي التقرير على دليل واحد على الأقل")
        if len(self.evidence) > _MAX_ITEMS:
            raise ReportExportError("يجب أن يحتوي التقرير على دليل واحد على الأقل وبحد أقصى 500")
        if any(not isinstance(item, EvidenceReference) for item in self.evidence):
            raise ReportExportError("مراجع الأدلة غير صالحة")


def _get(item: Any, key: str, default: Any = None) -> Any:
    """Read only declared mapping/dataclass fields; never invoke arbitrary attrs."""
    if isinstance(item, Mapping):
        return item.get(key, default)
    if is_dataclass(item) and not isinstance(item, type):
        declared = {field.name for field in fields(item)}
        return getattr(item, key) if key in declared else default
    return default


def _require_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ReportExportError(f"{name} غير صالح")
    return value


def _require_hash(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ReportExportError(f"{name} يجب أن يكون SHA-256 سداسي عشري")
    return value.lower()


def _require_generated_at(value: Any) -> str:
    """Require the exact canonical, explicit UTC form emitted by the factory."""
    if not isinstance(value, str) or not _GENERATED_AT.fullmatch(value):
        raise ReportExportError("generated_at يجب أن يكون وقت UTC معيارياً")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ReportExportError("generated_at يجب أن يكون وقت UTC صالحاً") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timezone.utc.utcoffset(None):
        raise ReportExportError("generated_at يجب أن يكون بتوقيت UTC")
    if parsed.isoformat() != value:
        raise ReportExportError("generated_at يجب أن يكون بصيغة UTC معيارية")
    return value


def _reference(item: Any) -> EvidenceReference:
    if isinstance(item, EvidenceReference):
        return item
    if not isinstance(item, Mapping) and not (is_dataclass(item) and not isinstance(item, type)):
        raise ReportExportError("مرجع الدليل يجب أن يكون مخططاً معروفاً")
    evidence_id = _get(item, "evidence_id")
    if evidence_id is None:
        evidence_id = _get(item, "id")
    digest = _get(item, "sha256")
    if digest is None:
        digest = _get(item, "evidence_sha256")
    return EvidenceReference(evidence_id, digest, _get(item, "kind", ""))


def _bounded_references(evidence: Iterable[Any]) -> tuple[EvidenceReference, ...]:
    try:
        iterator = iter(evidence)
    except (TypeError, ValueError) as exc:
        raise ReportExportError("evidence يجب أن يكون قابلاً للتكرار") from exc
    refs: list[EvidenceReference] = []
    try:
        for item in iterator:
            if len(refs) >= _MAX_ITEMS:
                raise ReportExportError("عدد مراجع الأدلة يتجاوز الحد الأقصى 500")
            refs.append(_reference(item))
    except ReportExportError:
        raise
    except Exception as exc:
        raise ReportExportError("تعذر قراءة مراجع الأدلة بأمان") from exc
    return tuple(refs)


def build_local_report(
    result: Any | None = None,
    evidence: Iterable[Any] = (),
    *,
    report_id: str = "local-report",
) -> LocalReport:
    """Build a candidate manifest from validated metadata only."""
    refs = _bounded_references(evidence)
    if result is not None and not refs:
        ids = _get(result, "evidence_ids", ())
        hashes = _get(result, "evidence_hashes", ())
        if not isinstance(ids, (list, tuple)) or not isinstance(hashes, (list, tuple)) or len(ids) != len(hashes):
            raise ReportExportError("مراجع أدلة النتيجة ناقصة أو غير متطابقة")
        if len(ids) > _MAX_ITEMS:
            raise ReportExportError("عدد مراجع الأدلة يتجاوز الحد الأقصى 500")
        refs = tuple(EvidenceReference(item_id, digest) for item_id, digest in zip(ids, hashes))
    if not refs:
        raise ReportExportError("لا يمكن إنشاء تقرير بلا مراجع أدلة")

    result_id = _get(result, "id") if result is not None else None
    rule_id = _get(result, "rule_id") if result is not None else None
    rule_version = _get(result, "rule_version") if result is not None else None
    rule_ref = None
    if rule_id is not None:
        rule_ref = str(rule_id)
        if rule_version is not None:
            rule_ref = f"{rule_ref}@{rule_version}"
    result_hash = _get(result, "result_sha256") if result is not None else None
    return LocalReport(
        report_id=report_id,
        result_id=result_id,
        rule_ref=rule_ref,
        result_sha256=result_hash,
        evidence=refs,
        generated_at=datetime.now(timezone.utc).isoformat(),
    )


def render_markdown(report: LocalReport) -> str:
    """Render candidate metadata text only; never writes or sends anything."""
    if not isinstance(report, LocalReport):
        raise ReportExportError("report غير صالح")
    lines = [
        "# Nubl experimental local report",
        "",
        "> **Candidate metadata only:** This is not a complete report, does not confirm a finding, and is not submitted automatically.",
        "> **Privacy warning:** Identifiers and hashes may themselves be sensitive. Inspect all text before sharing; Redaction is not a guarantee.",
        "",
        f"- Report reference: `{report.report_id}`",
        f"- Status: `{report.status}`",
        f"- Generated at: `{report.generated_at}`",
    ]
    if report.result_id:
        lines.append(f"- Result reference: `{report.result_id}`")
    if report.result_sha256:
        lines.append(f"- Result SHA-256: `{report.result_sha256}`")
    if report.rule_ref:
        lines.append(f"- Rule reference: `{report.rule_ref}`")
    lines += ["", "## Evidence references", "", "| ID | SHA-256 |", "|---|---|"]
    for item in report.evidence:
        lines.append(f"| `{item.evidence_id}` | `{item.sha256}` |")
    lines += ["", "Evidence payloads and source fields are not included; identifiers and hashes may contain or reveal sensitive information.", ""]
    return "\n".join(lines)


def export_markdown(report: LocalReport) -> str:
    """Return candidate Markdown text; file destinations are intentionally unsupported."""
    return render_markdown(report)


create_report = build_local_report
export_report = export_markdown

__all__ = [
    "EvidenceReference", "LocalReport", "ReportExportError",
    "build_local_report", "create_report", "render_markdown",
    "export_markdown", "export_report",
]
