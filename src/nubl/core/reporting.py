"""Safe, local-only Markdown reporting for Nubl.

Reports are an index of recorded results and evidence, not a copy of their
payloads.  This module never reads evidence files, follows URLs, sends data,
or turns a candidate into a confirmed outcome implicitly.  Confirmation is
possible only through :func:`review_report`, which requires an explicit human
reviewer and rationale.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Iterable, Mapping
from urllib.parse import urlsplit

_SHA256 = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SAFE_TEXT = re.compile(r"[^\w .,:;()/_-]+", re.UNICODE)
_MAX_ITEMS = 500
_MAX_TEXT = 240


class ReportError(ValueError):
    """Raised when report input is malformed or unsafe."""


class Outcome(str, Enum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    NOT_REPRODUCIBLE = "not_reproducible"
    NEEDS_REVIEW = "needs_review"
    INFORMATIONAL = "informational"


@dataclass(frozen=True)
class EvidenceRef:
    """Non-sensitive evidence pointer.  Content is deliberately absent."""

    evidence_id: str
    sha256: str
    kind: str = ""
    source_ref: str = ""

    def __post_init__(self) -> None:
        _validate_id(self.evidence_id, "evidence_id")
        _validate_hash(self.sha256, "sha256")
        object.__setattr__(self, "kind", _safe_text(self.kind, "kind"))
        object.__setattr__(self, "source_ref", _safe_ref(self.source_ref, "source_ref"))


@dataclass(frozen=True)
class Review:
    reviewer: str
    outcome: Outcome
    rationale: str

    def __post_init__(self) -> None:
        _validate_id(self.reviewer, "reviewer")
        if self.outcome == Outcome.CANDIDATE:
            raise ReportError("المراجعة الصريحة لا تعيد الحالة إلى مرشح؛ استخدم needs_review")
        object.__setattr__(self, "rationale", _safe_text(self.rationale, "rationale", required=True))


@dataclass(frozen=True)
class Report:
    report_id: str
    outcome: Outcome
    result_ref: str | None
    result_sha256: str | None
    rule_ref: str | None
    evidence: tuple[EvidenceRef, ...]
    review: Review | None = None
    generated_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())

    def __post_init__(self) -> None:
        _validate_id(self.report_id, "report_id")
        if self.result_ref is not None:
            _validate_id(self.result_ref, "result_ref")
        if self.result_sha256 is not None:
            _validate_hash(self.result_sha256, "result_sha256")
        if self.rule_ref is not None:
            _validate_id(self.rule_ref, "rule_ref")
        if not self.evidence or len(self.evidence) > _MAX_ITEMS:
            raise ReportError("يجب أن يحتوي التقرير على دليل واحد على الأقل وبحد أقصى 500")
        if self.outcome == Outcome.CONFIRMED and self.review is None:
            raise ReportError("لا يمكن تأكيد التقرير دون مراجعة مستخدم صريحة")
        if self.review is not None and self.review.outcome != self.outcome:
            raise ReportError("حالة المراجعة لا تطابق حالة التقرير")


def _validate_id(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _ID.fullmatch(value):
        raise ReportError(f"{name} غير صالح")
    return value


def _validate_hash(value: Any, name: str) -> str:
    if not isinstance(value, str) or not _SHA256.fullmatch(value):
        raise ReportError(f"{name} يجب أن يكون SHA-256 سداسي عشري")
    return value.lower()


def _safe_text(value: Any, name: str, *, required: bool = False) -> str:
    if not isinstance(value, str):
        raise ReportError(f"{name} يجب أن يكون نصاً")
    if any(ord(c) < 32 and c not in "\t" for c in value):
        raise ReportError(f"{name} يحتوي محارف تحكم غير آمنة")
    text = _SAFE_TEXT.sub("", value).strip()[:_MAX_TEXT]
    if required and not text:
        raise ReportError(f"{name} مطلوب")
    return text


def _safe_ref(value: Any, name: str) -> str:
    if not value:
        return ""
    if not isinstance(value, str) or len(value) > _MAX_TEXT:
        raise ReportError(f"{name} غير صالح")
    parsed = urlsplit(value)
    if parsed.scheme and parsed.scheme not in {"http", "https"}:
        raise ReportError(f"{name} يستخدم مخططاً غير مسموح")
    if parsed.username or parsed.password or "\n" in value or "\r" in value:
        raise ReportError(f"{name} يحتوي بيانات اعتماد أو محارف غير آمنة")
    return _safe_text(value, name)


def _get(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(key, default)
    return getattr(item, key, default)


def _evidence_ref(item: Any) -> EvidenceRef:
    if isinstance(item, EvidenceRef):
        return item
    evidence_id = _get(item, "evidence_id", _get(item, "id"))
    digest = _get(item, "sha256", _get(item, "evidence_sha256"))
    return EvidenceRef(evidence_id, digest, _get(item, "kind", ""), _get(item, "source_ref", _get(item, "source_url", "")))


def build_report(result: Any | None = None, evidence: Iterable[Any] = (), *, report_id: str = "local-report", outcome: Outcome | str | None = None, generated_at: str | None = None) -> Report:
    """Build a report index from a result and/or recorded evidence.

    Any result status/``confirmed`` flag is intentionally ignored for
    confirmation.  New reports are candidates unless an existing user review
    is supplied through :func:`review_report`.
    """
    refs = tuple(_evidence_ref(item) for item in evidence)
    if result is not None:
        refs = refs or tuple(_evidence_ref({"id": i, "sha256": h}) for i, h in zip(
            _get(result, "evidence_ids", ()), _get(result, "evidence_hashes", ())))
    if not refs:
        raise ReportError("لا يمكن إنشاء تقرير بلا مراجع أدلة")
    requested = Outcome(outcome) if outcome is not None else Outcome.CANDIDATE
    if requested == Outcome.CONFIRMED:
        raise ReportError("التأكيد يتطلب review_report ومراجعاً بشرياً")
    result_ref = _get(result, "id") if result is not None else None
    rule_id = _get(result, "rule_id") if result is not None else None
    result_hash = _get(result, "result_sha256") if result is not None else None
    return Report(report_id, requested, result_ref, result_hash, rule_id, refs, None, generated_at or datetime.now(timezone.utc).isoformat())


def review_report(report: Report, *, reviewer: str, outcome: Outcome | str, rationale: str) -> Report:
    """Apply an explicit user review; this is the only confirmation path."""
    reviewed = Review(reviewer, Outcome(outcome), rationale)
    return replace(report, outcome=reviewed.outcome, review=reviewed)


def render_markdown(report: Report) -> str:
    """Render metadata only; sensitive evidence/result content is never copied."""
    lines = ["# Nubl local report", "", f"- Report reference: `{report.report_id}`", f"- Outcome: `{report.outcome.value}`", f"- Generated at: `{report.generated_at}`"]
    if report.result_ref:
        lines.append(f"- Result reference: `{report.result_ref}`")
    if report.result_sha256:
        lines.append(f"- Result SHA-256: `{report.result_sha256}`")
    if report.rule_ref:
        lines.append(f"- Rule reference: `{report.rule_ref}`")
    lines += ["", "## Evidence references", "", "| ID | SHA-256 | Kind | Source reference |", "|---|---|---|---|"]
    for item in report.evidence:
        lines.append(f"| `{item.evidence_id}` | `{item.sha256}` | {item.kind or '-'} | {item.source_ref or '-'} |" )
    lines += ["", "## Review", "", "- Human confirmation is required; this export does not assert a security finding."]
    if report.review:
        lines += [f"- Reviewer: `{report.review.reviewer}`", f"- Reviewed outcome: `{report.review.outcome.value}`", f"- Rationale: {report.review.rationale}"]
    return "\n".join(lines) + "\n"


def export_markdown(report: Report, destination: str | Path | None = None) -> str | Path:
    """Return Markdown or write it locally; never transmits or follows paths."""
    markdown = render_markdown(report)
    if destination is None:
        return markdown
    path = Path(destination).expanduser()
    if path.exists() and path.is_dir():
        raise ReportError("وجهة التصدير مجلد")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(markdown, encoding="utf-8", newline="\n")
    return path


# Explicit aliases for callers using noun-oriented names.
create_report = build_report
export_report = export_markdown
