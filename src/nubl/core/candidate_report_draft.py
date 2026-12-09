"""Pure, local-only Bug Bounty report draft generation.

This module returns bounded Markdown text and has no filesystem, process, database,
or network side effects.  It deliberately produces an *unconfirmed draft* only:
status/confirmation fields from a candidate result are never trusted, and no
submission or redaction guarantee is implied.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Mapping


class DraftError(ValueError):
    """Raised when draft input is malformed, unsafe, or too large."""


MAX_DRAFT_CHARS = 12_000
MAX_FIELD_CHARS = 1_500
MAX_SCRUB_INPUT_CHARS = 64_000
MAX_LIST_ITEMS = 20
MAX_REFERENCE_ITEMS = 50

_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_SHA256_RE = re.compile(r"\A[0-9a-fA-F]{64}\Z")
_SECRET_ASSIGNMENT_RE = re.compile(
    r'''(?ix)
    (?<![a-z0-9_-])
    (?P<key_quote>["']?)
    (?P<key>authorization|cookie|set-cookie|password|passphrase|token|
        api[_-]?key|x-(?:a|\\u0061)pi-key|secret|access[_-]?key|private[_-]?key)
    (?P=key_quote)
    (?P<sep>\s*[:=]\s*)
    (?P<value>
        "(?:\\.|[^"\\])*"
        |'(?:\\.|[^'\\])*'
        |[^\s,;}\]]+
    )'''
)
_COOKIE_HEADER_RE = re.compile(r"(?im)(?P<key>set-cookie|cookie)(?P<sep>\s*:\s*).*$")
_SECRET_KEY_RE = re.compile(
    r"(?ix)(?:authorization|cookie|set-cookie|password|passphrase|token|"
    r"api[_-]?key|secret|access[_-]?key|private[_-]?key)"
)
_STRUCTURED_CONTAINER_RE = re.compile(
    r"(?is)(?:[\"']?headers[\"']?|[\"']?cookies?[\"']?)\s*[:=]\s*(?:\{|\[)"
)
_HEADER_LINE_RE = re.compile(r"(?im)^\s*x-api-key\s*:\s*")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[^\s,;]+")
_BASIC_RE = re.compile(r"(?i)\bBasic\s+[^\s,;]+")
_CREDENTIAL_URL_RE = re.compile(r"(?i)(https?://)([^/@\s]+):([^/@\s]+)@")
_MARKDOWN_SPECIALS_RE = re.compile(r"([\\`*_{}\[\]()<>#+.!|~-])")
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


@dataclass(frozen=True)
class CandidateReportDraft:
    """The rendered draft and its explicit safety limitations."""

    markdown: str
    status: str = "unconfirmed_candidate_draft"
    submitted: bool = False
    redaction_guaranteed: bool = False


def _value(source: Any, key: str, default: Any = "") -> Any:
    # The input contract is an ordinary dict, not an arbitrary Mapping. This
    # avoids invoking overridden methods on hostile dict subclasses.
    return source.get(key, default) if type(source) is dict else default


def _normalize_escaped_layers(value: str) -> str:
    """Expose only obvious escaped syntax for conservative detection.

    This is deliberately not a JSON parser: decoding arbitrary user text could
    change its meaning. Two bounded passes catch JSON/Markdown double escaping
    and Unicode-escaped secret names, after which ambiguous structured input is
    rejected rather than guessed at.
    """
    text = value
    for _ in range(2):
        text = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), text)
        text = text.replace(r'\"', '"').replace(r"\'", "'")
        text = text.replace("\\\\", "\\")
    return text


def _reject_ambiguous_structured_secret(value: str) -> None:
    normalized = _normalize_escaped_layers(value)
    # Containers, nested objects, and escaped JSON cannot be safely scrubbed by
    # a scalar regex; reject before any part of the input reaches the draft.
    if _STRUCTURED_CONTAINER_RE.search(normalized) or _HEADER_LINE_RE.search(normalized) or (
        normalized != value and _SECRET_KEY_RE.search(normalized)
    ):
        raise DraftError(
            "المسودة ترفض مدخلًا مهيكلًا أو ملتبسًا يحتوي مفاتيح أسرار؛ احذفه وأعد الإدخال كملخص آمن"
        )


def _scrub(value: Any, *, limit: int = MAX_FIELD_CHARS) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise DraftError("حقول التقرير النصية يجب أن تكون نصوصاً")
    # Bound the input before any regex or escape normalization can allocate
    # proportional intermediate strings. Truncation happens only after the
    # bounded scrub, so a secret cannot be moved beyond the output cutoff.
    if len(value) > MAX_SCRUB_INPUT_CHARS:
        raise DraftError("حجم النص المدخل يتجاوز الحد المسموح")
    if _CONTROL_RE.search(value):
        raise DraftError("النص يحتوي محارف تحكم غير آمنة")
    try:
        _reject_ambiguous_structured_secret(value)
        text = _BEARER_RE.sub("Bearer [REDACTED]", value)
        text = _BASIC_RE.sub("Basic [REDACTED]", text)
        # Cookie headers may contain several semicolon-separated credentials; the
        # complete field is sensitive and must be removed through its end.
        text = _COOKIE_HEADER_RE.sub(
            lambda match: f"{match.group('key')}{match.group('sep')}[REDACTED]", text
        )
        # This is intentionally one bounded pass, not a fixed-point parser.  It
        # handles only the documented scalar assignment forms; structured or
        # escaped forms are rejected above rather than guessed at with regexes.
        text = _SECRET_ASSIGNMENT_RE.sub(
            lambda match: f"{match.group('key')}{match.group('sep')}[REDACTED]", text
        )
        text = _CREDENTIAL_URL_RE.sub(r"\1[REDACTED]@", text)
    except MemoryError as exc:
        raise DraftError("تعذر تنقيح النص ضمن الذاكرة المتاحة") from exc
    return text.strip()[:limit]


def _md(value: Any, *, limit: int = MAX_FIELD_CHARS) -> str:
    # Newlines become spaces so user text cannot create headings, tables, or
    # additional list items. Escaping is done after secret scrubbing.
    text = _scrub(value, limit=limit).replace("\r", " ").replace("\n", " ")
    return _MARKDOWN_SPECIALS_RE.sub(r"\\\1", text) or "(غير مذكور)"


def _md_normalized(value: str) -> str:
    """Escape text that has already passed the bounded scrubber."""
    text = value.replace("\r", " ").replace("\n", " ")
    return _MARKDOWN_SPECIALS_RE.sub(r"\\\1", text) or "(غير مذكور)"


def _optional_id(value: Any, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise DraftError(f"{name} غير صالح")
    if value == "":
        return ""
    if not _ID_RE.fullmatch(value):
        raise DraftError(f"{name} غير صالح")
    return value


def _references(candidate: Any) -> list[tuple[str, str]]:
    refs = _value(candidate, "evidence", None)
    has_ids = type(candidate) is dict and "evidence_ids" in candidate
    has_hashes = type(candidate) is dict and "evidence_hashes" in candidate
    if has_ids or has_hashes:
        if not (has_ids and has_hashes):
            raise DraftError("evidence_ids و evidence_hashes يجب أن يظهرا معاً")
        ids = candidate["evidence_ids"]
        hashes = candidate["evidence_hashes"]
        if type(ids) is not list or type(hashes) is not list:
            raise DraftError("evidence_ids و evidence_hashes يجب أن تكونا قائمتين")
        if len(ids) != len(hashes):
            raise DraftError("evidence_ids و evidence_hashes يجب أن تكونا متساويتين")
        if refs is not None:
            raise DraftError("لا يجوز الجمع بين evidence و evidence_ids/evidence_hashes")
        refs = [{"id": item_id, "sha256": digest} for item_id, digest in zip(ids, hashes)]
    if refs is None:
        refs = []
    if type(refs) not in (list, tuple):
        raise DraftError("مراجع الأدلة يجب أن تكون قائمة")
    if len(refs) > MAX_REFERENCE_ITEMS:
        raise DraftError("عدد مراجع الأدلة يتجاوز الحد المسموح")
    result: list[tuple[str, str]] = []
    for item in refs:
        if type(item) is not dict:
            raise DraftError("مرجع الدليل يجب أن يكون كائناً معروفاً")
        evidence_id = _optional_id(item.get("evidence_id", item.get("id")), "evidence_id")
        digest = item.get("sha256", item.get("evidence_sha256"))
        if not evidence_id or not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
            raise DraftError("مرجع الدليل أو SHA-256 غير صالح")
        result.append((evidence_id, digest.lower()))
    return result


def _bounded_list(value: Any, name: str) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str) and value == "":
        return []
    if type(value) not in (list, tuple):
        raise DraftError(f"{name} يجب أن تكون قائمة نصوص")
    if len(value) > MAX_LIST_ITEMS:
        raise DraftError(f"عدد عناصر {name} يتجاوز الحد المسموح")
    normalized: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise DraftError(f"عناصر {name} يجب أن تكون نصوصاً")
        text = _scrub(item).strip()
        if text:
            normalized.append(_MARKDOWN_SPECIALS_RE.sub(r"\\\1", text))
    return normalized


def _normalized_scalar(value: Any, name: str) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise DraftError(f"{name} يجب أن يكون نصاً")
    return _scrub(value).strip()


def build_candidate_report_draft(
    user_input: Mapping[str, Any] | None = None,
    candidate: Mapping[str, Any] | None = None,
) -> CandidateReportDraft:
    """Build a local Markdown draft from user fields and optional candidate metadata.

    Candidate metadata is used only as a suggestion.  Its ``status`` and
    ``confirmed`` values are ignored.  At least one user field or candidate
    reference must be present; no evidence payload is read or copied.
    """
    if user_input is not None and type(user_input) is not dict:
        raise DraftError("user_input يجب أن يكون dict عاديًا (وليس Mapping أو dict subclass)")
    if candidate is not None and type(candidate) is not dict:
        raise DraftError("candidate يجب أن يكون dict عاديًا (وليس Mapping أو dict subclass)")
    user = user_input or {}
    result = candidate or {}
    refs = _references(result)

    title_input = _value(user, "title", "")
    summary_input = _value(user, "summary", "")
    title = _normalized_scalar(title_input, "title")
    summary = _normalized_scalar(summary_input, "summary")
    if not title:
        title = _normalized_scalar(_value(result, "title", ""), "candidate title")
    if not summary:
        summary = _normalized_scalar(_value(result, "detail", ""), "candidate detail")
    normalized_fields: dict[str, Any] = {}
    for key in ("impact", "steps", "expected", "actual", "scope"):
        value = _value(user, key, "")
        normalized_fields[key] = _bounded_list(value, key) if type(value) in (list, tuple) else _normalized_scalar(value, key)
    if not any((title, summary, *(field for field in normalized_fields.values() if field), refs)):
        raise DraftError("لا توجد مدخلات كافية لإنشاء مسودة")

    report_id = _optional_id(_value(user, "report_id", "local-bounty-draft"), "report_id")
    result_id = _optional_id(_value(result, "id"), "result_id")
    rule_ref = _optional_id(_value(result, "rule_id"), "rule_id")
    lines = [
        "# Bug Bounty Report Draft",
        "",
        "> **مسودة محلية غير مؤكدة:** لم تُثبت ثغرة، ولم تُرسل هذه المسودة، ولا تمثل موافقة على النطاق أو صحة النتيجة.",
        "> **تنبيه الخصوصية:** التنقيح محافظ وأفضل جهد فقط؛ راجع النص يدويًا قبل مشاركته. قد تبقى أسرار أو بيانات حساسة بصيغ غير معروفة.",
        "",
        f"- Draft reference: `{report_id}`",
        "- Status: `unconfirmed_candidate_draft`",
        "- Submitted: `no`",
    ]
    if result_id:
        lines.append(f"- Candidate result reference: `{result_id}`")
    if rule_ref:
        lines.append(f"- Candidate rule reference: `{rule_ref}`")
    lines += ["", "## Title", "", _md_normalized(title), "", "## Summary", "", _md_normalized(summary)]
    for heading, key in (("Impact", "impact"), ("Steps to reproduce", "steps"), ("Expected result", "expected"), ("Actual result", "actual"), ("Scope / target", "scope")):
        value = normalized_fields[key]
        if type(value) is list:
            items = value
            if items:
                lines += ["", f"## {heading}", ""] + [f"{index}. {item}" for index, item in enumerate(items, 1)]
        elif value:
            lines += ["", f"## {heading}", "", _md_normalized(value)]
    lines += ["", "## Evidence references", ""]
    if refs:
        lines += ["| ID | SHA-256 |", "|---|---|"]
        lines += [f"| `{evidence_id}` | `{digest}` |" for evidence_id, digest in refs]
    else:
        lines.append("(لا توجد مراجع أدلة مُدخلة؛ لا ينبغي اعتبار المسودة مكتملة.)")
    lines += ["", "## Limitations", "", "- This is a local text draft only; it performs no network, shell, file, database, or submission operation.", "- Candidate metadata is unverified and cannot establish exploitability, impact, authorization, or scope.", "- Evidence payloads, URLs, paths, and arbitrary candidate fields are not copied into the draft.", ""]
    markdown = "\n".join(lines)
    if len(markdown) > MAX_DRAFT_CHARS:
        raise DraftError("حجم المسودة يتجاوز الحد المسموح")
    return CandidateReportDraft(markdown=markdown)


create_candidate_report_draft = build_candidate_report_draft

__all__ = ["CandidateReportDraft", "DraftError", "MAX_DRAFT_CHARS", "build_candidate_report_draft", "create_candidate_report_draft"]
