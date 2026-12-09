"""Best-effort, deterministic redaction for text shared as evidence."""

from __future__ import annotations

import json
import re
from typing import Any, Final

DEFAULT_REPLACEMENT: Final[str] = "[REDACTED]"

_SENSITIVE_KEY = r"(?:password|passphrase|token|api[_-]?key|[A-Za-z0-9_-]*(?:token|secret))"
_SENSITIVE_KEY_RE = re.compile(rf"(?i)^{_SENSITIVE_KEY}$")
_HEADER_RE = re.compile(
    r"(?im)^(?P<prefix>[ \t]*(?P<name>authorization|cookie|set-cookie)[ \t]*:[ \t]*)"
    r"(?P<value>[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)"
)
_JSON_FIELD_RE = re.compile(
    rf"(?P<prefix>[\"'](?P<key>{_SENSITIVE_KEY})[\"']\s*:\s*)"
    rf"(?P<value>\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|(?![\"'])[^,}}\]\r\n]+)",
    re.IGNORECASE,
)
_JSON_UNTERMINATED_QUOTED_FIELD_RE = re.compile(
    rf"(?P<prefix>[\"'](?P<key>{_SENSITIVE_KEY})[\"']\s*:\s*)"
    r"(?P<quote>[\"'])"
    r"(?:(?:\\.)|(?! (?P=quote))[^\\])*\Z".replace("(?! (?P=quote))", "(?!(?P=quote))"),
    re.IGNORECASE,
)
_JSON_COMPOSITE_FALLBACK_RE = re.compile(
    rf"(?P<prefix>[\"'](?P<key>{_SENSITIVE_KEY})[\"']\s*:\s*)"
    r"(?P<value>[\[{])[\s\S]*\Z",
    re.IGNORECASE,
)
_FORM_FIELD_RE = re.compile(
    rf"(?P<prefix>(?<![A-Za-z0-9_-])(?P<key>{_SENSITIVE_KEY})[ \t]*=[ \t]*)"
    rf"(?P<value>[^&\r\n]*)",
    re.IGNORECASE,
)


def _sensitive(key: Any) -> bool:
    return isinstance(key, str) and bool(_SENSITIVE_KEY_RE.fullmatch(key))


def _redact_json(value: Any, replacement: str) -> Any:
    if isinstance(value, dict):
        return {
            key: (replacement if _sensitive(key) else _redact_json(item, replacement))
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [_redact_json(item, replacement) for item in value]
    return value


def _redact_json_documents(text: str, replacement: str) -> str:
    """Replace complete JSON documents, including nested composite values.

    ``raw_decode`` deliberately stops at the end of a valid value, so a JSON
    object followed by form data can still be handled without guessing where a
    nested object ends.  Failed parses are left for the conservative fallback.
    """
    decoder = json.JSONDecoder()
    pieces: list[str] = []
    cursor = 0
    index = 0
    while index < len(text):
        if text[index] not in "[{":
            index += 1
            continue
        try:
            value, end = decoder.raw_decode(text[index:])
        except (TypeError, ValueError):
            index += 1
            continue
        pieces.append(text[cursor:index])
        pieces.append(
            json.dumps(_redact_json(value, replacement), ensure_ascii=False, separators=(",", ":"))
        )
        cursor = index + end
        index = cursor
    pieces.append(text[cursor:])
    return "".join(pieces)


def _redact_cookie(value: str, replacement: str, name: str) -> str:
    # A folded header is opaque input: retaining any continuation would risk
    # exposing a value that is not separated by a reliable cookie delimiter.
    if "\n" in value or "\r" in value:
        return replacement

    parts = value.split(";")
    nonempty = [part.strip() for part in parts if part.strip()]
    if not nonempty:
        return value

    # Cookie has no safe representation for a nameless token (e.g. SECRET),
    # nor for a mixed list containing one.  Drop the complete header instead.
    if name == "cookie" and any("=" not in part for part in nonempty):
        return replacement
    if "=" not in nonempty[0]:
        return replacement

    redacted: list[str] = []
    for part in parts:
        stripped = part.strip()
        if not stripped:
            redacted.append(part)
            continue
        if "=" not in stripped:
            # Set-Cookie flags such as HttpOnly are safe to retain.
            redacted.append(part)
            continue
        key, _separator, _secret = stripped.partition("=")
        if not key.strip():
            return replacement
        leading = part[: len(part) - len(part.lstrip())]
        trailing = part[len(part.rstrip()):]
        redacted.append(f"{leading}{key}={replacement}{trailing}")
    return ";".join(redacted)


def _redact_header(match: re.Match[str], replacement: str) -> str:
    prefix = match.group("prefix")
    name = match.group("name").lower()
    value = match.group("value")
    if name == "authorization":
        return f"{prefix}{replacement}"
    return f"{prefix}{_redact_cookie(value, replacement, name)}"


_PLAIN_HEADER_RE = re.compile(r"^[ \t]*[!#$%&'*+.^_`|~0-9A-Za-z-]+[ \t]*:")


def _redact_headers(text: str, replacement: str) -> str:
    """Redact sensitive headers, hiding a bare value after an empty header."""
    pieces: list[str] = []
    cursor = 0
    for match in _HEADER_RE.finditer(text):
        pieces.append(text[cursor:match.start()])
        pieces.append(_redact_header(match, replacement))
        cursor = match.end()

        # A bare line after ``Authorization:`` is not an RFC-folded header,
        # but is still very plausibly its value.  Consume it conservatively;
        # never consume a recognizable header or a blank line.
        if match.group("name").lower() == "authorization" and not match.group("value"):
            line_start = cursor
            if text.startswith("\r\n", line_start):
                line_start += 2
                line_end = text.find("\r\n", line_start)
                if line_end < 0:
                    line_end = len(text)
                candidate = text[line_start:line_end]
                if candidate and not _PLAIN_HEADER_RE.match(candidate):
                    pieces.append("\r\n")
                    cursor = line_end + 2
            elif text.startswith("\n", line_start):
                line_start += 1
                line_end = text.find("\n", line_start)
                if line_end < 0:
                    line_end = len(text)
                candidate = text[line_start:line_end]
                if candidate and not _PLAIN_HEADER_RE.match(candidate):
                    pieces.append("\n")
                    cursor = line_end + 1
    pieces.append(text[cursor:])
    return "".join(pieces)


def _redact_payload_fields(text: str, replacement: str) -> str:
    json_replacement = json.dumps(replacement, ensure_ascii=False)

    def composite_field(match: re.Match[str]) -> str:
        # A malformed composite has no reliable end boundary.  Redacting only
        # its opening token would leave an untrusted tail exposed, so fail
        # closed by hiding the remainder of the payload.  Complete JSON has
        # already been parsed and rewritten by _redact_json_documents.
        return f"{match.group('prefix')}{json_replacement}"

    def json_field(match: re.Match[str]) -> str:
        value = match.group("value")
        if value[:1] == "'":
            return f"{match.group('prefix')}'{replacement}'"
        return f"{match.group('prefix')}{json_replacement}"

    text = _JSON_UNTERMINATED_QUOTED_FIELD_RE.sub(
        lambda m: f"{m.group('prefix')}{json_replacement}", text, count=1
    )
    text = _JSON_COMPOSITE_FALLBACK_RE.sub(composite_field, text, count=1)
    text = _JSON_FIELD_RE.sub(json_field, text)
    return _FORM_FIELD_RE.sub(lambda m: f"{m.group('prefix')}{replacement}", text)


def redact(text: str, *, replacement: str = DEFAULT_REPLACEMENT) -> str:
    """Return *text* with a bounded set of common secret values replaced."""
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not isinstance(replacement, str):
        raise TypeError("replacement must be a string")
    if not replacement or "\r" in replacement or "\n" in replacement:
        raise ValueError("replacement must be non-empty and single-line")

    redacted = _redact_headers(text, replacement)
    redacted = _redact_json_documents(redacted, replacement)
    return _redact_payload_fields(redacted, replacement)


def redact_text(text: str, *, replacement: str = DEFAULT_REPLACEMENT) -> str:
    return redact(text, replacement=replacement)


__all__ = ["DEFAULT_REPLACEMENT", "redact", "redact_text"]
