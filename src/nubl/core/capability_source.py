"""Offline validation for new capability-source URLs.

This module validates only new policy provenance metadata.  It never opens a
URL, resolves DNS, authorizes a target, or reads/migrates persisted records.
The validator deliberately has fixed resource bounds: URLs are at most
``MAX_SOURCE_URL_LENGTH`` characters and percent-decoding is inspected for at
most ``MAX_PERCENT_DECODE_DEPTH`` layers.  Every inspected layer is checked for
malformed ``%HH`` escapes, controls/whitespace/backslashes, and ``?``/``#``.
These are input-policy limits, not network or authorization guarantees.
"""
from __future__ import annotations

from urllib.parse import unquote, urlsplit


_ALLOWED_SCHEMES = {"http", "https"}
_DEFAULT_PORTS = {"http": 80, "https": 443}
_HEX = frozenset("0123456789abcdefABCDEF")
# Fixed limits keep validation predictable and prevent decode amplification.
MAX_SOURCE_URL_LENGTH = 2048
MAX_PERCENT_DECODE_DEPTH = 8
_UNSAFE_DECODED = frozenset("\\\r\n\t\x0b\x0c")


def _validate_percent_layer(value: str) -> None:
    """Validate one spelling layer without returning or logging user data."""
    for index, char in enumerate(value):
        if char == "%":
            if index + 2 >= len(value) or value[index + 1] not in _HEX or value[index + 2] not in _HEX:
                raise ValueError("source URL contains invalid percent encoding")
            byte = int(value[index + 1 : index + 3], 16)
            if byte < 0x20 or byte == 0x7F or byte == 0x5C:
                raise ValueError("source URL contains an encoded unsafe character")
    if "?" in value or "#" in value:
        raise ValueError("source URL contains a query or fragment delimiter")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise ValueError("source URL contains invalid control characters")
    if any(char.isspace() for char in value) or _UNSAFE_DECODED.intersection(value):
        raise ValueError("source URL contains whitespace or backslash")


def _validate_percent_encoding(raw: str) -> None:
    """Check malformed escapes and unsafe characters after every decode layer.

    ``unquote`` is intentionally applied one layer at a time.  A fixed depth
    is used rather than ``while``; if more encoded layers remain at the bound,
    validation fails closed instead of silently accepting an uninspected layer.
    """
    current = raw
    for depth in range(MAX_PERCENT_DECODE_DEPTH + 1):
        _validate_percent_layer(current)
        decoded = unquote(current)
        if decoded == current:
            return
        current = decoded
        if depth == MAX_PERCENT_DECODE_DEPTH:
            raise ValueError("source URL percent-decoding depth exceeded")


def _explicit_port(netloc: str, scheme: str) -> None:
    """Apply the canonical-port rule without relying on ``urlsplit.port``."""
    if ":" not in netloc:
        return
    if netloc.count(":") != 1:
        raise ValueError("source URL authority is malformed")
    port_text = netloc.rsplit(":", 1)[1]
    if port_text != str(_DEFAULT_PORTS[scheme]):
        raise ValueError("source URL must use the canonical default port")


def validate_policy_source_url(value: object) -> str:
    """Return a trimmed, strictly validated HTTP(S) provenance URL.

    New values must be lowercase HTTP(S), ASCII DNS-hosted, credential-free,
    query/fragment-free URLs with no unsafe character revealed at any of the
    bounded percent-decoding layers.  Explicit ports must be the scheme's
    decimal default.  The original spelling (apart from outer whitespace) is
    returned; no canonicalization, fetch, DNS lookup, authorization, or
    migration is performed.  Existing persisted rows are outside this
    function's read path and retain their historical spelling.
    """
    if not isinstance(value, str):
        raise ValueError("source URL must be text")
    raw = value.strip()
    if not raw:
        raise ValueError("source URL is empty")
    if len(raw) > MAX_SOURCE_URL_LENGTH:
        raise ValueError("source URL exceeds the maximum length")
    _validate_percent_encoding(raw)

    # urlsplit lowercases schemes, so inspect the raw prefix first.
    if "://" not in raw:
        raise ValueError("source URL must be an HTTP(S) URL")
    raw_scheme, _ = raw.split("://", 1)
    if raw_scheme not in _ALLOWED_SCHEMES:
        raise ValueError("source URL must use lowercase HTTP or HTTPS")

    try:
        parsed = urlsplit(raw)
        parsed.port  # force malformed numeric ports to fail closed
    except ValueError as exc:
        raise ValueError("source URL is malformed") from exc

    if parsed.scheme != raw_scheme or parsed.scheme not in _ALLOWED_SCHEMES:
        raise ValueError("source URL must use lowercase HTTP or HTTPS")
    if not parsed.hostname or parsed.username is not None or parsed.password is not None:
        raise ValueError("source URL must not contain credentials")
    if any(ord(char) > 0x7F for char in parsed.hostname):
        raise ValueError("source URL hostname must be ASCII; IDNA is not enabled")
    _explicit_port(parsed.netloc, parsed.scheme)

    from nubl.core.hosts import normalize_host

    try:
        normalize_host(parsed.hostname)
    except Exception as exc:
        raise ValueError("source URL hostname is invalid") from exc
    return raw
