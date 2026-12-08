"""Offline policy helpers: conservative scope candidates that always need review."""
from __future__ import annotations

import re
from dataclasses import dataclass

from .hosts import normalize_scope_pattern
from .scope_errors import ScopeDenied


_DOMAIN_TOKEN = re.compile(
    r"(?<![A-Za-z0-9_.*-])(?:\*\.)?"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"[A-Za-z]{2,63}\.?",
    re.IGNORECASE,
)
MAX_SCOPE_CANDIDATES = 500


@dataclass(frozen=True)
class ScopeCandidate:
    """A parsed hostname and its source line; it is not an authorization."""

    host: str
    line_number: int


def extract_scope_candidates(policy_text: str) -> list[ScopeCandidate]:
    """Extract unique DNS-looking tokens from plain text for human review only.

    This parser deliberately does not infer in-scope status, interpret policy
    semantics, follow links, or make network requests. Every returned item must
    be reviewed against the original policy before it can be marked in-scope.
    """
    if not isinstance(policy_text, str):
        raise TypeError("يجب تمرير نص السياسة كنص")
    if len(policy_text) > 2_000_000:
        raise ValueError("نص السياسة أكبر من حد المعالجة المحلي (2 MB)")

    seen: set[str] = set()
    candidates: list[ScopeCandidate] = []
    for line_number, line in enumerate(policy_text.splitlines(), start=1):
        for match in _DOMAIN_TOKEN.finditer(line):
            token = match.group(0).rstrip(".")
            try:
                host = normalize_scope_pattern(token)
            except ScopeDenied:
                continue
            if host not in seen:
                seen.add(host)
                candidates.append(ScopeCandidate(host=host, line_number=line_number))
                if len(candidates) > MAX_SCOPE_CANDIDATES:
                    raise ValueError("تجاوزت السياسة حد 500 مرشح نطاق؛ راجعها يدوياً أو قسّم الملف")
    return candidates
