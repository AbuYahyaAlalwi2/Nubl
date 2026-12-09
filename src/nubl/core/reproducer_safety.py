"""Static checks for local, non-destructive reproduction steps.

This module never executes a step, opens a socket, resolves a host, or reads
from the filesystem. It only classifies caller-provided text conservatively.
It is a review aid, not an authorization mechanism or a sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Any, Iterable, Mapping

MAX_STEPS = 100
MAX_STEP_LENGTH = 4096


@dataclass(frozen=True)
class ReproducerIssue:
    """One reason a proposed step needs rejection or human review."""

    step_index: int
    code: str
    message: str


@dataclass(frozen=True)
class ReproducerSafetyReport:
    """Deterministic, indicator-based result requiring human review."""

    no_detected_indicators: bool
    issues: tuple[ReproducerIssue, ...]
    checked_steps: int


# Deliberately conservative: a false positive should cause review, not execution.
_NETWORK = re.compile(
    r"(?:https?://|ftp://|\b(?:curl|wget|Invoke-WebRequest|nc|netcat|socat|telnet|ssh|scp|sftp|nslookup|dig|ping)\b|\b(?:socket|requests\.|urllib\.)\b)",
    re.IGNORECASE,
)
_DESTRUCTIVE = re.compile(
    r"(?:\b(?:rm|rmdir|del|erase|format|shutdown|reboot|kill|taskkill|dd)\b|(?:DROP|TRUNCATE|DELETE)\s+(?:FROM|TABLE|DATABASE)\b|\b(?:git\s+reset\s+--hard|git\s+clean\s+-fd)\b)",
    re.IGNORECASE,
)
_SECRET = re.compile(
    r"(?:\b(?:api[_-]?key|token|secret|password|passwd|authorization|cookie)\b\s*[:=]\s*[^\s,;]+|(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}))",
    re.IGNORECASE,
)
_SHELL_CONTROL = re.compile(
    r"(?:[;&|`]|\$\(|(?:^|\s)(?:\d+\s*)?(?:>>?|<<?)\s*|\b(?:powershell|cmd(?:\.exe)?|bash|sh|zsh)\b)",
    re.IGNORECASE,
)
_EMBEDDED_CODE = re.compile(
    r"\b(?:python(?:\d+(?:\.\d+)?)?|perl|ruby|node)\s+(?:-c|-e)\b",
    re.IGNORECASE,
)


def _step_text(step: Any) -> str:
    if isinstance(step, str):
        return step
    if isinstance(step, Mapping):
        value = step.get("command", step.get("text"))
        if isinstance(value, str):
            return value
    return ""


def validate_reproducer_steps(steps: Iterable[Any]) -> ReproducerSafetyReport:
    """Validate steps without executing them.

    ``steps`` must be an iterable of strings or mappings containing ``command``
    or ``text``; a top-level string, mapping, ``None``, or other non-iterable is
    rejected with ``TypeError`` rather than being treated as a sequence of
    characters or keys. Unknown shapes, empty steps, oversized input, shell
    control syntax, embedded code, network indicators, destructive commands,
    and credential-looking values are rejected. The function consumes at most
    ``MAX_STEPS + 1`` items.

    The returned flag means only that these specific indicators were not found;
    it is not a safety guarantee, execution permission, or a substitute for
    human review.
    """

    if steps is None or isinstance(steps, (str, bytes, bytearray, Mapping)):
        raise TypeError("steps must be an iterable of step strings or mappings, not a top-level scalar")
    try:
        iterator = iter(steps)
    except TypeError as exc:
        raise TypeError("steps must be an iterable of step strings or mappings") from exc

    issues: list[ReproducerIssue] = []
    checked = 0
    for index, step in enumerate(iterator):
        if index >= MAX_STEPS:
            issues.append(ReproducerIssue(index, "step_count_limit", "too many steps"))
            break
        checked += 1
        text = _step_text(step)
        if not text or not text.strip():
            issues.append(ReproducerIssue(index, "invalid_step", "step must contain non-empty text"))
            continue
        if len(text) > MAX_STEP_LENGTH:
            issues.append(ReproducerIssue(index, "step_length_limit", "step exceeds the length limit"))
            continue
        checks = (
            (_NETWORK, "network_indicator", "step appears to perform or request network access"),
            (_DESTRUCTIVE, "destructive_indicator", "step appears destructive or state-changing"),
            (_SECRET, "secret_indicator", "step appears to contain a secret or credential"),
            (_SHELL_CONTROL, "shell_control", "shell execution or command chaining requires review"),
            (_EMBEDDED_CODE, "embedded_code", "embedded interpreter code requires review"),
        )
        for pattern, code, message in checks:
            if pattern.search(text):
                issues.append(ReproducerIssue(index, code, message))

    return ReproducerSafetyReport(
        no_detected_indicators=not issues,
        issues=tuple(issues),
        checked_steps=checked,
    )
