"""Deterministic, offline differential parser laboratory.

The lab compares two deliberately different local interpretations of a tiny
record format.  It is a review aid only: a ``disputed`` result means that the
parsers disagree, not that a vulnerability exists.

Input format (for synthetic fixtures): UTF-8 lines of ``key=value`` records.
No filesystem, network, subprocess, environment, or wall-clock state is used.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from typing import Callable

MAX_INPUT_BYTES = 64 * 1024
MAX_RECORDS = 256
MAX_FIELD_BYTES = 1024
MAX_CASES = 256


@dataclass(frozen=True)
class ParseOutcome:
    """A serializable parser result with no original payload retained."""

    parser: str
    accepted: bool
    records: tuple[tuple[str, str], ...] = ()
    error: str | None = None


@dataclass(frozen=True)
class DifferentialCase:
    """A reviewable comparison; ``status`` is never a security judgement."""

    case_id: str
    payload_sha256: str
    status: str
    left: ParseOutcome
    right: ParseOutcome
    reason: str


@dataclass(frozen=True)
class DifferentialReport:
    """Complete offline report, including only synthetic-payload digests."""

    cases: tuple[DifferentialCase, ...]
    total: int
    disputed: int


def _size_check(payload: bytes) -> str | None:
    if not isinstance(payload, bytes):
        return "input_not_bytes"
    if len(payload) > MAX_INPUT_BYTES:
        return "input_too_large"
    return None


def strict_parser(payload: bytes) -> ParseOutcome:
    """Parse conservatively: strict UTF-8, exact fields, unique keys."""
    error = _size_check(payload)
    if error:
        return ParseOutcome("strict", False, error=error)
    try:
        text = payload.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return ParseOutcome("strict", False, error="invalid_utf8")

    records: list[tuple[str, str]] = []
    keys: set[str] = set()
    for number, line in enumerate(text.split("\n"), start=1):
        if line.endswith("\r"):
            line = line[:-1]
        if not line:
            continue
        if "\x00" in line:
            return ParseOutcome("strict", False, error=f"nul_record_{number}")
        if "=" not in line:
            return ParseOutcome("strict", False, error=f"missing_delimiter_{number}")
        key, value = line.split("=", 1)
        if not key or not value or key != key.strip() or value != value.strip():
            return ParseOutcome("strict", False, error=f"invalid_field_{number}")
        if len(key.encode("utf-8")) > MAX_FIELD_BYTES or len(value.encode("utf-8")) > MAX_FIELD_BYTES:
            return ParseOutcome("strict", False, error=f"field_too_large_{number}")
        if key in keys:
            return ParseOutcome("strict", False, error=f"duplicate_key_{number}")
        keys.add(key)
        records.append((key, value))
        if len(records) > MAX_RECORDS:
            return ParseOutcome("strict", False, error="too_many_records")
    return ParseOutcome("strict", True, tuple(records))


def tolerant_parser(payload: bytes) -> ParseOutcome:
    """Parse permissively: replacement decoding, trimming, and last-key-wins."""
    error = _size_check(payload)
    if error:
        return ParseOutcome("tolerant", False, error=error)
    text = payload.decode("utf-8", errors="replace")
    values: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        if "=" not in line:
            return ParseOutcome("tolerant", False, error=f"missing_delimiter_{number}")
        key, value = (part.strip() for part in line.split("=", 1))
        if not key:
            return ParseOutcome("tolerant", False, error=f"empty_key_{number}")
        if "\x00" in key or "\x00" in value:
            return ParseOutcome("tolerant", False, error=f"nul_record_{number}")
        if len(key.encode("utf-8")) > MAX_FIELD_BYTES or len(value.encode("utf-8")) > MAX_FIELD_BYTES:
            return ParseOutcome("tolerant", False, error=f"field_too_large_{number}")
        values[key] = value
        if len(values) > MAX_RECORDS:
            return ParseOutcome("tolerant", False, error="too_many_records")
    return ParseOutcome("tolerant", True, tuple(values.items()))


def compare_bytes(payload: bytes, case_id: str = "case") -> DifferentialCase:
    """Compare both local parsers for one bytes payload."""
    left = strict_parser(payload)
    right = tolerant_parser(payload)
    same = left.accepted == right.accepted and left.records == right.records
    if same:
        status, reason = "agree", "equivalent_outcome"
    else:
        status, reason = "disputed", "parser_outcomes_differ"
    return DifferentialCase(
        case_id=case_id,
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        status=status,
        left=left,
        right=right,
        reason=reason,
    )


def run_differential(cases: dict[str, bytes] | tuple[tuple[str, bytes], ...]) -> DifferentialReport:
    """Run named synthetic cases in deterministic insertion order."""
    items = tuple(cases.items()) if isinstance(cases, dict) else cases
    if len(items) > MAX_CASES:
        raise ValueError("عدد حالات المختبر تجاوز الحد المسموح")
    results = tuple(compare_bytes(payload, case_id) for case_id, payload in items)
    disputed = sum(case.status == "disputed" for case in results)
    return DifferentialReport(results, len(results), disputed)
