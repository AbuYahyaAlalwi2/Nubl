"""Deterministic, offline generator of manual analysis hypotheses.

This module consumes only explicit, structured human-selected signals.  It does
not infer vulnerabilities, execute tests, perform I/O, contact anything, read
files, retain free text, or persist findings.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from typing import Iterable

MAX_SIGNALS = 64
MAX_EVIDENCE_IDS_PER_SIGNAL = 8
MAX_EVIDENCE_IDS_PER_HYPOTHESIS = 16
MAX_ID_BYTES = 96

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,95}$")
_ALLOWED_KINDS = frozenset({"role_flow", "state_flow", "ui_api", "version_behavior", "undocumented_path"})
_ALLOWED_REASON_CODES = frozenset({
    "role_parity_gap",
    "state_transition_gap",
    "interface_contract_gap",
    "version_parity_gap",
    "documentation_gap",
})


class HypothesisInputError(TypeError):
    """Uniform safe error for failures raised while consuming the input iterable."""


@dataclass(frozen=True)
class Signal:
    """A bounded, human-selected observation; it contains no free-form text."""

    signal_id: str
    kind: str
    evidence_ids: tuple[str, ...]
    reason_code: str


@dataclass(frozen=True)
class SignalProvenance:
    """Evidence IDs for one input occurrence, without flattening the link."""

    signal_id: str
    evidence_ids: tuple[str, ...]


@dataclass(frozen=True)
class Hypothesis:
    """A review prompt, never a finding or an executable test."""

    rule_id: str
    rule_version: str
    evidence_ids: tuple[str, ...]
    signal_ids: tuple[str, ...]
    reason_code: str
    test_plan_code: str
    review_requirements: tuple[str, ...]
    stop_conditions: tuple[str, ...]
    provenance: tuple[SignalProvenance, ...] = ()


_RULES = {
    "role_flow": ("HL.role-parity", "role_parity_gap", "HL.synthetic-role-matrix"),
    "state_flow": ("HL.state-transition", "state_transition_gap", "HL.synthetic-state-trace"),
    "ui_api": ("HL.interface-contract", "interface_contract_gap", "HL.synthetic-interface-pair"),
    "version_behavior": ("HL.version-parity", "version_parity_gap", "HL.synthetic-version-pair"),
    "undocumented_path": ("HL.documentation-gap", "documentation_gap", "HL.synthetic-route-map"),
}

_REVIEW = ("human_review_required", "authorization_must_be_verified_separately", "synthetic_data_only")
_STOP = ("stop_on_missing_authorization", "stop_on_real_target_or_data", "stop_on_sensitive_metadata")


def _valid_id(value: object) -> bool:
    return isinstance(value, str) and bool(_ID_RE.fullmatch(value)) and len(value.encode("utf-8")) <= MAX_ID_BYTES


def _validate_signal(signal: object) -> Signal:
    if not isinstance(signal, Signal):
        raise TypeError("signals must contain Signal objects")
    if not _valid_id(signal.signal_id):
        raise ValueError("invalid signal_id")
    if not isinstance(signal.kind, str) or signal.kind not in _ALLOWED_KINDS:
        raise ValueError("unsupported signal kind")
    if not isinstance(signal.reason_code, str) or signal.reason_code not in _ALLOWED_REASON_CODES:
        raise ValueError("unsupported reason_code")
    if not isinstance(signal.evidence_ids, tuple):
        raise TypeError("evidence_ids must be a tuple")
    if not signal.evidence_ids or len(signal.evidence_ids) > MAX_EVIDENCE_IDS_PER_SIGNAL:
        raise ValueError("invalid evidence_ids count")
    if any(not _valid_id(item) for item in signal.evidence_ids):
        raise ValueError("invalid evidence id")
    if len(set(signal.evidence_ids)) != len(signal.evidence_ids):
        raise ValueError("duplicate evidence id")
    expected = _RULES[signal.kind][1]
    if signal.reason_code != expected:
        raise ValueError("reason_code does not match signal kind")
    return signal


def _coerce_signals(signals: object) -> tuple[Signal, ...]:
    if isinstance(signals, (str, bytes, bytearray, dict)):
        raise TypeError("signals must be a bounded iterable of Signal objects")
    try:
        iterator = iter(signals)  # type: ignore[arg-type]
    except TypeError:
        iterator = None
        iterator_error = TypeError("signals must be a bounded iterable of Signal objects")
    except Exception:
        iterator = None
        iterator_error = HypothesisInputError("signals iterable failed at position 0")
    else:
        iterator_error = None
    if iterator_error is not None:
        raise iterator_error
    items: list[Signal] = []
    for position in range(MAX_SIGNALS + 1):
        try:
            item = next(iterator)
        except StopIteration:
            break
        except Exception:
            iterator_error = HypothesisInputError(f"signals iterable failed at position {position}")
            break
        items.append(item)
    if iterator_error is not None:
        raise iterator_error
    if len(items) > MAX_SIGNALS:
        raise ValueError("signal count exceeds limit")
    return tuple(_validate_signal(item) for item in items)


def generate_hypotheses(signals: Iterable[Signal]) -> tuple[Hypothesis, ...]:
    """Generate stable, deduplicated manual prompts from explicit signals.

    Only one fixed rule is emitted per supported signal kind.  The compatibility
    union fields are deduplicated, while ``provenance`` keeps every input
    occurrence and its signal-to-evidence relationship intact.  No operation
    beyond pure validation and construction occurs.
    """
    checked = _coerce_signals(signals)
    grouped: dict[str, list[Signal]] = {}
    for signal in checked:
        grouped.setdefault(signal.kind, []).append(signal)

    result: list[Hypothesis] = []
    for kind in sorted(grouped):
        rule_id, reason_code, test_plan = _RULES[kind]
        occurrences = grouped[kind]
        provenance = tuple(
            SignalProvenance(signal.signal_id, signal.evidence_ids)
            for signal in occurrences
        )
        evidence_ids = tuple(sorted({evidence_id for signal in occurrences for evidence_id in signal.evidence_ids}))
        signal_ids = tuple(sorted({signal.signal_id for signal in occurrences}))
        if len(evidence_ids) > MAX_EVIDENCE_IDS_PER_HYPOTHESIS:
            raise ValueError("hypothesis evidence count exceeds limit")
        result.append(Hypothesis(
            rule_id=rule_id,
            rule_version="1",
            evidence_ids=evidence_ids,
            signal_ids=signal_ids,
            reason_code=reason_code,
            test_plan_code=test_plan,
            review_requirements=_REVIEW,
            stop_conditions=_STOP,
            provenance=provenance,
        ))
    return tuple(result)
