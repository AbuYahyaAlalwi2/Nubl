"""Bounded, offline human review of a candidate finding.

This module stores only bounded metadata and references to evidence.  It never
opens evidence, runs a check, calls AI, accesses the network, or claims that a
vulnerability has been proven.  ``verified`` is a human review decision, not
an execution result.  Text values are untrusted caller-controlled data: they
are bounded and structurally checked, but are not sanitized and may contain
raw material or secrets.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Mapping


SERVICE_VERSION = "0.1.0"
_SHA256 = re.compile(r"\A[0-9a-f]{64}\Z")
_ALLOWED_TOP_LEVEL = {"candidate_id", "evidence", "baseline", "alternatives", "review", "confidence", "impact", "steps"}
_ALLOWED_EVIDENCE = {"evidence_id", "sha256", "kind"}
_ALLOWED_BASELINE = {"state", "reference", "comparison"}
_ALLOWED_ALTERNATIVE = {"explanation", "assessment", "note"}
_ALLOWED_REVIEW = {"reviewer_id", "independent", "human_decision", "reviewed_at", "method", "ai_assisted"}
_ALLOWED_IMPACT = {"level", "rationale"}
_ALLOWED_STEP = {"action", "expected", "stop_condition"}
_MAX_ITEMS = 32
_MAX_TEXT = 2000
_LEVELS = {"low", "medium", "high", "critical"}
_BASELINE_STATES = {"matched", "deviated"}
_ALTERNATIVE_ASSESSMENTS = {"excluded", "plausible", "untested"}


class ReviewError(ValueError):
    """Raised when a candidate review is incomplete, unsafe, or malformed."""


@dataclass(frozen=True)
class EvidenceReference:
    evidence_id: str
    sha256: str
    kind: str


@dataclass(frozen=True)
class BaselineComparison:
    state: str
    reference: str
    comparison: str


@dataclass(frozen=True)
class AlternativeAssessment:
    explanation: str
    assessment: str
    note: str


@dataclass(frozen=True)
class SafeReviewStep:
    action: str
    expected: str
    stop_condition: str


@dataclass(frozen=True)
class VerificationDecision:
    """Untrusted, metadata-only DTO returned by :func:`review_candidate`.

    This class is intentionally constructible by callers for transport and
    testing. Direct construction is not evidence that ``review_candidate``
    accepted a payload, that a human made the decision, or that any evidence
    is authentic. Consumers must treat every field, including
    ``provenance_sha256``, as an assertion supplied by the caller; the hash is
    only a digest of the accepted descriptive record and never proves the
    decision or the referenced evidence.
    """

    candidate_id: str
    status: str
    evidence: tuple[EvidenceReference, ...]
    baseline: BaselineComparison
    alternatives: tuple[AlternativeAssessment, ...]
    reviewer_id: str
    independent: bool
    human_decision: bool
    reviewed_at: str
    method: str
    ai_assisted: bool
    confidence: float
    impact_level: str
    impact_rationale: str
    steps: tuple[SafeReviewStep, ...]
    provenance_sha256: str
    service_version: str = SERVICE_VERSION

    def as_dict(self) -> dict[str, Any]:
        """Return bounded metadata, including the complete review context.

        This serialization does not validate a directly constructed DTO. Any
        text stored in that DTO is exported as supplied, including raw
        material or secrets; callers are responsible for controlling it.
        The provenance digest is not proof of authenticity.
        """
        return {
            "candidate_id": self.candidate_id,
            "status": self.status,
            "evidence": [e.__dict__ for e in self.evidence],
            "baseline": self.baseline.__dict__,
            "alternatives": [a.__dict__ for a in self.alternatives],
            "reviewer_id": self.reviewer_id,
            "review": {
                "reviewer_id": self.reviewer_id,
                "independent": self.independent,
                "human_decision": self.human_decision,
                "reviewed_at": self.reviewed_at,
                "method": self.method,
                "ai_assisted": self.ai_assisted,
            },
            "confidence": self.confidence,
            "impact": {"level": self.impact_level, "rationale": self.impact_rationale},
            "steps": [s.__dict__ for s in self.steps],
            "provenance_sha256": self.provenance_sha256,
            "service_version": self.service_version,
        }


def _text(value: Any, field: str, *, required: bool = True) -> str:
    """Validate shape and size only; this is not sanitization or redaction."""
    if not isinstance(value, str) or (required and not value.strip()) or len(value) > _MAX_TEXT:
        raise ReviewError(f"{field} غير صالح أو يتجاوز الحد")
    if any(ord(char) < 32 and char not in "\t\n" for char in value):
        raise ReviewError(f"{field} يحتوي محارف غير مسموحة")
    return value.strip()


def _mapping(value: Any, field: str, allowed: set[str]) -> Mapping[str, Any]:
    if not isinstance(value, Mapping) or set(value) != allowed:
        raise ReviewError(f"حقول {field} ناقصة أو زائدة")
    return value


def _parse_timestamp(value: Any) -> str:
    text = _text(value, "reviewed_at")
    try:
        parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReviewError("وقت المراجعة ليس ISO-8601 صالحاً") from exc
    if parsed.tzinfo is None:
        raise ReviewError("وقت المراجعة يجب أن يتضمن منطقة زمنية")
    return text


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _review_status(review: Mapping[str, Any], baseline: BaselineComparison,
                   alternatives: tuple[AlternativeAssessment, ...]) -> str:
    # AI can assist context, but never supplies the required human decision.
    if review["ai_assisted"] is not False:
        return "needs_review"
    if review["independent"] is not True or review["human_decision"] is not True:
        return "needs_review"
    if baseline.state not in _BASELINE_STATES or not alternatives:
        return "needs_review"
    if any(item.assessment != "excluded" for item in alternatives):
        return "needs_review"
    return "verified"


def review_candidate(payload: Mapping[str, Any]) -> VerificationDecision:
    """Validate one offline review record and return a fail-closed decision.

    The function performs no testing and treats every supplied value as an
    assertion by a human reviewer.  Missing or malformed input raises
    ``ReviewError``; a valid but non-approving review is returned as
    ``needs_review`` rather than silently promoted.
    """
    if not isinstance(payload, Mapping) or set(payload) != _ALLOWED_TOP_LEVEL:
        raise ReviewError("مخطط المراجعة ناقص أو يحتوي حقولاً غير معروفة")
    candidate_id = _text(payload["candidate_id"], "candidate_id")

    raw_evidence = payload["evidence"]
    if not isinstance(raw_evidence, (list, tuple)) or not raw_evidence or len(raw_evidence) > _MAX_ITEMS:
        raise ReviewError("مراجع الأدلة مطلوبة ومحدودة")
    evidence: list[EvidenceReference] = []
    seen: set[str] = set()
    for raw in raw_evidence:
        item = _mapping(raw, "evidence", _ALLOWED_EVIDENCE)
        evidence_id = _text(item["evidence_id"], "evidence_id")
        if evidence_id in seen:
            raise ReviewError("معرّف دليل مكرر")
        digest = _text(item["sha256"], "sha256")
        kind = _text(item["kind"], "kind")
        if not _SHA256.fullmatch(digest):
            raise ReviewError("بصمة الدليل ليست SHA-256")
        seen.add(evidence_id)
        evidence.append(EvidenceReference(evidence_id, digest, kind))

    raw_baseline = _mapping(payload["baseline"], "baseline", _ALLOWED_BASELINE)
    baseline = BaselineComparison(
        _text(raw_baseline["state"], "baseline.state"),
        _text(raw_baseline["reference"], "baseline.reference"),
        _text(raw_baseline["comparison"], "baseline.comparison"),
    )
    if baseline.state not in _BASELINE_STATES:
        raise ReviewError("حالة baseline يجب أن تكون matched أو deviated")

    raw_alternatives = payload["alternatives"]
    if not isinstance(raw_alternatives, (list, tuple)) or not raw_alternatives or len(raw_alternatives) > _MAX_ITEMS:
        raise ReviewError("تفسيرات بديلة مطلوبة ومحدودة")
    alternatives: list[AlternativeAssessment] = []
    for raw in raw_alternatives:
        item = _mapping(raw, "alternatives", _ALLOWED_ALTERNATIVE)
        assessment = _text(item["assessment"], "alternative.assessment")
        if assessment not in _ALTERNATIVE_ASSESSMENTS:
            raise ReviewError("تقييم التفسير البديل غير صالح")
        alternatives.append(AlternativeAssessment(
            _text(item["explanation"], "alternative.explanation"), assessment,
            _text(item["note"], "alternative.note"),
        ))

    raw_review = _mapping(payload["review"], "review", _ALLOWED_REVIEW)
    reviewer_id = _text(raw_review["reviewer_id"], "reviewer_id")
    if type(raw_review["independent"]) is not bool or type(raw_review["human_decision"]) is not bool or type(raw_review["ai_assisted"]) is not bool:
        raise ReviewError("حقول المراجعة المنطقية يجب أن تكون Boolean حقيقية")
    if not isinstance(raw_review["human_decision"], bool):
        raise ReviewError("قرار المراجع مطلوب")
    reviewed_at = _parse_timestamp(raw_review["reviewed_at"])
    method = _text(raw_review["method"], "review.method")

    confidence = payload["confidence"]
    if type(confidence) not in (int, float) or isinstance(confidence, bool) or not 0 <= confidence <= 1:
        raise ReviewError("الثقة يجب أن تكون رقماً بين صفر وواحد")
    impact = _mapping(payload["impact"], "impact", _ALLOWED_IMPACT)
    impact_level = _text(impact["level"], "impact.level")
    if impact_level not in _LEVELS:
        raise ReviewError("مستوى الأثر غير صالح")
    impact_rationale = _text(impact["rationale"], "impact.rationale")

    raw_steps = payload["steps"]
    if not isinstance(raw_steps, (list, tuple)) or not raw_steps or len(raw_steps) > _MAX_ITEMS:
        raise ReviewError("خطوات التحقق غير المدمرة مطلوبة ومحدودة")
    steps: list[SafeReviewStep] = []
    for raw in raw_steps:
        item = _mapping(raw, "steps", _ALLOWED_STEP)
        steps.append(SafeReviewStep(
            _text(item["action"], "step.action"),
            _text(item["expected"], "step.expected"),
            _text(item["stop_condition"], "step.stop_condition"),
        ))

    status = _review_status(raw_review, baseline, tuple(alternatives))
    canonical = {
        "candidate_id": candidate_id,
        "evidence": [e.__dict__ for e in evidence],
        "baseline": baseline.__dict__,
        "alternatives": [a.__dict__ for a in alternatives],
        "review": {"reviewer_id": reviewer_id, "independent": raw_review["independent"],
                   "human_decision": raw_review["human_decision"], "reviewed_at": reviewed_at,
                   "method": method, "ai_assisted": raw_review["ai_assisted"]},
        "confidence": confidence, "impact": {"level": impact_level, "rationale": impact_rationale},
        "steps": [s.__dict__ for s in steps], "status": status,
    }
    provenance = hashlib.sha256(_canonical(canonical).encode("utf-8")).hexdigest()
    return VerificationDecision(candidate_id, status, tuple(evidence), baseline, tuple(alternatives),
                                reviewer_id, raw_review["independent"], raw_review["human_decision"],
                                reviewed_at, method, raw_review["ai_assisted"], float(confidence),
                                impact_level, impact_rationale,
                                tuple(steps), provenance)


__all__ = ["AlternativeAssessment", "BaselineComparison", "EvidenceReference", "ReviewError",
           "SafeReviewStep", "VerificationDecision", "SERVICE_VERSION", "review_candidate"]
