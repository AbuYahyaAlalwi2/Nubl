from __future__ import annotations

import copy
import unittest

from nubl.core.verification_review import (
    AlternativeAssessment,
    BaselineComparison,
    EvidenceReference,
    ReviewError,
    SafeReviewStep,
    VerificationDecision,
    review_candidate,
)


class VerificationReviewTests(unittest.TestCase):
    def setUp(self) -> None:
        self.payload = {
            "candidate_id": "candidate-1",
            "evidence": [{
                "evidence_id": "ev-1",
                "sha256": "a" * 64,
                "kind": "summary-reference",
            }],
            "baseline": {
                "state": "deviated",
                "reference": "baseline-ref-1",
                "comparison": "الفرق موثق في ملخص المراجعة",
            },
            "alternatives": [{
                "explanation": "اختلاف إعداد محلي",
                "assessment": "excluded",
                "note": "قورنت إعدادات المختبر واستبعد التفسير",
            }],
            "review": {
                "reviewer_id": "human-1",
                "independent": True,
                "human_decision": True,
                "reviewed_at": "2026-12-09T03:30:00+00:00",
                "method": "مقارنة مستقلة مع baseline ومراجعة الملخصات",
                "ai_assisted": False,
            },
            "confidence": 0.82,
            "impact": {"level": "medium", "rationale": "الأثر المحتمل محدود في المختبر"},
            "steps": [{
                "action": "مراجعة ملخصي baseline والمرشح فقط",
                "expected": "تطابق السجلين مع القرار",
                "stop_condition": "التوقف عند اختلاف المرجع أو طلب بيانات خام",
            }],
        }

    def test_complete_human_review_can_be_verified_without_reading_evidence(self) -> None:
        decision = review_candidate(self.payload)
        self.assertEqual(decision.status, "verified")
        self.assertEqual(decision.evidence[0].sha256, "a" * 64)
        self.assertEqual(len(decision.provenance_sha256), 64)
        self.assertNotIn("raw", decision.as_dict())

    def test_serialization_exports_complete_review_context_without_raw_evidence(self) -> None:
        serialized = review_candidate(self.payload).as_dict()

        self.assertEqual(serialized["review"], self.payload["review"])
        self.assertNotIn("raw_bytes", serialized)
        self.assertNotIn("raw", serialized)
        self.assertNotIn("payload", serialized)

    def test_allowed_text_and_metadata_ids_are_untrusted_and_may_contain_raw_like_data(self) -> None:
        payload = copy.deepcopy(self.payload)
        marker = "raw-like-secret-test-value"
        payload["candidate_id"] = f"candidate/{marker}"
        payload["evidence"][0]["evidence_id"] = f"evidence/{marker}"
        payload["evidence"][0]["kind"] = marker
        payload["baseline"]["reference"] = marker
        payload["baseline"]["comparison"] = marker
        payload["alternatives"][0]["explanation"] = marker
        payload["alternatives"][0]["note"] = marker
        payload["review"]["reviewer_id"] = f"reviewer/{marker}"
        payload["review"]["method"] = marker
        payload["impact"]["rationale"] = marker
        payload["steps"][0]["action"] = marker
        payload["steps"][0]["expected"] = marker
        payload["steps"][0]["stop_condition"] = marker

        decision = review_candidate(payload)

        self.assertEqual(decision.candidate_id, f"candidate/{marker}")
        self.assertEqual(decision.evidence[0].kind, marker)
        self.assertEqual(decision.baseline.comparison, marker)
        self.assertEqual(decision.reviewer_id, f"reviewer/{marker}")
        self.assertEqual(decision.impact_rationale, marker)

    def test_direct_dto_construction_is_unvalidated_and_exports_supplied_text(self) -> None:
        marker = "raw-like-secret-direct-dto"
        decision = VerificationDecision(
            candidate_id=marker,
            status=marker,
            evidence=(EvidenceReference(marker, "a" * 64, marker),),
            baseline=BaselineComparison(marker, marker, marker),
            alternatives=(AlternativeAssessment(marker, marker, marker),),
            reviewer_id=marker,
            independent=marker,  # type: ignore[arg-type]
            human_decision=marker,  # type: ignore[arg-type]
            reviewed_at=marker,
            method=marker,
            ai_assisted=marker,  # type: ignore[arg-type]
            confidence=marker,  # type: ignore[arg-type]
            impact_level=marker,
            impact_rationale=marker,
            steps=(SafeReviewStep(marker, marker, marker),),
            provenance_sha256=marker,
        )

        serialized = decision.as_dict()

        self.assertEqual(serialized["candidate_id"], marker)
        self.assertEqual(serialized["evidence"][0]["kind"], marker)
        self.assertEqual(serialized["review"]["reviewer_id"], marker)
        self.assertEqual(serialized["review"]["method"], marker)
        self.assertEqual(serialized["provenance_sha256"], marker)

    def test_extra_review_fields_remain_rejected(self) -> None:
        payload = copy.deepcopy(self.payload)
        payload["review"]["raw_evidence"] = "must-not-be-copied"
        with self.assertRaises(ReviewError):
            review_candidate(payload)

    def test_ai_assistance_never_counts_as_human_verification(self) -> None:
        payload = copy.deepcopy(self.payload)
        payload["review"]["ai_assisted"] = True
        self.assertEqual(review_candidate(payload).status, "needs_review")

    def test_missing_or_non_independent_human_decision_is_fail_closed(self) -> None:
        for field, value in (("human_decision", False), ("independent", False)):
            with self.subTest(field=field):
                payload = copy.deepcopy(self.payload)
                payload["review"][field] = value
                self.assertEqual(review_candidate(payload).status, "needs_review")

    def test_plausible_or_untested_alternative_blocks_verified(self) -> None:
        for assessment in ("plausible", "untested"):
            with self.subTest(assessment=assessment):
                payload = copy.deepcopy(self.payload)
                payload["alternatives"][0]["assessment"] = assessment
                self.assertEqual(review_candidate(payload).status, "needs_review")

    def test_unknown_baseline_is_rejected_not_treated_as_comparison(self) -> None:
        payload = copy.deepcopy(self.payload)
        payload["baseline"]["state"] = "unknown"
        with self.assertRaises(ReviewError):
            review_candidate(payload)

    def test_missing_evidence_alternatives_or_steps_is_rejected(self) -> None:
        for field in ("evidence", "alternatives", "steps"):
            with self.subTest(field=field):
                payload = copy.deepcopy(self.payload)
                payload[field] = []
                with self.assertRaises(ReviewError):
                    review_candidate(payload)

    def test_raw_evidence_and_unknown_fields_are_not_accepted(self) -> None:
        payload = copy.deepcopy(self.payload)
        payload["evidence"][0]["raw_bytes"] = "secret-or-raw-payload"
        with self.assertRaises(ReviewError):
            review_candidate(payload)

        payload = copy.deepcopy(self.payload)
        payload["network"] = {"url": "https://example.invalid"}
        with self.assertRaises(ReviewError):
            review_candidate(payload)

    def test_adversarial_types_and_hashes_fail_closed(self) -> None:
        cases = []
        payload = copy.deepcopy(self.payload)
        payload["confidence"] = True
        cases.append(payload)
        payload = copy.deepcopy(self.payload)
        payload["confidence"] = float("nan")
        cases.append(payload)
        payload = copy.deepcopy(self.payload)
        payload["evidence"][0]["sha256"] = "not-a-hash"
        cases.append(payload)
        payload = copy.deepcopy(self.payload)
        payload["review"]["reviewed_at"] = "2026-12-09T03:30:00"
        cases.append(payload)
        for invalid in cases:
            with self.subTest(invalid=invalid):
                with self.assertRaises(ReviewError):
                    review_candidate(invalid)

    def test_bounds_and_control_characters_are_enforced(self) -> None:
        payload = copy.deepcopy(self.payload)
        payload["review"]["method"] = "x" * 2001
        with self.assertRaises(ReviewError):
            review_candidate(payload)

        payload = copy.deepcopy(self.payload)
        payload["impact"]["rationale"] = "ok\x00"
        with self.assertRaises(ReviewError):
            review_candidate(payload)

        payload = copy.deepcopy(self.payload)
        payload["evidence"] = [copy.deepcopy(self.payload["evidence"][0]) for _ in range(33)]
        with self.assertRaises(ReviewError):
            review_candidate(payload)


if __name__ == "__main__":
    unittest.main()
