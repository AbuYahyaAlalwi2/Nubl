"""اختبارات محرك الثقة — Confidence Engine (المرحلة الثانية).

يغطي:
- تغيير الدرجة بعد تغيير الوزن
- رفض نتيجة بلا أسباب
- إضافة أسباب جديدة دون حذف القديمة
- توليد تفسير غير فارغ
- حفظ الدرجة السابقة عند قرار الباحث
- قيود الدرجة (0-1)
- تعدد وكلاء التحقق
- الأوزان المخصصة
"""
import tempfile
import unittest
from pathlib import Path

from core.analysis.confidence import (
    ALLOWED_TAXONOMIES,
    ConfidenceEngine,
    ConfidenceReason,
    ReviewerDecision,
)
from storage import Database


class ConfidenceReasonTests(unittest.TestCase):
    def test_valid_reason_created(self):
        r = ConfidenceReason("rule_match", "Matched XSS pattern", 0.4)
        self.assertEqual(r.taxonomy, "rule_match")
        self.assertEqual(r.effective_weight({}), 0.4)

    def test_reason_uses_default_weight_when_none(self):
        from core.analysis.confidence import DEFAULT_WEIGHTS
        r = ConfidenceReason("rule_match", "Pattern match")
        self.assertAlmostEqual(r.effective_weight({}), DEFAULT_WEIGHTS["rule_match"])

    def test_reason_rejects_invalid_taxonomy(self):
        with self.assertRaises(ValueError):
            ConfidenceReason("invalid_taxonomy", "text")

    def test_reason_rejects_empty_text(self):
        with self.assertRaises(ValueError):
            ConfidenceReason("rule_match", "   ")

    def test_reason_rejects_non_numeric_weight(self):
        with self.assertRaises(ValueError):
            ConfidenceReason("rule_match", "text", "high")

    def test_all_taxonomies_accepted(self):
        for taxonomy in ALLOWED_TAXONOMIES:
            r = ConfidenceReason(taxonomy, "test text")
            self.assertEqual(r.taxonomy, taxonomy)


class ConfidenceEngineScoreTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Confidence Test", "Test", "https://example.invalid/policy"
        )
        self.engine = ConfidenceEngine(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _make_pending(self, fp_seed: str = "default") -> int:
        import hashlib
        fp = hashlib.sha256(fp_seed.encode()).hexdigest()
        return self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Test", "location": "https://example.invalid/api"},
            fp, 0.5, "medium", "pending", "test",
        )

    # ------------------------------------------------------------------
    # رفض بلا أسباب
    # ------------------------------------------------------------------

    def test_score_raises_without_reasons(self):
        pending_id = self._make_pending("no_reasons")
        with self.assertRaises(ValueError):
            self.engine.score(pending_id)

    def test_require_reasons_raises_on_empty(self):
        with self.assertRaises(ValueError):
            ConfidenceEngine.require_reasons([])

    def test_require_reasons_raises_on_invalid_taxonomy(self):
        with self.assertRaises(ValueError):
            ConfidenceEngine.require_reasons([{"taxonomy": "bad", "text": "x"}])

    def test_require_reasons_raises_on_missing_text(self):
        with self.assertRaises(ValueError):
            ConfidenceEngine.require_reasons([{"taxonomy": "rule_match", "text": ""}])

    def test_require_reasons_passes_valid(self):
        # لا يجب أن يُثير استثناء
        ConfidenceEngine.require_reasons([{"taxonomy": "rule_match", "text": "Match"}])

    # ------------------------------------------------------------------
    # حساب الدرجة
    # ------------------------------------------------------------------

    def test_score_bounded_between_0_and_1(self):
        pending_id = self._make_pending("bounded")
        # أضف أسباباً كثيرة ذات أوزان موجبة
        reasons = [
            {"taxonomy": "rule_match", "text": "r1"},
            {"taxonomy": "control_diff", "text": "r2"},
            {"taxonomy": "entropy", "text": "r3"},
            {"taxonomy": "provenance", "text": "r4"},
            {"taxonomy": "policy_check", "text": "r5"},
            {"taxonomy": "verifier_confirmed", "text": "r6"},
        ]
        self.db.update_pending_finding_reasons(pending_id, reasons)
        score = self.engine.score(pending_id)
        self.assertGreaterEqual(score, 0.0)
        self.assertLessEqual(score, 1.0)

    def test_score_zero_when_all_negative(self):
        pending_id = self._make_pending("negative")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "verifier_rejected", "text": "Rejected by verifier"}],
        )
        score = self.engine.score(pending_id)
        self.assertAlmostEqual(score, 0.0)

    def test_single_rule_match_gives_expected_score(self):
        from core.analysis.confidence import DEFAULT_WEIGHTS
        pending_id = self._make_pending("single_rule")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Matched header pattern"}],
        )
        score = self.engine.score(pending_id)
        expected = min(1.0, DEFAULT_WEIGHTS["rule_match"])
        self.assertAlmostEqual(score, expected)

    # ------------------------------------------------------------------
    # تغيير الدرجة بعد تغيير الوزن
    # ------------------------------------------------------------------

    def test_score_changes_after_weight_update(self):
        pending_id = self._make_pending("weight_change")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Pattern match"}],
        )
        score_before = self.engine.score(pending_id)
        # غيّر الوزن
        self.db.set_reason_weight("rule_match", 0.80)
        score_after = self.engine.score(pending_id)
        self.assertNotAlmostEqual(score_before, score_after)
        self.assertGreater(score_after, score_before)

    def test_score_decreases_after_weight_reduction(self):
        pending_id = self._make_pending("weight_reduce")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        self.db.set_reason_weight("rule_match", 0.80)
        score_high = self.engine.score(pending_id)
        self.db.set_reason_weight("rule_match", 0.10)
        score_low = self.engine.score(pending_id)
        self.assertGreater(score_high, score_low)

    # ------------------------------------------------------------------
    # الأسباب الجديدة لا تحذف القديمة
    # ------------------------------------------------------------------

    def test_new_reasons_do_not_delete_old_ones(self):
        pending_id = self._make_pending("accumulate")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "First reason"}],
        )
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "entropy", "text": "Second reason"}],
        )
        reasons = self.db.pending_finding_reasons(pending_id)
        self.assertEqual(len(reasons), 2)
        taxonomies = {r["taxonomy"] for r in reasons}
        self.assertIn("rule_match", taxonomies)
        self.assertIn("entropy", taxonomies)

    def test_verifier_adds_reasons_without_clearing(self):
        pending_id = self._make_pending("verifier")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Original"}],
        )
        # وكيل التحقق يُضيف
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "verifier_confirmed", "text": "Confirmed"}],
        )
        reasons = self.db.pending_finding_reasons(pending_id)
        self.assertEqual(len(reasons), 2)

    # ------------------------------------------------------------------
    # الأوزان المخصصة
    # ------------------------------------------------------------------

    def test_score_from_reasons_with_custom_weights(self):
        reasons = [ConfidenceReason("rule_match", "Match")]
        custom = {"rule_match": 0.9}
        score = self.engine.score_from_reasons(reasons, custom)
        self.assertAlmostEqual(score, 0.9)

    def test_score_from_reasons_rejects_empty(self):
        with self.assertRaises(ValueError):
            self.engine.score_from_reasons([])

    # ------------------------------------------------------------------
    # generate_why
    # ------------------------------------------------------------------

    def test_generate_why_returns_non_empty(self):
        pending_id = self._make_pending("why_test")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Matched XSS pattern"}],
        )
        explanation = self.engine.generate_why(pending_id)
        self.assertIsInstance(explanation, str)
        self.assertGreater(len(explanation), 10)

    def test_generate_why_mentions_score(self):
        pending_id = self._make_pending("why_score")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Pattern found"}],
        )
        explanation = self.engine.generate_why(pending_id)
        self.assertIn("0.", explanation)  # الدرجة كرقم عشري

    def test_generate_why_mentions_verifier_confirmed(self):
        pending_id = self._make_pending("why_verifier")
        self.db.update_pending_finding_reasons(
            pending_id,
            [
                {"taxonomy": "rule_match", "text": "Pattern"},
                {"taxonomy": "verifier_confirmed", "text": "Verified"},
            ],
        )
        explanation = self.engine.generate_why(pending_id)
        self.assertIn("تأكيد", explanation)

    def test_generate_why_returns_empty_without_reasons(self):
        pending_id = self._make_pending("why_empty")
        explanation = self.engine.generate_why(pending_id)
        self.assertEqual(explanation, "")

    def test_generate_why_contains_no_invented_info(self):
        """التفسير يجب أن يستخدم فقط نصوص الأسباب المسجلة."""
        pending_id = self._make_pending("why_no_invent")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "entropy", "text": "High entropy in parameter value"}],
        )
        explanation = self.engine.generate_why(pending_id)
        # يجب ألا يحتوي على معلومات غير موجودة في الأسباب
        self.assertNotIn("SQLi", explanation)
        self.assertNotIn("XSS", explanation)
        # يجب أن يحتوي على نص السبب أو تصنيفه
        self.assertTrue(
            "إنتروبيا" in explanation or "entropy" in explanation.lower()
            or "High entropy" in explanation
        )

    # ------------------------------------------------------------------
    # قرار الباحث
    # ------------------------------------------------------------------

    def test_reviewer_decision_stores_previous_score(self):
        pending_id = self._make_pending("reviewer")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Pattern match"}],
        )
        score_before = self.engine.score(pending_id)
        decision = self.engine.record_reviewer_decision(pending_id, "accepted", "confirmed manually")
        self.assertIsInstance(decision, ReviewerDecision)
        self.assertAlmostEqual(decision.previous_score, score_before)
        self.assertEqual(decision.decision, "accepted")
        self.assertIsNotNone(decision.decided_at)

    def test_reviewer_accepted_adds_verifier_confirmed_reason(self):
        pending_id = self._make_pending("reviewer_confirm")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        self.engine.record_reviewer_decision(pending_id, "accepted", "looks real")
        reasons = self.db.pending_finding_reasons(pending_id)
        taxonomies = [r["taxonomy"] for r in reasons]
        self.assertIn("verifier_confirmed", taxonomies)

    def test_reviewer_rejected_adds_verifier_rejected_reason(self):
        pending_id = self._make_pending("reviewer_reject")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        self.engine.record_reviewer_decision(pending_id, "rejected", "false positive")
        reasons = self.db.pending_finding_reasons(pending_id)
        taxonomies = [r["taxonomy"] for r in reasons]
        self.assertIn("verifier_rejected", taxonomies)

    def test_reviewer_decision_does_not_delete_original_reasons(self):
        pending_id = self._make_pending("reviewer_no_delete")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "entropy", "text": "High entropy"}],
        )
        self.engine.record_reviewer_decision(pending_id, "accepted", "ok")
        reasons = self.db.pending_finding_reasons(pending_id)
        taxonomies = {r["taxonomy"] for r in reasons}
        self.assertIn("entropy", taxonomies)
        self.assertIn("verifier_confirmed", taxonomies)

    def test_reviewer_decision_raises_on_invalid(self):
        pending_id = self._make_pending("reviewer_invalid")
        with self.assertRaises(ValueError):
            self.engine.record_reviewer_decision(pending_id, "maybe", "note")

    def test_reviewer_decision_saved_to_dict(self):
        pending_id = self._make_pending("reviewer_dict")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        decision = self.engine.record_reviewer_decision(pending_id, "rejected", "FP")
        d = decision.to_dict()
        self.assertEqual(d["decision"], "rejected")
        self.assertIn("decided_at", d)
        self.assertIn("previous_score", d)

    def test_score_increases_after_reviewer_accepted(self):
        """قبول الباحث يرفع الدرجة بعد إعادة الحساب."""
        pending_id = self._make_pending("score_up")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        score_before = self.engine.score(pending_id)
        self.engine.record_reviewer_decision(pending_id, "accepted", "confirmed")
        score_after = self.engine.score(pending_id)
        self.assertGreater(score_after, score_before)

    def test_score_decreases_after_reviewer_rejected(self):
        """رفض الباحث يخفض الدرجة أو يُصفّرها."""
        pending_id = self._make_pending("score_down")
        self.db.update_pending_finding_reasons(
            pending_id,
            [{"taxonomy": "rule_match", "text": "Match"}],
        )
        score_before = self.engine.score(pending_id)
        self.engine.record_reviewer_decision(pending_id, "rejected", "FP")
        score_after = self.engine.score(pending_id)
        self.assertLessEqual(score_after, score_before)


class ReviewerDecisionTests(unittest.TestCase):
    def test_valid_accepted_decision(self):
        d = ReviewerDecision("accepted", "good finding", 0.6, "2025-01-01T00:00:00+00:00")
        self.assertEqual(d.decision, "accepted")

    def test_valid_rejected_decision(self):
        d = ReviewerDecision("rejected", "FP", 0.3, "2025-01-01T00:00:00+00:00")
        self.assertEqual(d.decision, "rejected")

    def test_invalid_decision_raises(self):
        with self.assertRaises(ValueError):
            ReviewerDecision("maybe", "note", 0.5, "2025-01-01T00:00:00+00:00")


if __name__ == "__main__":
    unittest.main()
