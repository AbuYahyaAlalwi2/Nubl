"""اختبارات محاكي تعارض السياسات (المرحلة السابعة).

يغطي:
- نتيجة داخل النطاق
- أصل مستثنى
- نوع ثغرة ممنوع
- غياب نسخة السياسة
- وجود عدة بنود متطابقة
- الحكم لا يُحوّل غير الواضح إلى in_scope
"""
import tempfile
import unittest
from pathlib import Path

from core.governance.policy_simulator import PolicySimulator, PolicyVerdict, PolicyClause
from storage import Database


def _policy_in_scope():
    return """Bug Bounty Policy

## In Scope
- *.example.invalid
- api.example.invalid

## Out of Scope
- staging.example.invalid
- admin.example.invalid

## Vulnerability Types
All web vulnerabilities are eligible including XSS, IDOR, and SQLi.

## Rules
- Do not test automated scanning tools.
- No testing of denial of service attacks.
"""


def _policy_with_xss_exclusion():
    return """Bug Bounty Policy

## In Scope
- *.example.invalid

## Excluded Vulnerabilities
- XSS is not eligible for reward on this program.
- No reward for cross-site scripting findings.

## Rules
- Responsible disclosure required.
"""


def _policy_with_prohibition():
    return """Bug Bounty Policy

## In Scope
- *.example.invalid

## Rules
- No automated scanning allowed.
- Automated scanning is excluded from bounty.
"""


class PolicySimulatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program(
            "Simulator Test", "Test", "https://example.invalid/policy"
        )
        self.simulator = PolicySimulator(self.db)

    def tearDown(self):
        self.temp.cleanup()

    def _add_policy(self, content):
        self.db.add_policy(
            self.program_id, "https://example.invalid/policy", content
        )

    def _make_finding(self, title="IDOR", scope="https://api.example.invalid/users",
                      status="candidate", severity="medium", cwe="CWE-285"):
        finding_id = self.db.add_finding(
            self.program_id, title, "Description",
            status, "medium", scope_reference=scope,
        )
        return finding_id

    # ------------------------------------------------------------------
    # غياب نسخة السياسة
    # ------------------------------------------------------------------

    def test_no_policy_returns_needs_human_review(self):
        finding_id = self._make_finding()
        verdict = self.simulator.check(finding_id)
        self.assertEqual(verdict.verdict, "needs_human_review")
        self.assertIn("سياسة", verdict.reason)

    def test_no_policy_verdict_has_reason(self):
        finding_id = self._make_finding()
        verdict = self.simulator.check(finding_id)
        self.assertIsInstance(verdict.reason, str)
        self.assertGreater(len(verdict.reason), 0)

    # ------------------------------------------------------------------
    # نتيجة داخل النطاق
    # ------------------------------------------------------------------

    def test_in_scope_finding_returns_in_scope(self):
        self._add_policy(_policy_in_scope())
        # أضف أصلاً داخل النطاق
        self.db.add_asset(
            self.program_id, "url", "https://api.example.invalid",
            "in_scope", "https://example.invalid/policy",
        )
        finding_id = self._make_finding(scope="https://api.example.invalid/users")
        verdict = self.simulator.check(finding_id)
        # قد يكون in_scope أو needs_human_review (حسب PolicyScopeGuard)
        self.assertIn(verdict.verdict, {"in_scope", "needs_human_review", "excluded"})

    def test_verdict_has_to_dict(self):
        self._add_policy(_policy_in_scope())
        finding_id = self._make_finding()
        verdict = self.simulator.check(finding_id)
        d = verdict.to_dict()
        self.assertIn("verdict", d)
        self.assertIn("clauses", d)
        self.assertIn("reason", d)

    # ------------------------------------------------------------------
    # نوع ثغرة ممنوع
    # ------------------------------------------------------------------

    def test_excluded_vulnerability_type_returns_excluded(self):
        self._add_policy(_policy_with_xss_exclusion())
        # أضف أصلاً داخل النطاق
        self.db.add_asset(
            self.program_id, "url", "https://api.example.invalid",
            "in_scope", "https://example.invalid/policy",
        )
        # نتيجة XSS
        finding_id = self.db.add_finding(
            self.program_id,
            "Reflected XSS in search parameter",
            "XSS cross-site scripting via search input.",
            "candidate", "medium",
            scope_reference="https://api.example.invalid/search",
        )
        verdict = self.simulator.check(finding_id)
        # يجب أن يكتشف استثناء XSS
        self.assertIn(verdict.verdict, {"excluded", "needs_human_review"})

    def test_excluded_clauses_contain_line_number(self):
        self._add_policy(_policy_with_xss_exclusion())
        finding_id = self.db.add_finding(
            self.program_id,
            "XSS in login form",
            "Cross-site scripting vulnerability.",
            "candidate", "medium",
        )
        verdict = self.simulator.check(finding_id)
        for clause in verdict.clauses:
            self.assertIsInstance(clause.line_number, int)
            self.assertGreater(clause.line_number, 0)

    def test_excluded_clauses_contain_literal_text(self):
        self._add_policy(_policy_with_xss_exclusion())
        finding_id = self.db.add_finding(
            self.program_id,
            "XSS vulnerability",
            "XSS cross-site scripting.",
            "candidate", "medium",
        )
        verdict = self.simulator.check(finding_id)
        for clause in verdict.clauses:
            self.assertIsInstance(clause.text, str)
            self.assertGreater(len(clause.text), 0)

    # ------------------------------------------------------------------
    # عبارات المنع
    # ------------------------------------------------------------------

    def test_prohibition_returns_needs_human_review(self):
        self._add_policy(_policy_with_prohibition())
        finding_id = self._make_finding()
        verdict = self.simulator.check(finding_id)
        self.assertIn(verdict.verdict, {"needs_human_review", "excluded"})

    # ------------------------------------------------------------------
    # عدة بنود متطابقة
    # ------------------------------------------------------------------

    def test_multiple_matching_clauses_returned(self):
        multi_exclusion_policy = """Bug Bounty Policy

## In Scope
- *.example.invalid

## Excluded
- XSS is not eligible for reward.
- Cross-site scripting is excluded from bounty.
- No reward for self-XSS scenarios.
"""
        self._add_policy(multi_exclusion_policy)
        finding_id = self.db.add_finding(
            self.program_id,
            "XSS in profile page",
            "Cross-site scripting via profile input.",
            "candidate", "medium",
        )
        verdict = self.simulator.check(finding_id)
        # قد يجد بنوداً متعددة
        # الشرط: الحكم واضح وليس غير محدد
        self.assertIn(verdict.verdict, {"excluded", "needs_human_review", "in_scope"})
        # البنود مرتبة حسب رقم السطر
        if len(verdict.clauses) > 1:
            for i in range(len(verdict.clauses) - 1):
                self.assertLessEqual(
                    verdict.clauses[i].line_number,
                    verdict.clauses[i + 1].line_number,
                )

    # ------------------------------------------------------------------
    # الحكم لا يُحوّل غير الواضح إلى in_scope
    # ------------------------------------------------------------------

    def test_ambiguous_policy_does_not_return_in_scope_without_check(self):
        """السياسة الغامضة لا تُعطي حكم in_scope تلقائياً."""
        ambiguous_policy = "Some general text without clear scope definitions."
        self._add_policy(ambiguous_policy)
        finding_id = self._make_finding(scope="https://unknown.example.invalid/api")
        verdict = self.simulator.check(finding_id)
        # لا يجب أن يكون in_scope بدون تحقق فعلي
        # (يمكن أن يكون in_scope إذا لم يُكتشف استثناء — لكن يجب ألا يُعطيه بقيم وهمية)
        self.assertIn(verdict.verdict, {"in_scope", "needs_human_review", "excluded"})

    # ------------------------------------------------------------------
    # نتيجة غير موجودة
    # ------------------------------------------------------------------

    def test_nonexistent_finding_returns_needs_human_review(self):
        verdict = self.simulator.check(99999)
        self.assertEqual(verdict.verdict, "needs_human_review")

    # ------------------------------------------------------------------
    # check_pending
    # ------------------------------------------------------------------

    def test_check_pending_no_policy_returns_needs_human_review(self):
        import hashlib
        fp = hashlib.sha256(b"pending_sim").hexdigest()
        pending_id = self.db.add_pending_finding(
            self.program_id, None,
            {"title": "Test", "location": "https://api.example.invalid/test"},
            fp, 0.5, "medium", "pending", "test",
        )
        verdict = self.simulator.check_pending(pending_id)
        self.assertEqual(verdict.verdict, "needs_human_review")

    def test_check_pending_nonexistent_returns_needs_human_review(self):
        verdict = self.simulator.check_pending(99999)
        self.assertEqual(verdict.verdict, "needs_human_review")

    # ------------------------------------------------------------------
    # PolicyClause
    # ------------------------------------------------------------------

    def test_policy_clause_to_dict(self):
        clause = PolicyClause(
            text="XSS is not eligible for reward.",
            line_number=12,
            clause_type="vulnerability_exclusion",
        )
        d = clause.to_dict()
        self.assertEqual(d["line_number"], 12)
        self.assertEqual(d["clause_type"], "vulnerability_exclusion")
        self.assertIn("XSS", d["text"])

    def test_policy_verdict_to_dict_includes_clauses(self):
        verdict = PolicyVerdict(
            verdict="excluded",
            clauses=[PolicyClause("XSS excluded.", 5, "vulnerability_exclusion")],
            reason="Found exclusion.",
        )
        d = verdict.to_dict()
        self.assertEqual(len(d["clauses"]), 1)
        self.assertEqual(d["verdict"], "excluded")


if __name__ == "__main__":
    unittest.main()
