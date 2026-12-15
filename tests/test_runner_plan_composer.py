import tempfile
import unittest
from pathlib import Path

from core.runner.plan_composer import LocalPlanComposer
from storage import Database


class LocalPlanComposerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.db = Database(self.root / "nubl.sqlite3")
        self.program_id = self.db.add_program("Offline plan fixture")

    def tearDown(self):
        self.temporary.cleanup()

    def test_composes_local_only_plan_and_separates_scope_statuses(self):
        self.db.add_policy(
            self.program_id,
            "https://policy.invalid/local-copy",
            "Only saved policy text.",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "in.example.test",
            "in_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "out.example.test",
            "out_of_scope",
        )
        self.db.add_asset(
            self.program_id,
            "domain",
            "review.example.test",
            "review",
        )

        plan = LocalPlanComposer().compose(self.db, self.program_id)

        self.assertFalse(plan["network_enabled"])
        self.assertEqual(plan["approve_action"], "review_local_data")
        self.assertEqual(plan["scope"]["in_scope"], ["in.example.test"])
        self.assertEqual(plan["scope"]["excluded"], ["out.example.test"])
        self.assertEqual(plan["scope"]["ambiguous"], ["review.example.test"])
        self.assertEqual(
            plan["actions"][0]["tool"],
            "analyze_saved_policy",
        )
        self.assertTrue(all(action["reason"] for action in plan["actions"]))
        self.assertTrue(any("خارج النطاق" in note for note in plan["risk_notes"]))
        self.assertEqual(len(plan["plan_sha256"]), 64)
        self.assertTrue(self.db.verify_audit_chain()["ok"])

    def test_empty_local_workspace_proposes_no_actions(self):
        plan = LocalPlanComposer().compose(self.db, self.program_id)

        self.assertEqual(plan["actions"], [])
        self.assertFalse(plan["network_enabled"])
        self.assertTrue(any("لا توجد سياسة" in note for note in plan["risk_notes"]))
        self.assertTrue(any("لا توجد بيانات" in note for note in plan["risk_notes"]))

    def test_unknown_program_is_rejected(self):
        with self.assertRaises(ValueError):
            LocalPlanComposer().compose(self.db, self.program_id + 100)


if __name__ == "__main__":
    unittest.main()
