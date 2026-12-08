from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nubl.core.database import Database
from nubl.core.policy_diff import compare_policy_texts


class PolicyDiffTests(unittest.TestCase):
    def test_unified_diff_and_identical_text(self):
        self.assertIn("لا يوجد اختلاف", compare_policy_texts("same\n", "same\n"))
        result = compare_policy_texts("allowed.example.test\n", "excluded.example.test\n")
        self.assertIn("-allowed.example.test", result)
        self.assertIn("+excluded.example.test", result)

    def test_rejects_oversized_input(self):
        with self.assertRaises(ValueError):
            compare_policy_texts("x" * 2_000_001, "")
        with self.assertRaises(TypeError):
            compare_policy_texts(b"old", "new")  # type: ignore[arg-type]

    def test_asset_review_is_program_scoped_and_audited(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "nubl.sqlite3")
            try:
                first = db.add_program("First")
                second = db.add_program("Second")
                asset = db.add_asset(first, "*.example.test", "needs_review")
                self.assertFalse(db.update_asset_scope(second, asset, "in_scope", "reviewed"))
                with self.assertRaises(ValueError):
                    db.update_asset_scope(first, asset, "in_scope", "")
                self.assertTrue(db.update_asset_scope(first, asset, "out_of_scope", "Policy excludes this asset"))
                self.assertEqual(db.list_assets(first)[0]["scope_status"], "out_of_scope")
                events = [row["event_type"] for row in db._conn.execute("SELECT event_type FROM audit_log")]
                self.assertIn("asset.scope_reviewed", events)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
