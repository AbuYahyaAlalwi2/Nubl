from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from nubl.core.database import Database


class PolicyReviewTests(unittest.TestCase):
    def test_get_snapshot_returns_exact_local_text_and_review_state(self):
        with tempfile.TemporaryDirectory() as directory:
            db = Database(Path(directory) / "review.sqlite3")
            try:
                program_id = db.add_program("Review test")
                original = "Policy\r\n*.example.test is listed.\n"
                snapshot = db.add_policy_snapshot(program_id, "https://example.test/policy", original)
                saved = db.get_policy_snapshot(snapshot["id"])
                self.assertEqual(saved["content"], original)
                self.assertEqual(saved["source_url"], "https://example.test/policy")
                self.assertEqual(saved["reviewed"], 0)
                self.assertTrue(db.mark_policy_reviewed(snapshot["id"]))
                reviewed = db.get_policy_snapshot(snapshot["id"])
                self.assertEqual(reviewed["content"], original)
                self.assertEqual(reviewed["reviewed"], 1)
            finally:
                db.close()


if __name__ == "__main__":
    unittest.main()
