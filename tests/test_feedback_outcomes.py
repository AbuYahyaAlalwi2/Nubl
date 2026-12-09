from __future__ import annotations

import sqlite3
import unittest

from nubl.core.feedback_outcomes import (
    FeedbackOutcomeError,
    FeedbackOutcomeStore,
    OUTCOMES,
)


class FeedbackOutcomeStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute(
            "CREATE TABLE findings ("
            "id TEXT PRIMARY KEY, title TEXT NOT NULL, status TEXT NOT NULL, "
            "confidence REAL NOT NULL, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL, "
            "evidence_ids_json TEXT NOT NULL, created_at TEXT NOT NULL, detail TEXT NOT NULL)"
        )
        self.connection.execute(
            "INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            ("finding-1", "test", "candidate", 0.5, "rule", "1", "[]", "2026-01-01T00:00:00Z", ""),
        )
        self.connection.commit()
        self.store = FeedbackOutcomeStore(self.connection)

    def tearDown(self) -> None:
        self.connection.close()

    def test_all_supported_outcomes_are_append_only_records_with_utc_dates(self) -> None:
        rows = self.store.record_many(
            {
                "finding_id": "finding-1",
                "outcome": outcome,
                "recorded_at": "2026-01-02T03:04:05+00:00",
            }
            for outcome in OUTCOMES
        )
        self.assertEqual(len(rows), 6)
        self.assertEqual({row["outcome"] for row in rows}, set(OUTCOMES))
        self.assertTrue(all(row["recorded_at"].endswith("Z") for row in rows))
        self.assertEqual([row["id"] for row in rows], sorted(row["id"] for row in rows))

    def test_unknown_finding_is_rejected_and_does_not_create_a_row(self) -> None:
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record("missing-finding", "accepted")
        self.assertEqual(self.store.count(), 0)

    def test_invalid_values_and_non_utc_timestamps_are_rejected(self) -> None:
        cases = [
            ("finding-1", "unknown", "2026-01-01T00:00:00Z"),
            ("bad/id", "accepted", "2026-01-01T00:00:00Z"),
            ("finding-1", "accepted", "2026-01-01T03:00:00+03:00"),
            ("finding-1", "accepted", "2026-01-01T00:00:00"),
        ]
        for finding_id, outcome, timestamp in cases:
            with self.subTest(finding_id=finding_id, outcome=outcome, timestamp=timestamp):
                with self.assertRaises(FeedbackOutcomeError):
                    self.store.record(finding_id, outcome, recorded_at=timestamp)
        self.assertEqual(self.store.count(), 0)

    def test_batch_is_atomic_when_a_later_finding_is_missing(self) -> None:
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record_many(
                [
                    {"finding_id": "finding-1", "outcome": "pending"},
                    {"finding_id": "missing-finding", "outcome": "accepted"},
                ]
            )
        self.assertEqual(self.store.count(), 0)

    def test_database_triggers_reject_update_and_delete(self) -> None:
        row = self.store.record("finding-1", "pending")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "UPDATE feedback_outcomes SET outcome='accepted' WHERE id=?", (row["id"],)
            )
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("DELETE FROM feedback_outcomes WHERE id=?", (row["id"],))
        self.connection.rollback()
        self.assertEqual(self.store.list_for_finding("finding-1")[0]["outcome"], "pending")

    def test_existing_finding_delete_is_blocked_by_reliable_reference(self) -> None:
        self.store.record("finding-1", "informative")
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute("DELETE FROM findings WHERE id='finding-1'")
        self.connection.rollback()
        self.assertEqual(self.store.count(), 1)

    def test_existing_transaction_is_not_silently_nested(self) -> None:
        self.connection.execute("BEGIN")
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record("finding-1", "pending")
        self.assertTrue(self.connection.in_transaction)
        self.connection.rollback()
        self.assertEqual(self.store.count(), 0)

    def test_record_rejects_foreign_keys_disabled_without_changing_records(self) -> None:
        self.store.record("finding-1", "pending")
        self.connection.execute("PRAGMA foreign_keys = OFF")
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record("orphan-finding", "accepted")
        self.assertEqual(self.store.count(), 1)
        self.assertEqual(self.store.list_for_finding("finding-1")[0]["outcome"], "pending")
        self.assertFalse(self.connection.in_transaction)

    def test_record_many_rejects_foreign_keys_disabled_without_changing_records(self) -> None:
        self.store.record("finding-1", "pending")
        self.connection.execute("PRAGMA foreign_keys = OFF")
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record_many(
                [
                    {"finding_id": "finding-1", "outcome": "accepted"},
                    {"finding_id": "orphan-finding", "outcome": "accepted"},
                ]
            )
        self.assertEqual(self.store.count(), 1)
        self.assertEqual(self.store.list_for_finding("finding-1")[0]["outcome"], "pending")
        self.assertFalse(self.connection.in_transaction)

    def test_constructor_rejects_existing_transaction_without_changing_it(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE findings (id TEXT PRIMARY KEY)")
        connection.execute("INSERT INTO findings VALUES ('finding-1')")
        connection.commit()
        connection.execute("BEGIN")
        connection.execute("INSERT INTO findings VALUES ('finding-2')")
        with self.assertRaises(FeedbackOutcomeError):
            FeedbackOutcomeStore(connection)
        self.assertTrue(connection.in_transaction)
        connection.rollback()
        self.assertEqual(
            connection.execute(
                "SELECT COUNT(*) FROM sqlite_master WHERE name='feedback_outcomes'"
            ).fetchone()[0],
            0,
        )
        connection.close()

    def test_constructor_requires_effective_foreign_keys(self) -> None:
        class ForeignKeysDisabledConnection(sqlite3.Connection):
            def execute(self, sql, *args):
                if sql == "PRAGMA foreign_keys = ON":
                    return super().execute("PRAGMA foreign_keys = OFF")
                return super().execute(sql, *args)

        connection = sqlite3.connect(":memory:", factory=ForeignKeysDisabledConnection)
        connection.execute("CREATE TABLE findings (id TEXT PRIMARY KEY)")
        connection.commit()
        with self.assertRaises(FeedbackOutcomeError):
            FeedbackOutcomeStore(connection)
        connection.close()

    def test_fractional_utc_timestamp_is_preserved(self) -> None:
        row = self.store.record("finding-1", "pending", recorded_at="2026-01-01T00:00:00.123456Z")
        self.assertEqual(row["recorded_at"], "2026-01-01T00:00:00.123456Z")

    def test_timestamp_precision_beyond_supported_resolution_is_rejected(self) -> None:
        with self.assertRaises(FeedbackOutcomeError):
            self.store.record("finding-1", "pending", recorded_at="2026-01-01T00:00:00.1234567Z")

    def test_mismatched_existing_schema_is_rejected_atomically(self) -> None:
        connection = sqlite3.connect(":memory:")
        connection.execute("CREATE TABLE findings (id TEXT PRIMARY KEY)")
        connection.commit()
        connection.execute("CREATE TABLE feedback_outcomes (id INTEGER PRIMARY KEY, finding_id TEXT)")
        connection.commit()
        with self.assertRaises(FeedbackOutcomeError):
            FeedbackOutcomeStore(connection)
        self.assertEqual(connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE name LIKE 'feedback_outcomes%'").fetchone()[0], 1)
        connection.close()


if __name__ == "__main__":
    unittest.main()
