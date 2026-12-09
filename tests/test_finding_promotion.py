from __future__ import annotations

import json
import hashlib
import sqlite3
import tempfile
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

from nubl.core.database import Database
from nubl.core.derivation import DerivationEngine
from nubl.core.evidence import EvidenceStore
from nubl.core.feedback_outcomes import FeedbackOutcomeStore
from nubl.core.finding_promotion import FindingPromotionService, PromotionError


class FindingPromotionServiceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        self.db = Database(root / "nubl.sqlite3")
        self.evidence = EvidenceStore(root / "evidence", self.db)
        self.derivation = DerivationEngine(self.db, self.evidence)
        self.program_id = self.db.add_program("Program A")
        self.service = FindingPromotionService(self.db)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def add_result(self, content: bytes = b"NUBL-FINDING: unsafe redirect", evidence_items=None):
        if evidence_items is None:
            item = self.evidence.save(content, kind="fixture", tool_name="test-tool", tool_version="7",
                                      program_id=self.program_id)
            evidence_items = [item]
        else:
            item = evidence_items[0]
        # Build the persisted candidate here rather than depending on the
        # unrelated derivation implementation (which may be unavailable in
        # an isolated promotion test run).  The fields and result hash match
        # the derivation_results contract consumed by FindingPromotionService.
        evidence_ids = [entry["id"] for entry in evidence_items]
        evidence_hashes = [entry["sha256"] for entry in evidence_items]
        title = "Unsafe redirect" if b"NUBL-FINDING:" in content else "No deterministic finding"
        detail = content.decode("utf-8")
        confidence = 0.9
        rule_id = "fixture.rule"
        rule_version = "1"
        payload = {
            "rule_id": rule_id, "rule_version": rule_version,
            "evidence_ids": evidence_ids, "evidence_hashes": evidence_hashes,
            "title": title, "detail": detail, "confidence": confidence,
            "status": "candidate", "confirmed": False,
        }
        result_id = f"result-{item['id']}"
        result_hash = hashlib.sha256(
            json.dumps(payload, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        self.db._conn.execute(
            "INSERT INTO derivation_results(id,rule_id,rule_version,status,confirmed,title,detail,confidence,evidence_ids_json,evidence_hashes_json,result_sha256,created_at) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
            (result_id, rule_id, rule_version, "candidate", 0, title, detail,
             confidence, json.dumps(evidence_ids), json.dumps(evidence_hashes),
             result_hash, "2026-01-01T00:00:00Z"),
        )
        self.db._conn.executemany(
            "INSERT INTO derivation_result_evidence(result_id,evidence_id,evidence_sha256) VALUES(?,?,?)",
            [(result_id, entry["id"], entry["sha256"]) for entry in evidence_items],
        )
        self.db._conn.commit()
        return item, SimpleNamespace(
            id=result_id, result_sha256=result_hash, rule_id=rule_id,
            rule_version=rule_version, detail=detail,
        )

    def test_requires_exact_explicit_human_selection(self) -> None:
        _, result = self.add_result()
        for selected in (False, 1, "yes", None):
            with self.subTest(selected=selected), self.assertRaises(PromotionError):
                self.service.promote(result.id, selected=selected, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_promotes_candidate_with_provenance_and_audit(self) -> None:
        item, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice", selection_note="reviewed locally")
        self.assertTrue(promoted.created)
        row = self.db._conn.execute("SELECT * FROM findings WHERE id=?", (promoted.finding_id,)).fetchone()
        self.assertEqual(row["status"], "candidate")
        self.assertEqual(row["rule_id"], result.rule_id)
        self.assertEqual(row["rule_version"], result.rule_version)
        self.assertEqual(json.loads(row["evidence_ids_json"]), [item["id"]])
        provenance = self.service.get_provenance(promoted.finding_id)
        self.assertEqual(provenance["derivation_result_sha256"], result.result_sha256)
        self.assertEqual(provenance["program_id"], self.program_id)
        self.assertEqual(provenance["evidence"][0]["sha256"], item["sha256"])
        self.assertEqual(provenance["human_selection"]["reviewer_id"], "alice")
        audit = self.db._conn.execute("SELECT event_type,subject_id FROM audit_log WHERE subject_id=?", (promoted.finding_id,)).fetchone()
        self.assertEqual(tuple(audit), ("finding.promoted", promoted.finding_id))

    def test_repeated_same_request_is_idempotent_and_different_selection_is_rejected(self) -> None:
        _, result = self.add_result()
        first = self.service.promote(result.id, selected=True, reviewer_id="alice", selection_note="ok")
        second = self.service.promote(result.id, selected=True, reviewer_id="alice", selection_note="ok")
        self.assertFalse(second.created)
        self.assertEqual(second.finding_id, first.finding_id)
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="bob", selection_note="ok")

    def test_no_deterministic_finding_is_never_promoted(self) -> None:
        _, result = self.add_result(b"ordinary local note")
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_missing_evidence_or_tampered_result_is_rejected_atomically(self) -> None:
        item, result = self.add_result()
        self.db._conn.execute("DELETE FROM evidence WHERE id=?", (item["id"],))
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

        item2, result2 = self.add_result(b"NUBL-FINDING: second")
        self.db._conn.execute("UPDATE derivation_results SET detail='forged' WHERE id=?", (result2.id,))
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            self.service.promote(result2.id, selected=True, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_feedback_journal_is_preserved(self) -> None:
        _, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        feedback = FeedbackOutcomeStore(self.db._conn)
        feedback.record(promoted.finding_id, "informative", note="kept")
        again = self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.assertEqual(again.finding_id, promoted.finding_id)
        self.assertEqual(feedback.list_for_finding(promoted.finding_id)[0]["note"], "kept")

    def test_existing_promotion_rejects_forged_null_list_and_invalid_provenance(self) -> None:
        _, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        original = self.db._conn.execute(
            "SELECT provenance_json FROM finding_promotions WHERE finding_id=?",
            (promoted.finding_id,),
        ).fetchone()["provenance_json"]
        for forged in ('{"forged":true}', "null", "[]", "not-json"):
            with self.subTest(forged=forged):
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (forged, promoted.finding_id),
                )
                self.db._conn.commit()
                with self.assertRaises(PromotionError):
                    self.service.promote(result.id, selected=True, reviewer_id="alice")
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (original, promoted.finding_id),
                )
                self.db._conn.commit()

    def test_existing_promotion_rechecks_links_finding_and_evidence_integrity(self) -> None:
        item, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        original = self.db._conn.execute(
            "SELECT provenance_json FROM finding_promotions WHERE finding_id=?",
            (promoted.finding_id,),
        ).fetchone()["provenance_json"]
        provenance = json.loads(original)
        for field, forged in (
            ("derivation_result_id", "other-result"),
            ("program_id", self.program_id + 1),
            ("derivation_result_sha256", "0" * 64),
            ("evidence", []),
        ):
            with self.subTest(field=field):
                altered = dict(provenance)
                altered[field] = forged
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (json.dumps(altered), promoted.finding_id),
                )
                self.db._conn.commit()
                with self.assertRaises(PromotionError):
                    self.service.promote(result.id, selected=True, reviewer_id="alice")
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (original, promoted.finding_id),
                )
                self.db._conn.commit()

        self.db._conn.execute("UPDATE findings SET detail='changed' WHERE id=?", (promoted.finding_id,))
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.db._conn.execute(
            "UPDATE findings SET detail=? WHERE id=?", (result.detail, promoted.finding_id)
        )
        self.db._conn.commit()

        self.db._conn.execute("UPDATE evidence SET sha256=? WHERE id=?", ("0" * 64, item["id"]))
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")

        # Restore metadata, then prove the bytes themselves are rehashed on retry.
        self.db._conn.execute("UPDATE evidence SET sha256=? WHERE id=?", (item["sha256"], item["id"]))
        self.db._conn.commit()
        path = Path(item["file_path"])
        path.chmod(0o600)
        path.write_bytes(b"changed evidence")
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")

    def test_existing_promotion_rejects_duplicate_json_keys_and_type_coercion(self) -> None:
        _, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        original = self.db._conn.execute(
            "SELECT provenance_json FROM finding_promotions WHERE finding_id=?",
            (promoted.finding_id,),
        ).fetchone()["provenance_json"]
        provenance = json.loads(original)
        for forged in (
            original.replace('"finding_id":', '"finding_id":"forged", "finding_id":', 1),
            json.dumps({**provenance, "program_id": 1.0}),
            json.dumps({**provenance, "program_id": True}),
        ):
            with self.subTest(forged=forged):
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (forged, promoted.finding_id),
                )
                self.db._conn.commit()
                with self.assertRaises(PromotionError):
                    self.service.promote(result.id, selected=True, reviewer_id="alice")
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (original, promoted.finding_id),
                )
                self.db._conn.commit()

    def test_get_provenance_rejects_corrupt_json_and_rechecks_identity(self) -> None:
        _, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        original = self.db._conn.execute(
            "SELECT provenance_json FROM finding_promotions WHERE finding_id=?",
            (promoted.finding_id,),
        ).fetchone()["provenance_json"]
        for forged in (
            '{"program_id":NaN}',
            original.replace('"finding_id":', '"finding_id":"forged", "finding_id":', 1),
        ):
            with self.subTest(forged=forged):
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (forged, promoted.finding_id),
                )
                self.db._conn.commit()
                with self.assertRaises(PromotionError):
                    self.service.get_provenance(promoted.finding_id)
                self.db._conn.execute(
                    "UPDATE finding_promotions SET provenance_json=? WHERE finding_id=?",
                    (original, promoted.finding_id),
                )
                self.db._conn.commit()

    def test_existing_schema_requires_primary_key_unique_and_not_null_constraints(self) -> None:
        for missing in ("derivation_pk", "finding_unique", "reviewer_not_null"):
            with self.subTest(missing=missing):
                self.db._conn.execute("DROP TABLE finding_promotions")
                columns = {
                    "derivation_result_id": "derivation_result_id TEXT NOT NULL PRIMARY KEY",
                    "program_id": "program_id INTEGER NOT NULL",
                    "finding_id": "finding_id TEXT NOT NULL UNIQUE",
                    "reviewer_id": "reviewer_id TEXT NOT NULL",
                    "selection_note": "selection_note TEXT NOT NULL",
                    "provenance_json": "provenance_json TEXT NOT NULL",
                    "promoted_at": "promoted_at TEXT NOT NULL",
                }
                if missing == "derivation_pk":
                    columns["derivation_result_id"] = "derivation_result_id TEXT NOT NULL"
                elif missing == "finding_unique":
                    columns["finding_id"] = "finding_id TEXT NOT NULL"
                else:
                    columns["reviewer_id"] = "reviewer_id TEXT"
                self.db._conn.execute(f"""CREATE TABLE finding_promotions (
                    {columns['derivation_result_id']} REFERENCES derivation_results(id) ON DELETE RESTRICT,
                    {columns['program_id']} REFERENCES programs(id) ON DELETE RESTRICT,
                    {columns['finding_id']} REFERENCES findings(id) ON DELETE RESTRICT,
                    {columns['reviewer_id']}, {columns['selection_note']},
                    {columns['provenance_json']}, {columns['promoted_at']}
                )""")
                self.db._conn.commit()
                with self.assertRaises(PromotionError):
                    FindingPromotionService(self.db)
                self.db._conn.execute("DROP TABLE finding_promotions")
                self.db._conn.commit()
                self.service._ensure_schema()

    def test_existing_promotion_rejects_swapped_matching_finding_id(self) -> None:
        _, result = self.add_result()
        promoted = self.service.promote(result.id, selected=True, reviewer_id="alice")
        row = self.db._conn.execute(
            "SELECT title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at,detail "
            "FROM findings WHERE id=?", (promoted.finding_id,)
        ).fetchone()
        replacement_id = "replacement-finding"
        self.db._conn.execute(
            "INSERT INTO findings(id,title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at,detail) "
            "VALUES(?,?,?,?,?,?,?,?,?)", (replacement_id, *tuple(row))
        )
        self.db._conn.execute(
            "UPDATE finding_promotions SET finding_id=? WHERE derivation_result_id=?",
            (replacement_id, result.id),
        )
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")

    def test_existing_promotion_rejects_cascade_foreign_keys(self) -> None:
        self.db._conn.execute("DROP TABLE finding_promotions")
        self.db._conn.execute("""CREATE TABLE finding_promotions (
            derivation_result_id TEXT PRIMARY KEY REFERENCES derivation_results(id) ON DELETE CASCADE,
            program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE RESTRICT,
            finding_id TEXT NOT NULL UNIQUE REFERENCES findings(id) ON DELETE RESTRICT,
            reviewer_id TEXT NOT NULL, selection_note TEXT NOT NULL,
            provenance_json TEXT NOT NULL, promoted_at TEXT NOT NULL
        )""")
        self.db._conn.commit()
        with self.assertRaises(PromotionError):
            FindingPromotionService(self.db)

    def test_modified_evidence_bytes_are_rejected_even_when_metadata_is_unchanged(self) -> None:
        item, result = self.add_result()
        path = Path(item["file_path"])
        path.chmod(0o600)
        path.write_bytes(b"NUBL-FINDING: forged after derivation")
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_evidence_from_two_programs_cannot_be_mixed(self) -> None:
        other_program = self.db.add_program("Program B")
        first = self.evidence.save(b"NUBL-FINDING: first", kind="fixture", tool_name="test-tool",
                                   tool_version="7", program_id=self.program_id)
        second = self.evidence.save(b"NUBL-FINDING: second", kind="fixture", tool_name="test-tool",
                                    tool_version="7", program_id=other_program)
        _, result = self.add_result(evidence_items=[first, second])
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)

    def test_promotion_schema_has_restricted_derivation_result_foreign_key(self) -> None:
        fks = {
            (row[2], row[3], row[4], row[6])
            for row in self.db._conn.execute("PRAGMA foreign_key_list(finding_promotions)")
        }
        self.assertIn(("derivation_results", "derivation_result_id", "id", "RESTRICT"), fks)
        with self.assertRaises(sqlite3.IntegrityError):
            self.db._conn.execute(
                "INSERT INTO finding_promotions(derivation_result_id,program_id,finding_id,reviewer_id,selection_note,provenance_json,promoted_at) "
                "VALUES(?,?,?,?,?,?,?)", ("orphan", self.program_id, "finding", "alice", "", "{}", "now")
            )
        self.db._conn.rollback()

    def test_two_connections_race_produces_one_promotion(self) -> None:
        _, result = self.add_result()
        second_db = Database(self.db.path)
        second_service = FindingPromotionService(second_db)
        outcomes: list[object] = []
        barrier = threading.Barrier(2)

        def run(service: FindingPromotionService) -> None:
            barrier.wait()
            try:
                outcomes.append(service.promote(result.id, selected=True, reviewer_id="alice", selection_note="race"))
            except Exception as exc:
                outcomes.append(exc)

        threads = [threading.Thread(target=run, args=(self.service,)), threading.Thread(target=run, args=(second_service,))]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        second_db.close()
        self.assertEqual(len(outcomes), 2)
        self.assertTrue(all(not isinstance(outcome, Exception) for outcome in outcomes), outcomes)
        self.assertEqual(len({outcome.finding_id for outcome in outcomes}), 1)
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 1)

    def test_invalid_reviewer_and_note_fail_before_writing(self) -> None:
        _, result = self.add_result()
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="bad/id")
        with self.assertRaises(PromotionError):
            self.service.promote(result.id, selected=True, reviewer_id="alice", selection_note="\x00")
        self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0], 0)


if __name__ == "__main__":
    unittest.main()
