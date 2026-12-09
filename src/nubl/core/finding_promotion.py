"""Explicit-human promotion of a verified derivation candidate into ``findings``.

Promotion is fail-closed: all evidence must belong to one existing program,
and the bytes read from each content-addressed file must match its recorded
SHA-256.  This does not prove that an attacker who rewrites both SQLite and
the archive did not rewrite history; hashing only detects a mismatch at read
time.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .database import Database, utc_now

SERVICE_VERSION = "1.2.0"
_NO_FINDING = "no deterministic finding"
_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_HEX_SHA256 = re.compile(r"\A[0-9a-f]{64}\Z")
_READ_CHUNK_SIZE = 1024 * 1024
_PROMOTION_COLUMNS = {
    "derivation_result_id", "program_id", "finding_id", "reviewer_id",
    "selection_note", "provenance_json", "promoted_at",
}
_PROMOTION_COLUMN_DEFINITIONS = {
    "derivation_result_id": ("TEXT", 1),
    "program_id": ("INTEGER", 1),
    "finding_id": ("TEXT", 1),
    "reviewer_id": ("TEXT", 1),
    "selection_note": ("TEXT", 1),
    "provenance_json": ("TEXT", 1),
    "promoted_at": ("TEXT", 1),
}


class PromotionError(ValueError):
    """Raised when a candidate or promotion schema cannot be trusted."""


@dataclass(frozen=True)
class PromotionResult:
    finding_id: str
    derivation_result_id: str
    provenance: dict[str, Any]
    created: bool


class FindingPromotionService:
    """Promote only an explicitly selected, integrity-checked candidate."""

    def __init__(self, database: Database):
        self.database = database
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        """Create the new schema, but never silently retrofit an old table."""
        with self.database.transaction() as conn:
            if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise PromotionError("يجب تفعيل قيود foreign_keys قبل الترقية")
            existing = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='finding_promotions'"
            ).fetchone()
            if existing is None:
                conn.execute("""CREATE TABLE finding_promotions (
                    derivation_result_id TEXT NOT NULL PRIMARY KEY
                        REFERENCES derivation_results(id) ON DELETE RESTRICT,
                    program_id INTEGER NOT NULL
                        REFERENCES programs(id) ON DELETE RESTRICT,
                    finding_id TEXT NOT NULL UNIQUE
                        REFERENCES findings(id) ON DELETE RESTRICT,
                    reviewer_id TEXT NOT NULL,
                    selection_note TEXT NOT NULL,
                    provenance_json TEXT NOT NULL,
                    promoted_at TEXT NOT NULL
                )""")
                conn.execute(
                    "CREATE INDEX idx_finding_promotions_finding "
                    "ON finding_promotions(finding_id)"
                )
            else:
                table_info = conn.execute("PRAGMA table_info(finding_promotions)").fetchall()
                columns = {row[1] for row in table_info}
                foreign_keys = {
                    (row[2], row[3], row[4])
                    for row in conn.execute("PRAGMA foreign_key_list(finding_promotions)")
                }
                required_fks = {
                    ("derivation_results", "derivation_result_id", "id", "RESTRICT"),
                    ("programs", "program_id", "id", "RESTRICT"),
                    ("findings", "finding_id", "id", "RESTRICT"),
                }
                actual_fks = {(table, child, parent, on_delete)
                              for table, child, parent, on_delete in (
                                  (row[2], row[3], row[4], row[6])
                                  for row in conn.execute("PRAGMA foreign_key_list(finding_promotions)"))}
                definitions_ok = (
                    columns == _PROMOTION_COLUMNS
                    and len(table_info) == len(_PROMOTION_COLUMN_DEFINITIONS)
                    and all(
                        row[2].upper() == expected_type and row[3] == expected_not_null
                        for row in table_info
                        for expected_type, expected_not_null in (
                            _PROMOTION_COLUMN_DEFINITIONS[row[1]],
                        )
                    )
                )
                primary_key_ok = (
                    sum(row[5] > 0 for row in table_info) == 1
                    and next((row[1] for row in table_info if row[5] > 0), None)
                    == "derivation_result_id"
                )
                unique_finding_ok = False
                for index in conn.execute("PRAGMA index_list(finding_promotions)"):
                    if index[2] != 1 or index[4]:
                        continue
                    index_name = index[1].replace('"', '""')
                    index_columns = conn.execute(
                        f'PRAGMA index_info("{index_name}")'
                    ).fetchall()
                    if [item[2] for item in index_columns] == ["finding_id"]:
                        unique_finding_ok = True
                        break
                if (not definitions_ok or not primary_key_ok or not unique_finding_ok
                        or actual_fks != required_fks):
                    raise PromotionError("مخطط finding_promotions القديم غير متوافق؛ لم تتم ترقيته تلقائياً")
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_finding_promotions_finding "
                    "ON finding_promotions(finding_id)"
                )

    @staticmethod
    def _canonical(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    @staticmethod
    def _parse_json(value: Any) -> Any:
        """Parse JSON without accepting duplicate keys or non-JSON constants."""
        def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError("duplicate JSON key")
                result[key] = item
            return result

        if not isinstance(value, str):
            raise ValueError("JSON must be text")
        return json.loads(value, object_pairs_hook=reject_duplicates,
                          parse_constant=lambda constant: (_ for _ in ()).throw(ValueError(constant)))

    @staticmethod
    def _strict_equal(left: Any, right: Any) -> bool:
        """Compare JSON values without Python's bool/int or int/float coercion."""
        if type(left) is not type(right):
            return False
        if isinstance(left, dict):
            return (left.keys() == right.keys()
                    and all(FindingPromotionService._strict_equal(left[key], right[key])
                            for key in left))
        if isinstance(left, list):
            return len(left) == len(right) and all(
                FindingPromotionService._strict_equal(a, b) for a, b in zip(left, right))
        return left == right

    @staticmethod
    def _require_reviewer(reviewer_id: Any) -> str:
        if not isinstance(reviewer_id, str) or not _ID.fullmatch(reviewer_id):
            raise PromotionError("معرّف المراجع البشري غير صالح")
        return reviewer_id

    @staticmethod
    def _require_note(note: Any) -> str:
        if not isinstance(note, str) or len(note) > 2000 or any(ord(c) < 32 and c not in "\t\n" for c in note):
            raise PromotionError("ملاحظة الاختيار غير صالحة")
        return note

    @staticmethod
    def _verified_file_hash(file_path: Any, expected_hash: Any, evidence_id: str) -> str:
        """Hash bytes through one fd and reject missing, symlink, or changed files."""
        if (not isinstance(file_path, str) or not isinstance(expected_hash, str)
                or not _HEX_SHA256.fullmatch(expected_hash)):
            raise PromotionError("بيانات ملف الدليل تالفة")
        path = Path(file_path)
        if path.name != f"{expected_hash}.bin" or path.parent.name != expected_hash[:2]:
            raise PromotionError(f"مسار الدليل غير محتوي أو غير مطابق: {evidence_id}")
        try:
            if path.is_symlink() or path.resolve(strict=False) != path.absolute():
                raise OSError("symlink path")
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            fd = os.open(path, flags)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode):
                    raise OSError("not a regular file")
                digest = hashlib.sha256()
                with os.fdopen(fd, "rb", closefd=True) as handle:
                    fd = -1
                    while True:
                        chunk = handle.read(_READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        digest.update(chunk)
                after = os.stat(path, follow_symlinks=False)
                if (not stat.S_ISREG(after.st_mode) or before.st_dev != after.st_dev
                        or before.st_ino != after.st_ino or before.st_size != after.st_size):
                    raise OSError("file changed during read")
            finally:
                if fd != -1:
                    os.close(fd)
        except (OSError, ValueError, RuntimeError) as exc:
            raise PromotionError(f"الدليل مفقود أو غير قابل للتحقق: {evidence_id}") from exc
        actual = digest.hexdigest()
        if actual != expected_hash:
            raise PromotionError(f"بصمة bytes الدليل لا تطابق provenance: {evidence_id}")
        return actual

    def _load_and_validate(self, conn: Any, result_id: Any) -> dict[str, Any]:
        if not isinstance(result_id, str) or not result_id.strip():
            raise PromotionError("معرّف نتيجة الاشتقاق مطلوب")
        row = conn.execute("SELECT * FROM derivation_results WHERE id=?", (result_id,)).fetchone()
        if row is None:
            raise PromotionError("نتيجة الاشتقاق غير موجودة")
        result = dict(row)
        try:
            if result["status"] != "candidate" or bool(result["confirmed"]):
                raise PromotionError("لا يمكن ترقية نتيجة غير مرشحة أو مؤكدة")
            title = result["title"]
            if not isinstance(title, str) or not title.strip() or title.strip().casefold() == _NO_FINDING:
                raise PromotionError("لا يمكن ترقية نتيجة No deterministic finding")
            confidence = float(result["confidence"])
            if not math.isfinite(confidence) or confidence <= 0 or confidence > 1:
                raise PromotionError("ثقة نتيجة الاشتقاق غير مؤهلة")
            evidence_ids = self._parse_json(result["evidence_ids_json"])
            evidence_hashes = self._parse_json(result["evidence_hashes_json"])
        except PromotionError:
            raise
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            raise PromotionError("بيانات نتيجة الاشتقاق تالفة") from exc
        if (not isinstance(evidence_ids, list) or not evidence_ids
                or not all(isinstance(item, str) and item for item in evidence_ids)
                or not isinstance(evidence_hashes, list)
                or len(evidence_ids) != len(evidence_hashes)
                or len(set(evidence_ids)) != len(evidence_ids)
                or any(not isinstance(item, str) or not _HEX_SHA256.fullmatch(item) for item in evidence_hashes)):
            raise PromotionError("أدلة نتيجة الاشتقاق ناقصة أو تالفة أو مكررة")
        links = conn.execute(
            "SELECT evidence_id,evidence_sha256 FROM derivation_result_evidence "
            "WHERE result_id=? ORDER BY rowid", (result_id,)
        ).fetchall()
        if [(r["evidence_id"], r["evidence_sha256"]) for r in links] != list(zip(evidence_ids, evidence_hashes)):
            raise PromotionError("روابط أدلة نتيجة الاشتقاق لا تطابق النتيجة")

        evidence: list[dict[str, Any]] = []
        program_ids: set[int] = set()
        for evidence_id, expected_hash in zip(evidence_ids, evidence_hashes):
            item = conn.execute(
                "SELECT id,program_id,sha256,file_path,kind,tool_name,tool_version,captured_at "
                "FROM evidence WHERE id=?", (evidence_id,)
            ).fetchone()
            if item is None:
                raise PromotionError("دليل النتيجة مفقود أو تالف")
            if type(item["program_id"]) is not int or item["program_id"] <= 0:
                raise PromotionError("ملكية دليل النتيجة مفقودة أو تالفة")
            if item["sha256"] != expected_hash:
                raise PromotionError("بصمة دليل النتيجة لا تطابق provenance")
            self._verified_file_hash(item["file_path"], expected_hash, evidence_id)
            program_ids.add(item["program_id"])
            evidence.append({"id": item["id"], "sha256": expected_hash, "kind": item["kind"],
                             "tool_name": item["tool_name"], "tool_version": item["tool_version"],
                             "captured_at": item["captured_at"]})
        if len(program_ids) != 1:
            raise PromotionError("أدلة النتيجة لا تنتمي إلى برنامج واحد")
        program_id = program_ids.pop()
        if conn.execute("SELECT 1 FROM programs WHERE id=?", (program_id,)).fetchone() is None:
            raise PromotionError("برنامج الدليل غير موجود")

        payload = {
            "rule_id": result["rule_id"], "rule_version": result["rule_version"],
            "evidence_ids": evidence_ids, "evidence_hashes": evidence_hashes,
            "title": result["title"], "detail": result["detail"], "confidence": confidence,
            "status": "candidate", "confirmed": False,
        }
        expected_result_hash = hashlib.sha256(self._canonical(payload).encode("utf-8")).hexdigest()
        if result["result_sha256"] != expected_result_hash:
            raise PromotionError("بصمة نتيجة الاشتقاق غير صحيحة")
        return {"id": result_id, "program_id": program_id, "title": result["title"],
                "detail": result["detail"], "confidence": confidence, "rule_id": result["rule_id"],
                "rule_version": result["rule_version"], "result_sha256": result["result_sha256"],
                "evidence": evidence}

    def _validate_existing_promotion(self, conn: Any, existing: Any,
                                     result: dict[str, Any]) -> dict[str, Any]:
        """Revalidate every persisted input before serving an idempotent result."""
        try:
            stored = self._parse_json(existing["provenance_json"])
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise PromotionError("provenance المحفوظة تالفة") from exc
        if not isinstance(stored, dict):
            raise PromotionError("provenance المحفوظة ليست كائناً صالحاً")

        finding_id = existing["finding_id"]
        reviewer_id = self._require_reviewer(existing["reviewer_id"])
        selection_note = self._require_note(existing["selection_note"])
        promoted_at = existing["promoted_at"]
        if not isinstance(promoted_at, str) or not promoted_at:
            raise PromotionError("وقت الترقية المحفوظ غير صالح")
        if (existing["derivation_result_id"] != result["id"]
                or existing["program_id"] != result["program_id"]
                or not isinstance(finding_id, str) or not finding_id):
            raise PromotionError("مراجع الترقية المحفوظة لا تطابق النتيجة")

        finding = conn.execute("SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
        if finding is None:
            raise PromotionError("finding التابع للترقية مفقود")
        try:
            finding_evidence_ids = self._parse_json(finding["evidence_ids_json"])
        except (TypeError, ValueError, json.JSONDecodeError) as exc:
            raise PromotionError("أدلة finding المحفوظة تالفة") from exc
        expected_evidence_ids = [item["id"] for item in result["evidence"]]
        if (finding["title"] != result["title"] or finding["status"] != "candidate"
                or finding["confidence"] != result["confidence"]
                or finding["rule_id"] != result["rule_id"]
                or finding["rule_version"] != result["rule_version"]
                or finding["detail"] != result["detail"]
                or finding["created_at"] != promoted_at
                or finding_evidence_ids != expected_evidence_ids):
            raise PromotionError("بيانات finding لا تطابق نتيجة الترقية")

        expected = {
            "service": "finding_promotion", "service_version": SERVICE_VERSION,
            "derivation_result_id": result["id"],
            "derivation_result_sha256": result["result_sha256"],
            "finding_id": finding_id,
            "program_id": result["program_id"], "rule_id": result["rule_id"],
            "rule_version": result["rule_version"], "evidence": result["evidence"],
            "human_selection": {"selected": True, "reviewer_id": reviewer_id,
                                 "note": selection_note},
            "promoted_at": promoted_at,
        }
        if not self._strict_equal(stored, expected):
            raise PromotionError("provenance المحفوظة لا تطابق بيانات الترقية")
        return stored

    def promote(self, derivation_result_id: str, *, selected: bool, reviewer_id: str,
                selection_note: str = "") -> PromotionResult:
        if type(selected) is not bool or selected is not True:
            raise PromotionError("الترقية تتطلب اختياراً بشرياً صريحاً")
        reviewer_id = self._require_reviewer(reviewer_id)
        selection_note = self._require_note(selection_note)
        with self.database.transaction() as conn:
            existing = conn.execute(
                "SELECT * FROM finding_promotions WHERE derivation_result_id=?", (derivation_result_id,)
            ).fetchone()
            if existing is not None:
                if existing["reviewer_id"] != reviewer_id or existing["selection_note"] != selection_note:
                    raise PromotionError("نتيجة الاشتقاق رُقّيت سابقاً باختيار بشري مختلف")
                result = self._load_and_validate(conn, derivation_result_id)
                stored = self._validate_existing_promotion(conn, existing, result)
                return PromotionResult(existing["finding_id"], derivation_result_id, stored, False)
            result = self._load_and_validate(conn, derivation_result_id)
            finding_id = str(uuid.uuid4())
            promoted_at = utc_now()
            provenance = {
                "service": "finding_promotion", "service_version": SERVICE_VERSION,
                "derivation_result_id": result["id"], "derivation_result_sha256": result["result_sha256"],
                "finding_id": finding_id,
                "program_id": result["program_id"], "rule_id": result["rule_id"],
                "rule_version": result["rule_version"], "evidence": result["evidence"],
                "human_selection": {"selected": True, "reviewer_id": reviewer_id, "note": selection_note},
                "promoted_at": promoted_at,
            }
            provenance_json = self._canonical(provenance)
            conn.execute(
                "INSERT INTO findings(id,title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at,detail) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (finding_id, result["title"], "candidate", result["confidence"], result["rule_id"],
                 result["rule_version"], self._canonical([item["id"] for item in result["evidence"]]),
                 promoted_at, result["detail"]),
            )
            conn.execute(
                "INSERT INTO finding_promotions(derivation_result_id,program_id,finding_id,reviewer_id,selection_note,provenance_json,promoted_at) "
                "VALUES(?,?,?,?,?,?,?)",
                (result["id"], result["program_id"], finding_id, reviewer_id, selection_note, provenance_json, promoted_at),
            )
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("finding.promoted", finding_id, provenance_json, promoted_at),
            )
            return PromotionResult(finding_id, derivation_result_id, provenance, True)

    def get_provenance(self, finding_id: str) -> dict[str, Any] | None:
        if not isinstance(finding_id, str) or not finding_id:
            raise PromotionError("معرّف finding غير صالح")
        with self.database._lock:
            conn = self.database._conn
            row = conn.execute(
                "SELECT * FROM finding_promotions WHERE finding_id=?", (finding_id,)
            ).fetchone()
            if row is None:
                return None
            result = self._load_and_validate(conn, row["derivation_result_id"])
            return self._validate_existing_promotion(conn, row, result)


__all__ = ["FindingPromotionService", "PromotionError", "PromotionResult", "SERVICE_VERSION"]
