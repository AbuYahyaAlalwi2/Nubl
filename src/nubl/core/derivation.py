"""Deterministic, local-only derivation from immutable EvidenceStore records.

The engine deliberately produces *candidate* results only.  It never confirms a
finding and never performs network I/O.  Its one built-in rule is intentionally
small and safe: it extracts explicit ``NUBL-FINDING:`` markers from UTF-8 text
artifacts, making the rule useful for fixtures and reproducible local analysis.

File reads are bounded and happen after the database snapshot is released.  On
POSIX, the evidence leaf is opened with ``O_NOFOLLOW`` when available.  Windows
uses the best available pre-open checks only; this is not a claim of protection
against a malicious concurrent replacement of parent directories.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .database import Database, utc_now
from .evidence import EvidenceStore

RULE_ID = "local.text_marker"
RULE_VERSION = "1.0.0"
RULE_KEY = f"{RULE_ID}@{RULE_VERSION}"
_MARKER = re.compile(r"^NUBL-FINDING:\s*(\S.*)\s*$")

# These are deliberately conservative resource limits for a local derivation.
MAX_EVIDENCE_COUNT = 128
MAX_TOTAL_EVIDENCE_BYTES = 16 * 1024 * 1024
MAX_EVIDENCE_BYTES = 8 * 1024 * 1024
MAX_MARKERS = 256
MAX_MARKER_LENGTH = 4096
MAX_EVIDENCE_ID_LENGTH = 256
_READ_CHUNK_SIZE = 1024 * 1024


class EvidenceIntegrityError(ValueError):
    """Raised when an evidence row or its content-addressed file is invalid."""


class DerivationError(ValueError):
    """Raised for invalid derivation requests or unsupported rules."""


@dataclass(frozen=True)
class DerivationResult:
    id: str
    rule_id: str
    rule_version: str
    status: str
    confirmed: bool
    title: str
    detail: str
    confidence: float
    evidence_ids: tuple[str, ...]
    evidence_hashes: tuple[str, ...]
    result_sha256: str
    created_at: str

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "rule_id": self.rule_id, "rule_version": self.rule_version,
            "status": self.status, "confirmed": self.confirmed, "title": self.title,
            "detail": self.detail, "confidence": self.confidence,
            "evidence_ids": list(self.evidence_ids), "evidence_hashes": list(self.evidence_hashes),
            "result_sha256": self.result_sha256, "created_at": self.created_at,
        }


class DerivationEngine:
    """Run one versioned rule against local evidence and persist replay metadata."""

    def __init__(self, database: Database, evidence_store: EvidenceStore):
        self.database = database
        self.evidence_store = evidence_store
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self.database.transaction() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS derivation_rules (
                    rule_id TEXT NOT NULL,
                    rule_version TEXT NOT NULL,
                    description TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    PRIMARY KEY(rule_id, rule_version)
                );
                CREATE TABLE IF NOT EXISTS derivation_results (
                    id TEXT PRIMARY KEY,
                    rule_id TEXT NOT NULL,
                    rule_version TEXT NOT NULL,
                    status TEXT NOT NULL CHECK(status = 'candidate'),
                    confirmed INTEGER NOT NULL DEFAULT 0 CHECK(confirmed = 0),
                    title TEXT NOT NULL,
                    detail TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    evidence_ids_json TEXT NOT NULL,
                    evidence_hashes_json TEXT NOT NULL,
                    result_sha256 TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS derivation_result_evidence (
                    result_id TEXT NOT NULL REFERENCES derivation_results(id) ON DELETE CASCADE,
                    evidence_id TEXT NOT NULL,
                    evidence_sha256 TEXT NOT NULL,
                    PRIMARY KEY(result_id, evidence_id)
                );
            """)
            conn.execute(
                "INSERT OR IGNORE INTO derivation_rules(rule_id,rule_version,description,created_at) VALUES(?,?,?,?)",
                (RULE_ID, RULE_VERSION, "Extract explicit NUBL-FINDING markers from local UTF-8 evidence", utc_now()),
            )

    @staticmethod
    def _canonical(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))

    def _read_verified_file(self, item: dict[str, Any]) -> bytes:
        """Read one evidence file through an fd, hashing exactly the bytes read.

        The resolved path is checked before opening and the descriptor is checked
        with fstat.  O_NOFOLLOW closes the leaf-symlink replacement window on
        platforms that provide it.  On Windows the fallback cannot guarantee
        safety against concurrent malicious parent-directory replacement.
        """
        evidence_id = item["id"]
        try:
            root = self.evidence_store.root.resolve(strict=True)
            raw_path = Path(item["file_path"])
            # Check the database-provided leaf before resolve; otherwise resolve()
            # would erase the fact that the requested object was a symlink.
            if raw_path.is_symlink():
                raise OSError("symlink leaf")
            candidate = raw_path.resolve(strict=False)
            candidate.relative_to(root)
            if not candidate.is_file():
                raise OSError("not a regular file")
            if os.name == "nt" and candidate.is_symlink():
                raise OSError("symlink leaf")

            flags = os.O_RDONLY
            if hasattr(os, "O_BINARY"):
                flags |= os.O_BINARY
            nofollow = getattr(os, "O_NOFOLLOW", 0)
            flags |= nofollow
            fd = os.open(candidate, flags)
            try:
                before = os.fstat(fd)
                if not stat.S_ISREG(before.st_mode):
                    raise OSError("not a regular file")
                if before.st_size > MAX_EVIDENCE_BYTES:
                    raise DerivationError("حجم الدليل يتجاوز الحد المسموح")
                digest = hashlib.sha256()
                chunks: list[bytes] = []
                total = 0
                with os.fdopen(fd, "rb", closefd=True) as handle:
                    fd = -1
                    while True:
                        chunk = handle.read(_READ_CHUNK_SIZE)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > MAX_EVIDENCE_BYTES:
                            raise DerivationError("حجم الدليل يتجاوز الحد المسموح")
                        digest.update(chunk)
                        chunks.append(chunk)
                after = os.stat(candidate, follow_symlinks=False)
                if (not stat.S_ISREG(after.st_mode) or
                        before.st_dev != after.st_dev or before.st_ino != after.st_ino or
                        before.st_size != after.st_size):
                    raise OSError("evidence file changed during read")
                content = b"".join(chunks)
            finally:
                if fd != -1:
                    os.close(fd)
        except DerivationError:
            raise
        except (OSError, ValueError, RuntimeError) as exc:
            raise EvidenceIntegrityError(f"تعذر قراءة الدليل: {evidence_id}") from exc
        if digest.hexdigest() != item["sha256"]:
            raise EvidenceIntegrityError(f"بصمة الدليل لا تطابق الملف: {evidence_id}")
        return content

    def _load_verified(self, evidence_ids: list[str]) -> tuple[list[dict[str, Any]], list[bytes]]:
        if not evidence_ids or any(not isinstance(item, str) or not item for item in evidence_ids):
            raise DerivationError("يجب تمرير معرف دليل واحد على الأقل")
        if len(evidence_ids) > MAX_EVIDENCE_COUNT:
            raise DerivationError("عدد الأدلة يتجاوز الحد المسموح")
        if any(len(item) > MAX_EVIDENCE_ID_LENGTH for item in evidence_ids):
            raise DerivationError("معرف الدليل طويل جداً")
        if len(set(evidence_ids)) != len(evidence_ids):
            raise DerivationError("لا تكرر معرف الدليل")

        # Snapshot rows only; never hold the database lock while doing filesystem I/O.
        with self.database._lock:
            rows = [self.database._conn.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
                    for evidence_id in evidence_ids]
        records: list[dict[str, Any]] = []
        contents: list[bytes] = []
        total = 0
        for evidence_id, row in zip(evidence_ids, rows):
            if row is None:
                raise EvidenceIntegrityError(f"الدليل غير موجود: {evidence_id}")
            item = dict(row)
            content = self._read_verified_file(item)
            total += len(content)
            if total > MAX_TOTAL_EVIDENCE_BYTES:
                raise DerivationError("إجمالي حجم الأدلة يتجاوز الحد المسموح")
            records.append(item)
            contents.append(content)
        return records, contents

    def derive(self, evidence_ids: list[str] | tuple[str, ...], *, rule_id: str = RULE_ID,
               rule_version: str = RULE_VERSION) -> DerivationResult:
        if (rule_id, rule_version) != (RULE_ID, RULE_VERSION):
            raise DerivationError("قاعدة الاشتقاق غير مدعومة أو إصدارها غير معروف")
        values = self._derive_values(evidence_ids, rule_id, rule_version)
        with self.database.transaction() as conn:
            return self._persist_values(conn, rule_id, rule_version, values)

    def _derive_values(self, evidence_ids: list[str] | tuple[str, ...],
                       rule_id: str, rule_version: str) -> tuple[
            list[dict[str, Any]], tuple[str, ...], tuple[str, ...], str, str, float, str]:
        """Compute a candidate without changing SQLite state."""
        records, contents = self._load_verified(list(evidence_ids))
        ids = tuple(item["id"] for item in records)
        hashes = tuple(item["sha256"] for item in records)
        markers: list[str] = []
        for content in contents:
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError:
                continue
            for line in text.splitlines():
                match = _MARKER.match(line)
                if not match:
                    continue
                marker = match.group(1)
                if len(marker) > MAX_MARKER_LENGTH:
                    raise DerivationError("طول علامة الدليل يتجاوز الحد المسموح")
                markers.append(marker)
                if len(markers) > MAX_MARKERS:
                    raise DerivationError("عدد علامات الدليل يتجاوز الحد المسموح")
        if markers:
            title = markers[0]
            detail = "\n".join(markers)
            confidence = 0.5
        else:
            title = "No deterministic finding"
            detail = "The versioned local rule found no explicit NUBL-FINDING marker."
            confidence = 0.0
        payload = {
            "rule_id": rule_id, "rule_version": rule_version,
            "evidence_ids": list(ids), "evidence_hashes": list(hashes),
            "title": title, "detail": detail, "confidence": confidence,
            "status": "candidate", "confirmed": False,
        }
        result_hash = hashlib.sha256(self._canonical(payload).encode("utf-8")).hexdigest()
        return records, ids, hashes, title, detail, confidence, result_hash

    @staticmethod
    def _persist_values(conn: Any, rule_id: str, rule_version: str,
                        values: tuple[list[dict[str, Any]], tuple[str, ...], tuple[str, ...], str, str, float, str]) -> DerivationResult:
        records, ids, hashes, title, detail, confidence, result_hash = values
        result_id = str(uuid.uuid4())
        created_at = utc_now()
        conn.execute(
            """INSERT INTO derivation_results
            (id,rule_id,rule_version,status,confirmed,title,detail,confidence,evidence_ids_json,
             evidence_hashes_json,result_sha256,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)""",
            (result_id, rule_id, rule_version, "candidate", 0, title, detail, confidence,
             json.dumps(ids), json.dumps(hashes), result_hash, created_at),
        )
        conn.executemany(
            "INSERT INTO derivation_result_evidence(result_id,evidence_id,evidence_sha256) VALUES(?,?,?)",
            [(result_id, item["id"], item["sha256"]) for item in records],
        )
        conn.execute(
            "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
            ("derivation.created", result_id, DerivationEngine._canonical({"rule": RULE_KEY, "evidence_ids": list(ids)}), created_at),
        )
        return DerivationResult(result_id, rule_id, rule_version, "candidate", False, title, detail,
                                confidence, ids, hashes, result_hash, created_at)

    def get_result(self, result_id: str) -> DerivationResult | None:
        with self.database._lock:
            row = self.database._conn.execute("SELECT * FROM derivation_results WHERE id=?", (result_id,)).fetchone()
        return self._row_to_result(row) if row else None

    def replay(self, result_id: str) -> DerivationResult:
        original = self.get_result(result_id)
        if original is None:
            raise DerivationError(f"النتيجة غير موجودة: {result_id}")
        if (original.rule_id, original.rule_version) != (RULE_ID, RULE_VERSION):
            raise DerivationError("قاعدة الاشتقاق غير مدعومة أو إصدارها غير معروف")
        values = self._derive_values(list(original.evidence_ids), original.rule_id, original.rule_version)
        if values[-1] != original.result_sha256:
            raise DerivationError("إعادة الاشتقاق غير حتمية")
        # Compare before opening the write transaction: a failed replay must not
        # create either a result row or its audit entry.  The helper only writes
        # through this already-open transaction, avoiding nested BEGIN calls.
        with self.database.transaction() as conn:
            return self._persist_values(conn, original.rule_id, original.rule_version, values)

    def list_results(self) -> list[DerivationResult]:
        with self.database._lock:
            rows = self.database._conn.execute("SELECT * FROM derivation_results ORDER BY created_at DESC, id DESC").fetchall()
        return [self._row_to_result(row) for row in rows]

    @staticmethod
    def _row_to_result(row: Any) -> DerivationResult:
        return DerivationResult(
            row["id"], row["rule_id"], row["rule_version"], row["status"], bool(row["confirmed"]),
            row["title"], row["detail"], float(row["confidence"]),
            tuple(json.loads(row["evidence_ids_json"])), tuple(json.loads(row["evidence_hashes_json"])),
            row["result_sha256"], row["created_at"],
        )
