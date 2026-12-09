"""Local-only immutable feedback outcome journal.

The database triggers are part of the trusted schema boundary: they protect the
journal for ordinary SQL writers, but are not tamperproof (a sufficiently
privileged SQLite connection can alter the schema). Python validation is an API
convenience and does not protect against direct SQL. Callers are responsible
for not sharing or concurrently tampering with the connection from other
threads; this module does not make a shared SQLite connection tamperproof.
"""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import re
import sqlite3
from typing import Any, Iterable, Iterator, Mapping


OUTCOMES = frozenset(
    {"pending", "accepted", "duplicate", "invalid", "out_of_scope", "informative"}
)
_ID = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
_MAX_NOTE = 2_000
_TIMESTAMP = re.compile(
    r"\A\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})\Z"
)

# Kept as a public description of the schema. Creation below deliberately uses
# individual statements so it never implicitly commits a caller transaction.
SCHEMA = """
CREATE TABLE feedback_outcomes (
    id INTEGER PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE RESTRICT,
    outcome TEXT NOT NULL CHECK(outcome IN (
        'pending', 'accepted', 'duplicate', 'invalid', 'out_of_scope', 'informative'
    )),
    recorded_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX idx_feedback_outcomes_finding_time
    ON feedback_outcomes(finding_id, recorded_at, id);
CREATE TRIGGER feedback_outcomes_no_update
BEFORE UPDATE ON feedback_outcomes
BEGIN
    SELECT RAISE(ABORT, 'feedback_outcomes is append-only');
END;
CREATE TRIGGER feedback_outcomes_no_delete
BEFORE DELETE ON feedback_outcomes
BEGIN
    SELECT RAISE(ABORT, 'feedback_outcomes is append-only');
END;
"""

_CREATE_TABLE = """CREATE TABLE feedback_outcomes (
    id INTEGER PRIMARY KEY,
    finding_id TEXT NOT NULL REFERENCES findings(id) ON DELETE RESTRICT,
    outcome TEXT NOT NULL CHECK(outcome IN (
        'pending', 'accepted', 'duplicate', 'invalid', 'out_of_scope', 'informative'
    )),
    recorded_at TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
)"""
_CREATE_INDEX = "CREATE INDEX idx_feedback_outcomes_finding_time ON feedback_outcomes(finding_id, recorded_at, id)"
_CREATE_UPDATE = """CREATE TRIGGER feedback_outcomes_no_update
BEFORE UPDATE ON feedback_outcomes
BEGIN
    SELECT RAISE(ABORT, 'feedback_outcomes is append-only');
END"""
_CREATE_DELETE = """CREATE TRIGGER feedback_outcomes_no_delete
BEFORE DELETE ON feedback_outcomes
BEGIN
    SELECT RAISE(ABORT, 'feedback_outcomes is append-only');
END"""
_OBJECTS = (
    ("feedback_outcomes", "table", _CREATE_TABLE),
    ("idx_feedback_outcomes_finding_time", "index", _CREATE_INDEX),
    ("feedback_outcomes_no_update", "trigger", _CREATE_UPDATE),
    ("feedback_outcomes_no_delete", "trigger", _CREATE_DELETE),
)


class FeedbackOutcomeError(ValueError):
    """Raised when a feedback outcome is malformed or cannot be recorded."""


def utc_now() -> str:
    """Return a canonical UTC timestamp with microseconds when non-zero."""
    now = datetime.now(timezone.utc)
    timespec = "microseconds" if now.microsecond else "seconds"
    return now.isoformat(timespec=timespec).replace("+00:00", "Z")


def _validate_finding_id(finding_id: Any) -> str:
    if not isinstance(finding_id, str) or not _ID.fullmatch(finding_id):
        raise FeedbackOutcomeError("finding_id غير صالح")
    return finding_id


def _validate_outcome(outcome: Any) -> str:
    if not isinstance(outcome, str) or outcome not in OUTCOMES:
        raise FeedbackOutcomeError("نتيجة feedback غير صالحة")
    return outcome


def _validate_note(note: Any) -> str:
    if not isinstance(note, str):
        raise FeedbackOutcomeError("الملاحظة يجب أن تكون نصاً")
    if len(note) > _MAX_NOTE or any(ord(char) < 32 and char not in "\t\n" for char in note):
        raise FeedbackOutcomeError("الملاحظة غير صالحة")
    return note


def _validate_timestamp(recorded_at: Any) -> str:
    if not isinstance(recorded_at, str) or not _TIMESTAMP.fullmatch(recorded_at):
        raise FeedbackOutcomeError("التاريخ غير صالح أو يتجاوز دقة الميكروثانية")
    try:
        parsed = datetime.fromisoformat(recorded_at.replace("Z", "+00:00"))
    except ValueError as exc:
        raise FeedbackOutcomeError("التاريخ غير صالح") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None or parsed.utcoffset().total_seconds() != 0:
        raise FeedbackOutcomeError("يجب أن يكون التاريخ UTC")
    has_fraction = "." in recorded_at.split("+", 1)[0].split("Z", 1)[0]
    timespec = "microseconds" if has_fraction else "seconds"
    return parsed.astimezone(timezone.utc).isoformat(timespec=timespec).replace("+00:00", "Z")


def _item_value(item: Mapping[str, Any] | Any, key: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(key, default)
    return getattr(item, key, default)


def _normal_sql(sql: str | None) -> str:
    return re.sub(r"\s+", " ", (sql or "").strip()).rstrip(";").lower()


class FeedbackOutcomeStore:
    """Transactional append-only store over a caller-owned SQLite connection."""

    def __init__(self, connection: sqlite3.Connection):
        if not isinstance(connection, sqlite3.Connection):
            raise TypeError("connection must be sqlite3.Connection")
        if connection.in_transaction:
            raise FeedbackOutcomeError("لا يمكن تهيئة feedback داخل معاملة قائمة")
        self.connection = connection
        self.connection.execute("PRAGMA foreign_keys = ON")
        if self.connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise FeedbackOutcomeError("تعذر تفعيل foreign_keys")
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        existing = {
            name: (kind, sql)
            for name, kind, sql in self.connection.execute(
                "SELECT name, type, sql FROM sqlite_master "
                "WHERE name IN (?, ?, ?, ?)",
                tuple(item[0] for item in _OBJECTS),
            )
        }
        if existing:
            if set(existing) != {item[0] for item in _OBJECTS}:
                raise FeedbackOutcomeError("مخطط feedback موجود لكنه غير مكتمل")
            for name, expected_type, expected_sql in _OBJECTS:
                kind, sql = existing[name]
                if kind != expected_type or _normal_sql(sql) != _normal_sql(expected_sql):
                    raise FeedbackOutcomeError(f"كائن feedback غير مطابق: {name}")
            self._verify_table_details()
            return
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            self.connection.execute(_CREATE_TABLE)
            self.connection.execute(_CREATE_INDEX)
            self.connection.execute(_CREATE_UPDATE)
            self.connection.execute(_CREATE_DELETE)
            self._verify_table_details()
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    def _verify_table_details(self) -> None:
        columns = [tuple(row) for row in self.connection.execute("PRAGMA table_info(feedback_outcomes)")]
        expected = [
            (0, "id", "INTEGER", 0, None, 1),
            (1, "finding_id", "TEXT", 1, None, 0),
            (2, "outcome", "TEXT", 1, None, 0),
            (3, "recorded_at", "TEXT", 1, None, 0),
            (4, "note", "TEXT", 1, "''", 0),
        ]
        if columns != expected:
            raise FeedbackOutcomeError("جدول feedback_outcomes غير مطابق")
        fk = [tuple(row) for row in self.connection.execute("PRAGMA foreign_key_list(feedback_outcomes)")]
        if not fk or fk[0][2] != "findings" or fk[0][3] != "finding_id" or fk[0][4] != "id" or fk[0][6] != "RESTRICT":
            raise FeedbackOutcomeError("مرجع findings في feedback_outcomes غير مطابق")

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        if self.connection.in_transaction:
            raise FeedbackOutcomeError("لا يمكن بدء معاملة feedback داخل معاملة قائمة")
        if self.connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise FeedbackOutcomeError("يجب تفعيل foreign_keys قبل كتابة feedback")
        try:
            self.connection.execute("BEGIN IMMEDIATE")
            yield self.connection
            self.connection.commit()
        except Exception:
            self.connection.rollback()
            raise

    @staticmethod
    def _validate_item(item: Mapping[str, Any] | Any) -> tuple[str, str, str, str]:
        finding_id = _validate_finding_id(_item_value(item, "finding_id"))
        outcome = _validate_outcome(_item_value(item, "outcome"))
        note = _validate_note(_item_value(item, "note", ""))
        recorded_at = _validate_timestamp(_item_value(item, "recorded_at", utc_now()))
        return finding_id, outcome, recorded_at, note

    def record(self, finding_id: str, outcome: str, *, note: str = "", recorded_at: str | None = None) -> dict[str, Any]:
        item = {"finding_id": finding_id, "outcome": outcome, "note": note, "recorded_at": recorded_at if recorded_at is not None else utc_now()}
        return self.record_many([item])[0]

    def record_many(self, items: Iterable[Mapping[str, Any] | Any]) -> list[dict[str, Any]]:
        prepared = [self._validate_item(item) for item in items]
        if not prepared:
            raise FeedbackOutcomeError("لا يمكن تسجيل دفعة فارغة")
        try:
            with self._transaction() as conn:
                rows: list[dict[str, Any]] = []
                for finding_id, outcome, recorded_at, note in prepared:
                    cursor = conn.execute(
                        "INSERT INTO feedback_outcomes(finding_id,outcome,recorded_at,note) VALUES(?,?,?,?)",
                        (finding_id, outcome, recorded_at, note),
                    )
                    rows.append({"id": int(cursor.lastrowid), "finding_id": finding_id, "outcome": outcome, "recorded_at": recorded_at, "note": note})
                return rows
        except sqlite3.IntegrityError as exc:
            raise FeedbackOutcomeError("finding_id غير موجود أو البيانات مرفوضة") from exc

    def list_for_finding(self, finding_id: str) -> list[dict[str, Any]]:
        finding_id = _validate_finding_id(finding_id)
        rows = self.connection.execute("SELECT id, finding_id, outcome, recorded_at, note FROM feedback_outcomes WHERE finding_id=? ORDER BY id", (finding_id,)).fetchall()
        return [dict(row) if isinstance(row, sqlite3.Row) else {"id": row[0], "finding_id": row[1], "outcome": row[2], "recorded_at": row[3], "note": row[4]} for row in rows]

    def count(self) -> int:
        return int(self.connection.execute("SELECT COUNT(*) FROM feedback_outcomes").fetchone()[0])


__all__ = ["FeedbackOutcomeError", "FeedbackOutcomeStore", "OUTCOMES", "SCHEMA", "utc_now"]
