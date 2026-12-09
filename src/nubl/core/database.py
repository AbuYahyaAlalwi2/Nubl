"""SQLite persistence for the Nubl local-first research lab."""
from __future__ import annotations

import hashlib
import json
import math
import sqlite3
import threading
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator
from urllib.parse import urlsplit
from .capability_source import validate_policy_source_url

from .hosts import normalize_scope_pattern
from .scope_errors import ScopeDenied


_CAPABILITY_CATEGORIES = {"passive", "active-safe", "intrusive", "state-changing"}
# Input-only bounds. JSON rows already persisted are decoded unchanged.
MAX_ALLOWED_HOSTS = 128
MAX_EXCLUDED_HOSTS = 128
MAX_ALLOWED_ACTIONS = 128
MAX_CAPABILITY_ITEM_LENGTH = 256
_MAX_EVIDENCE_LIST_LIMIT = 10_000


def _validate_capability_input(data: dict[str, Any]) -> None:
    """Validate all persisted capability fields before opening a transaction."""
    if not isinstance(data, dict):
        raise ValueError("بيانات التصريح غير صالحة")
    required = {"id", "program_id", "allowed_hosts", "allowed_actions", "category",
                "starts_at", "expires_at", "max_rps", "max_concurrency", "source_url"}
    if not required.issubset(data):
        raise ValueError("بيانات التصريح ناقصة")
    if not isinstance(data["id"], str) or not data["id"].strip() or len(data["id"]) > 200:
        raise ValueError("معرّف التصريح غير صالح")
    if not isinstance(data["program_id"], int) or isinstance(data["program_id"], bool) or data["program_id"] < 1:
        raise ValueError("معرّف البرنامج غير صالح")
    for field in ("allowed_hosts", "excluded_hosts"):
        values = data.get(field, [])
        if not isinstance(values, list) or (field == "allowed_hosts" and not values):
            raise ValueError("قائمة المضيفين غير صالحة")
        limit = MAX_ALLOWED_HOSTS if field == "allowed_hosts" else MAX_EXCLUDED_HOSTS
        if len(values) > limit:
            raise ValueError("قائمة المضيفين تتجاوز الحد المسموح")
        if any(not isinstance(value, str) or not value.strip() for value in values):
            raise ValueError("قائمة المضيفين غير صالحة")
        if any(len(value) > MAX_CAPABILITY_ITEM_LENGTH for value in values):
            raise ValueError("عنصر قائمة المضيفين طويل جداً")
        for value in values:
            try:
                normalize_scope_pattern(value)
            except ScopeDenied as exc:
                raise ValueError("قائمة المضيفين غير صالحة") from exc
    actions = data["allowed_actions"]
    if not isinstance(actions, list) or not actions or any(not isinstance(a, str) or not a.strip() for a in actions):
        raise ValueError("قائمة الإجراءات غير صالحة")
    if len(actions) > MAX_ALLOWED_ACTIONS:
        raise ValueError("قائمة الإجراءات تتجاوز الحد المسموح")
    if any(len(action) > MAX_CAPABILITY_ITEM_LENGTH for action in actions):
        raise ValueError("عنصر قائمة الإجراءات طويل جداً")
    if not isinstance(data["category"], str) or data["category"] not in _CAPABILITY_CATEGORIES:
        raise ValueError("فئة التصريح غير معروفة")
    if data.get("status", "active") not in {"active", "revoked"}:
        raise ValueError("حالة التصريح غير صالحة")
    approved = data.get("approved", False)
    if type(approved) not in (bool, int) or (isinstance(approved, int) and approved not in (0, 1)):
        raise ValueError("حالة اعتماد التصريح غير صالحة")
    parsed_times = []
    for field in ("starts_at", "expires_at"):
        value = data[field]
        if not isinstance(value, str):
            raise ValueError("الفترة الزمنية غير صالحة")
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None or parsed.utcoffset() is None:
            raise ValueError("يجب أن تتضمن الفترة منطقة زمنية")
        parsed_times.append(parsed)
    if parsed_times[0] >= parsed_times[1]:
        raise ValueError("الفترة الزمنية غير صالحة")
    if not isinstance(data["max_rps"], (int, float)) or isinstance(data["max_rps"], bool) or not math.isfinite(data["max_rps"]) or data["max_rps"] <= 0:
        raise ValueError("حد معدل الطلبات غير صالح")
    if not isinstance(data["max_concurrency"], int) or isinstance(data["max_concurrency"], bool) or data["max_concurrency"] < 1:
        raise ValueError("حد التوازي غير صالح")
    source = data["source_url"]
    parsed_source = urlsplit(source) if isinstance(source, str) else None
    if (parsed_source is None or parsed_source.scheme.lower() not in {"http", "https"}
            or not parsed_source.hostname or parsed_source.username or parsed_source.password
            or parsed_source.query or parsed_source.fragment):
        raise ValueError("مصدر التصريح يجب أن يكون رابطاً مرجعياً HTTP أو HTTPS بلا أسرار")

SCHEMA = """
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS programs (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    platform_url TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS policies (
    id INTEGER PRIMARY KEY,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    source_url TEXT NOT NULL,
    content TEXT NOT NULL,
    content_sha256 TEXT NOT NULL,
    captured_at TEXT NOT NULL,
    reviewed INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    host TEXT NOT NULL,
    scope_status TEXT NOT NULL CHECK(scope_status IN ('in_scope','out_of_scope','needs_review')),
    notes TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    UNIQUE(program_id, host)
);
CREATE TABLE IF NOT EXISTS capabilities (
    id TEXT PRIMARY KEY,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    allowed_hosts_json TEXT NOT NULL,
    excluded_hosts_json TEXT NOT NULL DEFAULT '[]',
    allowed_actions_json TEXT NOT NULL,
    category TEXT NOT NULL,
    starts_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    max_rps REAL NOT NULL,
    max_concurrency INTEGER NOT NULL,
    source_url TEXT NOT NULL,
    approved INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
    created_at TEXT NOT NULL,
    approved_at TEXT,
    revoked_at TEXT
);
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    status TEXT NOT NULL,
    target TEXT,
    capability_id TEXT REFERENCES capabilities(id),
    started_at TEXT NOT NULL,
    finished_at TEXT,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS evidence (
    id TEXT PRIMARY KEY,
    program_id INTEGER REFERENCES programs(id) ON DELETE SET NULL,
    asset_host TEXT,
    kind TEXT NOT NULL,
    source_url TEXT,
    captured_at TEXT NOT NULL,
    tool_name TEXT NOT NULL,
    tool_version TEXT NOT NULL,
    capability_id TEXT REFERENCES capabilities(id),
    sha256 TEXT NOT NULL,
    file_path TEXT NOT NULL,
    sensitivity TEXT NOT NULL DEFAULT 'unclassified',
    metadata_json TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    confidence REAL NOT NULL,
    rule_id TEXT NOT NULL,
    rule_version TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS hypotheses (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    status TEXT NOT NULL,
    evidence_ids_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS tool_versions (
    id INTEGER PRIMARY KEY,
    tool_name TEXT NOT NULL,
    version TEXT NOT NULL,
    config_sha256 TEXT,
    recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY,
    event_type TEXT NOT NULL,
    subject_id TEXT,
    detail_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_assets_program ON assets(program_id);
CREATE INDEX IF NOT EXISTS idx_evidence_program ON evidence(program_id);
CREATE INDEX IF NOT EXISTS idx_evidence_hash ON evidence(sha256);
CREATE INDEX IF NOT EXISTS idx_runs_started ON runs(started_at);
"""


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class EvidencePage:
    """One live page of evidence metadata, not a durable database snapshot."""

    items: list[dict[str, Any]]
    total: int
    page: int
    page_size: int

    @property
    def page_count(self) -> int:
        return max(1, math.ceil(self.total / self.page_size))

    @property
    def has_previous(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.page_count


class Database:
    """Thread-safe SQLite wrapper; it never stores credentials or API keys."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).expanduser().parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self.path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA foreign_keys = ON")
        if self.path != ":memory:":
            self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.executescript(SCHEMA)
        self._migrate_capability_exclusions()
        self._conn.commit()

    def _migrate_capability_exclusions(self) -> None:
        """Add the exclusions column to pre-exclusion databases in place.

        The migration only adds a nullable-free column with an empty JSON
        default; existing capability rows and all other tables remain intact.
        """
        columns = {
            row[1] for row in self._conn.execute("PRAGMA table_info(capabilities)").fetchall()
        }
        if "excluded_hosts_json" not in columns:
            self._conn.execute(
                "ALTER TABLE capabilities ADD COLUMN excluded_hosts_json TEXT NOT NULL DEFAULT '[]'"
            )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            try:
                self._conn.execute("BEGIN IMMEDIATE")
                yield self._conn
                self._conn.commit()
            except Exception:
                self._conn.rollback()
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def audit(self, event_type: str, subject_id: str | None, detail: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                "INSERT INTO audit_log(event_type, subject_id, detail_json, created_at) VALUES(?,?,?,?)",
                (event_type, subject_id, json.dumps(detail, ensure_ascii=False, sort_keys=True), utc_now()),
            )

    def add_program(self, name: str, platform_url: str | None = None) -> int:
        name = name.strip()
        if not name:
            raise ValueError("اسم البرنامج مطلوب")
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO programs(name, platform_url, created_at) VALUES(?,?,?)",
                (name, platform_url, utc_now()),
            )
            program_id = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO audit_log(event_type, subject_id, detail_json, created_at) VALUES(?,?,?,?)",
                ("program.created", str(program_id), json.dumps({"name": name}, ensure_ascii=False), utc_now()),
            )
            return program_id

    def list_programs(self) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM programs ORDER BY name COLLATE NOCASE").fetchall()
            return [dict(row) for row in rows]

    def add_policy_snapshot(self, program_id: int, source_url: str, content: str) -> dict[str, Any]:
        """Store an immutable local text snapshot; this method never fetches URLs."""
        source_url = source_url.strip()
        parsed = urlsplit(source_url)
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            raise ValueError("يجب أن يكون مصدر السياسة رابط HTTP أو HTTPS صالحاً")
        if parsed.username or parsed.password or parsed.query or parsed.fragment:
            raise ValueError("لا تحفظ رابط سياسة يتضمن بيانات اعتماد أو معاملات أو جزءاً إضافياً")
        if not isinstance(content, str) or not content.strip():
            raise ValueError("نص السياسة فارغ أو غير صالح")
        if len(content) > 2_000_000:
            raise ValueError("نص السياسة أكبر من حد التخزين المحلي (2 MB)")
        digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        with self.transaction() as conn:
            existing = conn.execute(
                "SELECT id, content_sha256, captured_at, reviewed FROM policies "
                "WHERE program_id=? AND content_sha256=? AND source_url=? ORDER BY id DESC LIMIT 1",
                (program_id, digest, source_url),
            ).fetchone()
            if existing:
                return {**dict(existing), "duplicate": True}
            captured_at = utc_now()
            cur = conn.execute(
                "INSERT INTO policies(program_id,source_url,content,content_sha256,captured_at,reviewed) "
                "VALUES(?,?,?,?,?,0)",
                (program_id, source_url, content, digest, captured_at),
            )
            policy_id = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("policy.snapshot_saved", str(policy_id), json.dumps({
                    "program_id": program_id, "sha256": digest, "source_url": source_url,
                }, ensure_ascii=False, sort_keys=True), utc_now()),
            )
            return {"id": policy_id, "content_sha256": digest, "captured_at": captured_at,
                    "reviewed": 0, "duplicate": False}

    def list_policies(self, program_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT id,program_id,source_url,content_sha256,captured_at,reviewed "
                "FROM policies WHERE program_id=? ORDER BY captured_at DESC,id DESC",
                (program_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def get_policy_snapshot(self, policy_id: int) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM policies WHERE id=?", (policy_id,)).fetchone()
            return dict(row) if row else None

    def mark_policy_reviewed(self, policy_id: int, reviewed: bool = True) -> bool:
        with self.transaction() as conn:
            cur = conn.execute("UPDATE policies SET reviewed=? WHERE id=?", (int(reviewed), policy_id))
            if cur.rowcount:
                conn.execute(
                    "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                    ("policy.reviewed" if reviewed else "policy.review_reopened", str(policy_id), "{}", utc_now()),
                )
            return bool(cur.rowcount)

    def add_asset(self, program_id: int, host: str, scope_status: str, notes: str = "") -> int:
        if scope_status not in {"in_scope", "out_of_scope", "needs_review"}:
            raise ValueError("حالة النطاق غير صالحة")
        host = normalize_scope_pattern(host)
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO assets(program_id,host,scope_status,notes,created_at) VALUES(?,?,?,?,?)",
                (program_id, host, scope_status, notes, utc_now()),
            )
            asset_id = int(cur.lastrowid)
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("asset.recorded", str(asset_id), json.dumps({
                    "program_id": program_id, "host": host, "scope_status": scope_status,
                }, ensure_ascii=False, sort_keys=True), utc_now()),
            )
            return asset_id

    def list_assets(self, program_id: int) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM assets WHERE program_id=? ORDER BY host COLLATE NOCASE",
                (program_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def update_asset_scope(self, program_id: int, asset_id: int, status: str, notes: str) -> bool:
        if status not in {"in_scope", "out_of_scope", "needs_review"}:
            raise ValueError("حالة النطاق غير صالحة")
        if not notes.strip():
            raise ValueError("ملاحظات المراجعة مطلوبة")
        with self.transaction() as conn:
            previous = conn.execute("SELECT scope_status FROM assets WHERE id=? AND program_id=?",
                                    (asset_id, program_id)).fetchone()
            if previous is None:
                return False
            conn.execute("UPDATE assets SET scope_status=?, notes=? WHERE id=? AND program_id=?",
                         (status, notes.strip(), asset_id, program_id))
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("asset.scope_reviewed", str(asset_id), json.dumps({
                    "program_id": program_id, "from": previous["scope_status"], "to": status,
                }, ensure_ascii=False, sort_keys=True), utc_now()),
            )
            return True

    def create_capability(self, data: dict[str, Any]) -> None:
        _validate_capability_input(data)
        # New writes use bounded, syntax-only provenance validation.
        # Persisted legacy rows remain readable and are not migrated.
        source_url = validate_policy_source_url(data["source_url"])
        with self.transaction() as conn:
            conn.execute(
                """INSERT INTO capabilities
                (id,program_id,allowed_hosts_json,excluded_hosts_json,allowed_actions_json,category,starts_at,expires_at,
                 max_rps,max_concurrency,source_url,approved,status,created_at,approved_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data["id"], data["program_id"], json.dumps(data["allowed_hosts"]),
                 json.dumps(data.get("excluded_hosts", [])),
                 json.dumps(data["allowed_actions"]), data["category"], data["starts_at"],
                 data["expires_at"], data["max_rps"], data["max_concurrency"], source_url,
                 int(data.get("approved", False)), data.get("status", "active"), utc_now(),
                 data.get("approved_at")),
            )
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("capability.created", data["id"], json.dumps({"approved": bool(data.get("approved", False)),
                 "category": data["category"]}, sort_keys=True), utc_now()),
            )

    def list_capabilities(self, program_id: int | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if program_id is None:
                rows = self._conn.execute("SELECT * FROM capabilities ORDER BY created_at DESC, id").fetchall()
            else:
                rows = self._conn.execute("SELECT * FROM capabilities WHERE program_id=? ORDER BY created_at DESC, id", (program_id,)).fetchall()
            items = []
            for row in rows:
                item = dict(row)
                item["allowed_hosts"] = json.loads(item.pop("allowed_hosts_json"))
                item["excluded_hosts"] = json.loads(item.pop("excluded_hosts_json", "[]"))
                item["allowed_actions"] = json.loads(item.pop("allowed_actions_json"))
                items.append(item)
            return items

    def approve_capability(self, capability_id: str) -> bool:
        """Approve only a valid, active, currently unapproved capability."""
        with self.transaction() as conn:
            row = conn.execute("SELECT * FROM capabilities WHERE id=? AND status='active'", (capability_id,)).fetchone()
            if row is None or row["approved"]:
                return False
            data = dict(row)
            data["allowed_hosts"] = json.loads(data.pop("allowed_hosts_json"))
            data["excluded_hosts"] = json.loads(data.pop("excluded_hosts_json", "[]"))
            data["allowed_actions"] = json.loads(data.pop("allowed_actions_json"))
            _validate_capability_input(data)
            approved_at = utc_now()
            cur = conn.execute("UPDATE capabilities SET approved=1, approved_at=? WHERE id=? AND status='active' AND approved=0", (approved_at, capability_id))
            if not cur.rowcount:
                return False
            conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                         ("capability.approved", capability_id, "{}", approved_at))
            return True

    def get_capability(self, capability_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["allowed_hosts"] = json.loads(result.pop("allowed_hosts_json"))
            result["excluded_hosts"] = json.loads(result.pop("excluded_hosts_json", "[]"))
            result["allowed_actions"] = json.loads(result.pop("allowed_actions_json"))
            return result

    def revoke_capability(self, capability_id: str) -> bool:
        """Record a local experimental revocation; it never stops running jobs."""
        with self.transaction() as conn:
            cur = conn.execute("UPDATE capabilities SET status='revoked', revoked_at=? WHERE id=? AND status='active'",
                               (utc_now(), capability_id))
            if cur.rowcount:
                conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                             ("capability.revoked", capability_id, "{}", utc_now()))
            return bool(cur.rowcount)

    def create_run(self, run_id: str, name: str, target: str | None, capability_id: str | None) -> None:
        with self.transaction() as conn:
            conn.execute("INSERT INTO runs(id,name,status,target,capability_id,started_at) VALUES(?,?,?,?,?,?)",
                         (run_id, name, "running", target, capability_id, utc_now()))
            conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                         ("run.started", run_id, json.dumps({"name": name, "target": target}), utc_now()))

    def finish_run(self, run_id: str, status: str, detail: str = "") -> None:
        if status not in {"completed", "failed", "cancelled"}:
            raise ValueError("حالة تشغيل غير صالحة")
        with self.transaction() as conn:
            conn.execute("UPDATE runs SET status=?,finished_at=?,detail=? WHERE id=?",
                         (status, utc_now(), detail[:2000], run_id))
            conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                         (f"run.{status}", run_id, json.dumps({"detail": detail[:200]}, ensure_ascii=False), utc_now()))

    def list_runs(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(r) for r in self._conn.execute("SELECT * FROM runs ORDER BY started_at DESC").fetchall()]

    def insert_evidence(self, item: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """INSERT INTO evidence(id,program_id,asset_host,kind,source_url,captured_at,tool_name,
                tool_version,capability_id,sha256,file_path,sensitivity,metadata_json)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (item["id"], item.get("program_id"), item.get("asset_host"), item["kind"], item.get("source_url"),
                 item["captured_at"], item["tool_name"], item["tool_version"], item.get("capability_id"),
                 item["sha256"], item["file_path"], item.get("sensitivity", "unclassified"),
                 json.dumps(item.get("metadata", {}), ensure_ascii=False, sort_keys=True)),
            )
            conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                         ("evidence.ingested", item["id"], json.dumps({"sha256": item["sha256"], "kind": item["kind"]}), utc_now()))

    @staticmethod
    def _validate_evidence_page_value(value: Any, name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
        if value > _MAX_EVIDENCE_LIST_LIMIT:
            raise ValueError(f"{name} must be at most {_MAX_EVIDENCE_LIST_LIMIT}")
        return value

    def list_evidence_page(self, page: int = 1, page_size: int = 100) -> EvidencePage:
        """Return one live metadata page; concurrent writes can move later pages.

        The count and rows are produced by one SQL statement where possible. This
        is deliberately not advertised as a snapshot: callers must refresh after
        additions/deletions and should expect a page to change between requests.
        """
        page = self._validate_evidence_page_value(page, "page")
        page_size = self._validate_evidence_page_value(page_size, "page_size")
        offset = (page - 1) * page_size
        columns = (
            "id, program_id, asset_host, kind, source_url, captured_at, "
            "tool_name, tool_version, capability_id, sha256, file_path, "
            "sensitivity, metadata_json"
        )
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {columns}, COUNT(*) OVER() AS total_count "
                "FROM evidence ORDER BY captured_at DESC, id ASC LIMIT ? OFFSET ?",
                (page_size, offset),
            ).fetchall()
            if rows:
                total = int(rows[0]["total_count"])
            else:
                # An empty page may be caused by a concurrent delete. This count
                # is advisory and is intentionally re-read by the UI on refresh.
                total = int(self._conn.execute("SELECT COUNT(*) FROM evidence").fetchone()[0])
            items = []
            for row in rows:
                item = dict(row)
                item.pop("total_count", None)
                try:
                    item["metadata"] = json.loads(item.pop("metadata_json"))
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise ValueError(f"metadata_json غير صالح للدليل {item['id']}") from exc
                items.append(item)
            return EvidencePage(items, total, page, page_size)

    def list_evidence(self, limit: int = 100, *, page: int = 1,
                      page_size: int | None = None) -> list[dict[str, Any]]:
        """Return a bounded metadata-only evidence index.

        SQLite treats a negative ``LIMIT`` as unlimited. Rejecting it here
        keeps callers from accidentally materialising the whole evidence
        table before a downstream comparison applies its own limits.
        """
        if page_size is not None:
            limit = page_size
        if (isinstance(limit, bool) or not isinstance(limit, int)
                or not 1 <= limit <= _MAX_EVIDENCE_LIST_LIMIT):
            raise ValueError(f"limit must be an integer between 1 and {_MAX_EVIDENCE_LIST_LIMIT}")
        return self.list_evidence_page(page=page, page_size=limit).items
