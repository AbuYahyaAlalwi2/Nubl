"""SQLite persistence for the Nubl local-first research lab."""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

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
        self._conn.commit()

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

    def add_asset(self, program_id: int, host: str, scope_status: str, notes: str = "") -> int:
        if scope_status not in {"in_scope", "out_of_scope", "needs_review"}:
            raise ValueError("حالة النطاق غير صالحة")
        with self.transaction() as conn:
            cur = conn.execute(
                "INSERT INTO assets(program_id,host,scope_status,notes,created_at) VALUES(?,?,?,?,?)",
                (program_id, host, scope_status, notes, utc_now()),
            )
            return int(cur.lastrowid)

    def create_capability(self, data: dict[str, Any]) -> None:
        with self.transaction() as conn:
            conn.execute(
                """INSERT INTO capabilities
                (id,program_id,allowed_hosts_json,allowed_actions_json,category,starts_at,expires_at,
                 max_rps,max_concurrency,source_url,approved,status,created_at,approved_at)
                VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data["id"], data["program_id"], json.dumps(data["allowed_hosts"]),
                 json.dumps(data["allowed_actions"]), data["category"], data["starts_at"],
                 data["expires_at"], data["max_rps"], data["max_concurrency"], data["source_url"],
                 int(data.get("approved", False)), data.get("status", "active"), utc_now(),
                 data.get("approved_at")),
            )
            conn.execute(
                "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
                ("capability.created", data["id"], json.dumps({"approved": bool(data.get("approved", False)),
                 "category": data["category"]}, sort_keys=True), utc_now()),
            )

    def get_capability(self, capability_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
            if row is None:
                return None
            result = dict(row)
            result["allowed_hosts"] = json.loads(result.pop("allowed_hosts_json"))
            result["allowed_actions"] = json.loads(result.pop("allowed_actions_json"))
            return result

    def revoke_capability(self, capability_id: str) -> bool:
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

    def list_evidence(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute("SELECT * FROM evidence ORDER BY captured_at DESC LIMIT ?", (limit,)).fetchall()
            items = [dict(row) for row in rows]
            for item in items:
                item["metadata"] = json.loads(item.pop("metadata_json"))
            return items
