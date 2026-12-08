"""Small local Evidence Graph backed by the existing SQLite database.

The graph is deliberately additive: it creates only its own tables and never
updates or deletes source records. Nodes point at immutable/project entities
already stored by :mod:`nubl.core.database`; links are scoped to one program
whenever the referenced entities have a program owner.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from typing import Any, Iterable

from .database import Database, utc_now


class GraphError(ValueError):
    """Base error for invalid graph input or graph policy violations."""


class GraphValidationError(GraphError):
    """Raised when a node, link, or metadata value is invalid."""


class CrossProgramLinkError(GraphError):
    """Raised when a link could leak information between programs."""


_GRAPH_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT PRIMARY KEY,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    node_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(program_id, entity_type, entity_id),
    UNIQUE(program_id, name)
);
CREATE TABLE IF NOT EXISTS graph_links (
    id TEXT PRIMARY KEY,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    source_node_id TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    target_node_id TEXT NOT NULL REFERENCES graph_nodes(id) ON DELETE CASCADE,
    relation TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(program_id, source_node_id, target_node_id, relation),
    CHECK(source_node_id <> target_node_id)
);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_program ON graph_nodes(program_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_program ON graph_links(program_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_source ON graph_links(source_node_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_target ON graph_links(target_node_id);
"""

# These are the source tables currently provided by Database. Keeping this
# allow-list prevents arbitrary table names from becoming an injection vector.
_ENTITY_TABLES = {
    "program": ("programs", "id"),
    "asset": ("assets", "id"),
    "policy": ("policies", "id"),
    "evidence": ("evidence", "id"),
    "finding": ("findings", "id"),
    "hypothesis": ("hypotheses", "id"),
    "run": ("runs", "id"),
}


def _text(value: Any, field: str, *, max_length: int = 200) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GraphValidationError(f"{field} must be a non-empty string")
    value = value.strip()
    if len(value) > max_length:
        raise GraphValidationError(f"{field} exceeds {max_length} characters")
    return value


def _metadata(value: dict[str, Any] | None) -> str:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise GraphValidationError("metadata must be a dictionary")
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise GraphValidationError("metadata must be JSON serializable") from exc


class EvidenceGraph:
    """A small, deterministic graph facade over :class:`~nubl.core.database.Database`.

    ``add_node`` and ``add_link`` are idempotent for identical keys. Existing
    source rows are read only; graph rows and their audit events are committed
    atomically in the same SQLite transaction.
    """

    def __init__(self, database: Database):
        if not isinstance(database, Database):
            raise TypeError("database must be a nubl.core.database.Database")
        self.database = database
        with database.transaction() as conn:
            conn.executescript(_GRAPH_SCHEMA)

    @staticmethod
    def _program_for_entity(conn: sqlite3.Connection, entity_type: str, entity_id: Any) -> int | None:
        if entity_type not in _ENTITY_TABLES:
            raise GraphValidationError(f"unsupported entity_type: {entity_type}")
        table, key = _ENTITY_TABLES[entity_type]
        row = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (entity_id,)).fetchone()
        if row is None:
            raise GraphValidationError(f"referenced {entity_type} does not exist: {entity_id}")
        if entity_type == "program":
            return int(row["id"])
        if "program_id" in row.keys() and row["program_id"] is not None:
            return int(row["program_id"])
        return None

    @staticmethod
    def _audit(conn: sqlite3.Connection, event_type: str, subject_id: str, detail: dict[str, Any]) -> None:
        conn.execute(
            "INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)",
            (event_type, subject_id, json.dumps(detail, ensure_ascii=False, sort_keys=True), utc_now()),
        )

    def add_node(
        self,
        program_id: int,
        name: str,
        node_type: str,
        entity_type: str,
        entity_id: Any,
        metadata: dict[str, Any] | None = None,
        *,
        node_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(program_id, int) or isinstance(program_id, bool) or program_id <= 0:
            raise GraphValidationError("program_id must be a positive integer")
        name = _text(name, "name")
        node_type = _text(node_type, "node_type", max_length=80)
        entity_type = _text(entity_type, "entity_type", max_length=40).lower()
        entity_id = _text(str(entity_id), "entity_id", max_length=200)
        node_id = _text(node_id, "node_id", max_length=100) if node_id is not None else str(uuid.uuid4())
        metadata_json = _metadata(metadata)
        with self.database.transaction() as conn:
            owner = self._program_for_entity(conn, entity_type, entity_id)
            if owner is not None and owner != program_id:
                raise CrossProgramLinkError("entity belongs to a different program")
            if conn.execute("SELECT 1 FROM programs WHERE id=?", (program_id,)).fetchone() is None:
                raise GraphValidationError(f"program does not exist: {program_id}")
            existing = conn.execute(
                "SELECT * FROM graph_nodes WHERE program_id=? AND entity_type=? AND entity_id=?",
                (program_id, entity_type, entity_id),
            ).fetchone()
            if existing:
                return self._row(existing) | {"duplicate": True}
            try:
                conn.execute(
                    "INSERT INTO graph_nodes(id,program_id,name,node_type,entity_type,entity_id,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?)",
                    (node_id, program_id, name, node_type, entity_type, entity_id, metadata_json, utc_now()),
                )
            except sqlite3.IntegrityError as exc:
                raise GraphValidationError("node id or name already exists in this program") from exc
            self._audit(conn, "graph.node_created", node_id, {"program_id": program_id, "entity_type": entity_type, "entity_id": entity_id})
            return self.get_node(node_id) | {"duplicate": False}

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["metadata"] = json.loads(result.pop("metadata_json"))
        return result

    def get_node(self, node_id: str) -> dict[str, Any] | None:
        with self.database._lock:
            row = self.database._conn.execute("SELECT * FROM graph_nodes WHERE id=?", (node_id,)).fetchone()
            return self._row(row) if row else None

    def list_nodes(self, program_id: int) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database._conn.execute("SELECT * FROM graph_nodes WHERE program_id=? ORDER BY name COLLATE NOCASE, id", (program_id,)).fetchall()
            return [self._row(row) for row in rows]

    def add_link(
        self,
        program_id: int,
        source_node_id: str,
        target_node_id: str,
        relation: str,
        metadata: dict[str, Any] | None = None,
        *,
        link_id: str | None = None,
    ) -> dict[str, Any]:
        if not isinstance(program_id, int) or isinstance(program_id, bool) or program_id <= 0:
            raise GraphValidationError("program_id must be a positive integer")
        source_node_id = _text(source_node_id, "source_node_id", max_length=100)
        target_node_id = _text(target_node_id, "target_node_id", max_length=100)
        if source_node_id == target_node_id:
            raise GraphValidationError("self-links are not allowed")
        relation = _text(relation, "relation", max_length=100)
        link_id = _text(link_id, "link_id", max_length=100) if link_id is not None else str(uuid.uuid4())
        metadata_json = _metadata(metadata)
        with self.database.transaction() as conn:
            nodes = conn.execute("SELECT * FROM graph_nodes WHERE id IN (?,?)", (source_node_id, target_node_id)).fetchall()
            if len(nodes) != 2:
                raise GraphValidationError("both link endpoints must exist")
            if any(int(node["program_id"]) != program_id for node in nodes):
                raise CrossProgramLinkError("links cannot cross program boundaries")
            existing = conn.execute(
                "SELECT * FROM graph_links WHERE program_id=? AND source_node_id=? AND target_node_id=? AND relation=?",
                (program_id, source_node_id, target_node_id, relation),
            ).fetchone()
            if existing:
                return self._row(existing) | {"duplicate": True}
            try:
                conn.execute(
                    "INSERT INTO graph_links(id,program_id,source_node_id,target_node_id,relation,metadata_json,created_at) VALUES(?,?,?,?,?,?,?)",
                    (link_id, program_id, source_node_id, target_node_id, relation, metadata_json, utc_now()),
                )
            except sqlite3.IntegrityError as exc:
                raise GraphValidationError("link id already exists") from exc
            self._audit(conn, "graph.link_created", link_id, {"program_id": program_id, "source_node_id": source_node_id, "target_node_id": target_node_id, "relation": relation})
            row = conn.execute("SELECT * FROM graph_links WHERE id=?", (link_id,)).fetchone()
            return self._row(row) | {"duplicate": False}

    def list_links(self, program_id: int) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database._conn.execute("SELECT * FROM graph_links WHERE program_id=? ORDER BY created_at, id", (program_id,)).fetchall()
            return [self._row(row) for row in rows]

    def neighbors(self, node_id: str) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database._conn.execute(
                "SELECT n.*, l.relation, l.id AS link_id, l.metadata_json AS link_metadata_json FROM graph_links l JOIN graph_nodes n ON n.id = CASE WHEN l.source_node_id=? THEN l.target_node_id ELSE l.source_node_id END WHERE l.source_node_id=? OR l.target_node_id=? ORDER BY n.name COLLATE NOCASE, n.id",
                (node_id, node_id, node_id),
            ).fetchall()
            result = []
            for row in rows:
                item = dict(row)
                item["node_metadata"] = json.loads(item.pop("metadata_json"))
                item["metadata"] = json.loads(item.pop("link_metadata_json"))
                result.append(item)
            return result


# Short alias for callers that prefer the plan's name.
Graph = EvidenceGraph

__all__ = ["EvidenceGraph", "Graph", "GraphError", "GraphValidationError", "CrossProgramLinkError"]
