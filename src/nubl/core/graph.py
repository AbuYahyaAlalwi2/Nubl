"""Small local Evidence Graph backed by the existing SQLite database.

The graph is deliberately additive: it creates only its own tables and never
updates or deletes source records. Nodes and links are always scoped to one
program. The identifier contract is explicitly per-program: both tables use
``PRIMARY KEY(program_id, id)``, so the same node or link id may be reused by
different programs but never within one program. Existing graph databases
with the pre-isolation or otherwise incompatible schema are rejected rather
than migrated in place, because an unsafe migration could expose or silently
rebind historical data.
"""
from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

from .database import Database, utc_now


class GraphError(ValueError):
    """Base error for invalid graph input or graph policy violations."""


class GraphValidationError(GraphError):
    """Raised when a node, link, or metadata value is invalid."""


class CrossProgramLinkError(GraphError):
    """Raised when a link could leak information between programs."""


@dataclass(frozen=True)
class GraphPage:
    """One live, bounded graph page.

    The page is deliberately not a snapshot: ``total`` and ``items`` are
    computed from the database at each call, so inserts/deletes between calls
    may move rows between pages.  ``has_next`` is based on the requested page
    size and does not require loading another page into Python.
    """

    items: list[dict[str, Any]]
    total: int
    page: int
    page_size: int

    @property
    def page_count(self) -> int:
        return max(1, (self.total + self.page_size - 1) // self.page_size)

    @property
    def has_previous(self) -> bool:
        return self.page > 1

    @property
    def has_next(self) -> bool:
        return self.page < self.page_count


MAX_GRAPH_PAGE_SIZE = 1_000
MAX_GRAPH_PAGE_NUMBER = 100_000


_GRAPH_SCHEMA = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    id TEXT NOT NULL,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    node_type TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    entity_id TEXT NOT NULL,
    entity_fingerprint TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    PRIMARY KEY(program_id, id),
    UNIQUE(program_id, entity_type, entity_id),
    UNIQUE(program_id, name)
);
CREATE TABLE IF NOT EXISTS graph_links (
    id TEXT NOT NULL,
    program_id INTEGER NOT NULL REFERENCES programs(id) ON DELETE CASCADE,
    source_node_id TEXT NOT NULL,
    target_node_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    metadata_json TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    UNIQUE(program_id, source_node_id, target_node_id, relation),
    PRIMARY KEY(program_id, id),
    CHECK(source_node_id <> target_node_id),
    FOREIGN KEY(program_id, source_node_id) REFERENCES graph_nodes(program_id, id) ON DELETE CASCADE,
    FOREIGN KEY(program_id, target_node_id) REFERENCES graph_nodes(program_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_graph_nodes_program ON graph_nodes(program_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_program ON graph_links(program_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_source ON graph_links(program_id, source_node_id);
CREATE INDEX IF NOT EXISTS idx_graph_links_target ON graph_links(program_id, target_node_id);
"""

_GRAPH_SCHEMA_STATEMENTS = tuple(
    statement.strip() for statement in _GRAPH_SCHEMA.split(";") if statement.strip()
)

_LEGACY_NODE_COLUMNS = {
    "id": ("TEXT", 0, 1, None), "program_id": ("INTEGER", 1, 0, None),
    "name": ("TEXT", 1, 0, None), "node_type": ("TEXT", 1, 0, None),
    "entity_type": ("TEXT", 1, 0, None), "entity_id": ("TEXT", 1, 0, None),
    "metadata_json": ("TEXT", 1, 0, None), "created_at": ("TEXT", 1, 0, None),
}
_LEGACY_LINK_COLUMNS = {
    "id": ("TEXT", 0, 1, None), "program_id": ("INTEGER", 1, 0, None),
    "source_node_id": ("TEXT", 1, 0, None), "target_node_id": ("TEXT", 1, 0, None),
    "relation": ("TEXT", 1, 0, None), "metadata_json": ("TEXT", 1, 0, None),
    "created_at": ("TEXT", 1, 0, None),
}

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


def _legacy_canonical_text(value: Any, field: str, *, max_length: int = 200) -> str:
    """Validate a legacy text field and reject values changed by ``_text``.

    Legacy migration must not copy raw values after validation: surrounding
    whitespace would create values that the write API could never produce and
    could turn otherwise equivalent names/relations into distinct keys.  This
    policy rejects such rows rather than rewriting historical data in place.
    """
    canonical = _text(value, field, max_length=max_length)
    if canonical != value:
        raise GraphValidationError(f"{field} is not canonical")
    return canonical


def _metadata(value: dict[str, Any] | None) -> str:
    if value is None:
        value = {}
    if not isinstance(value, dict):
        raise GraphValidationError("metadata must be a dictionary")
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError) as exc:
        raise GraphValidationError("metadata must be JSON serializable") from exc


def _legacy_metadata_json(value: Any, field: str) -> str:
    """Validate legacy metadata as the write API does, without rewriting it."""
    if not isinstance(value, str):
        raise GraphValidationError(f"{field} must be a JSON object string")
    try:
        parsed = json.loads(value)
    except (TypeError, ValueError, json.JSONDecodeError) as exc:
        raise GraphValidationError(f"{field} must contain valid JSON") from exc
    if not isinstance(parsed, dict):
        raise GraphValidationError(f"{field} must contain a JSON object")
    # Validate through the same metadata validator, but retain the original
    # JSON bytes during migration rather than silently canonicalizing them.
    _metadata(parsed)
    return value


def _legacy_created_at(value: Any, field: str) -> str:
    """Validate the TEXT/NOT NULL timestamp contract without inventing a format."""
    if not isinstance(value, str) or not value:
        raise GraphValidationError(f"{field} must be a non-empty string")
    return value


def _entity_fingerprint(row: sqlite3.Row) -> str:
    """Bind a graph node to the exact source row seen when it was created."""
    payload = json.dumps({key: row[key] for key in row.keys()}, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class EvidenceGraph:
    """A program-isolated graph facade over :class:`~nubl.core.database.Database`."""

    def __init__(self, database: Database):
        if not isinstance(database, Database):
            raise TypeError("database must be a nubl.core.database.Database")
        self.database = database
        with database.transaction() as conn:
            existing = conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('graph_nodes','graph_links')"
            ).fetchall()
            if existing:
                self._assert_schema_compatible(conn)
            # Do not use executescript: it commits before execution and can
            # leave a partial graph schema after an error. Running CREATE IF
            # NOT EXISTS is harmless for a compatible schema and preserves the
            # all-or-nothing/retryable initialization contract.
            for statement in _GRAPH_SCHEMA_STATEMENTS:
                conn.execute(statement)
            self._assert_schema_compatible(conn)

    @staticmethod
    def _is_exact_legacy_schema(conn: sqlite3.Connection) -> bool:
        """Recognize only the old global-PK schema, never arbitrary damage."""
        tables = {row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('graph_nodes','graph_links')"
        )}
        if tables != {"graph_nodes", "graph_links"}:
            return False
        for table, wanted in (("graph_nodes", _LEGACY_NODE_COLUMNS), ("graph_links", _LEGACY_LINK_COLUMNS)):
            columns = conn.execute(f"PRAGMA table_info({table})").fetchall()
            actual = {row["name"]: (row["type"].upper(), row["notnull"], row["pk"], row["dflt_value"]) for row in columns}
            if actual != wanted or list(actual) != list(wanted):
                return False
            if list(conn.execute(f"PRAGMA foreign_key_list({table})")):
                return False
            indexes = {
                tuple(row["name"] for row in conn.execute(f"PRAGMA index_info('{idx['name']}')"))
                for idx in conn.execute(f"PRAGMA index_list({table})") if idx["unique"]
            }
            if indexes != {("id",)}:
                return False
        return True

    @classmethod
    def migrate_legacy_schema(
        cls, database: Database, *, confirm_unverified_history: bool = False
    ) -> "EvidenceGraph":
        """Migrate only the exact old schema, after explicit opt-in.

        Fingerprints are calculated from current source rows; they do not prove
        historical identity, provenance, or immutability.
        """
        if not isinstance(database, Database):
            raise TypeError("database must be a nubl.core.database.Database")
        if confirm_unverified_history is not True:
            raise GraphValidationError(
                "migration requires explicit confirmation that legacy data is historically unverified"
            )
        with database.transaction() as conn:
            if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
                raise GraphValidationError("graph migration requires SQLite foreign_keys enforcement")
            if not cls._is_exact_legacy_schema(conn):
                raise GraphValidationError("database is not the exact supported legacy graph schema")
            nodes = conn.execute("SELECT * FROM graph_nodes ORDER BY rowid").fetchall()
            links = conn.execute("SELECT * FROM graph_links ORDER BY rowid").fetchall()
            node_keys: set[tuple[int, str]] = set()
            node_names: set[tuple[int, str]] = set()
            node_entities: set[tuple[int, str, str]] = set()
            canonical_nodes: list[tuple[Any, ...]] = []
            for node in nodes:
                try:
                    program_id = int(node["program_id"])
                    node_id = _legacy_canonical_text(node["id"], "legacy node id", max_length=100)
                    name = _legacy_canonical_text(node["name"], "legacy name")
                    node_type = _legacy_canonical_text(node["node_type"], "legacy node_type", max_length=80)
                    raw_entity_type = _legacy_canonical_text(node["entity_type"], "legacy entity_type", max_length=40)
                    entity_type = raw_entity_type.lower()
                    if raw_entity_type != entity_type:
                        raise GraphValidationError("legacy entity_type is not canonical")
                    entity_id = _legacy_canonical_text(str(node["entity_id"]), "legacy entity_id", max_length=200)
                    _legacy_metadata_json(node["metadata_json"], "legacy node metadata_json")
                    _legacy_created_at(node["created_at"], "legacy node created_at")
                    if conn.execute("SELECT 1 FROM programs WHERE id=?", (program_id,)).fetchone() is None:
                        raise GraphValidationError("legacy node has unknown program")
                    entity = cls._entity_row(conn, entity_type, entity_id)
                    if cls._program_for_entity(conn, entity_type, entity_id) != program_id:
                        raise CrossProgramLinkError("legacy node entity is not owned by its program")
                    fingerprint = _entity_fingerprint(entity)
                except (GraphValidationError, CrossProgramLinkError):
                    raise
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise GraphValidationError("legacy node contains invalid data") from exc
                key = (program_id, node_id)
                if key in node_keys:
                    raise GraphValidationError("legacy node identifiers cannot be preserved")
                if (program_id, name) in node_names or (program_id, entity_type, entity_id) in node_entities:
                    raise GraphValidationError("legacy nodes conflict after canonicalization")
                node_keys.add(key)
                node_names.add((program_id, name))
                node_entities.add((program_id, entity_type, entity_id))
                canonical_nodes.append((node_id, program_id, name, node_type, entity_type, entity_id,
                                        fingerprint, node["metadata_json"], node["created_at"]))
            link_keys: set[tuple[int, str, str, str]] = set()
            link_ids: set[tuple[int, str]] = set()
            canonical_links: list[tuple[Any, ...]] = []
            for link in links:
                try:
                    program_id = int(link["program_id"])
                    link_id = _legacy_canonical_text(link["id"], "legacy link id", max_length=100)
                    source = _legacy_canonical_text(link["source_node_id"], "legacy source_node_id", max_length=100)
                    target = _legacy_canonical_text(link["target_node_id"], "legacy target_node_id", max_length=100)
                    relation = _legacy_canonical_text(link["relation"], "legacy relation", max_length=100)
                    _legacy_metadata_json(link["metadata_json"], "legacy link metadata_json")
                    _legacy_created_at(link["created_at"], "legacy link created_at")
                    if source == target or (program_id, source) not in node_keys or (program_id, target) not in node_keys:
                        raise GraphValidationError("legacy link has missing, foreign, or self endpoint")
                    link_key = (program_id, source, target, relation)
                    id_key = (program_id, link_id)
                    if id_key in link_ids or link_key in link_keys:
                        raise GraphValidationError("legacy links conflict after canonicalization")
                    link_ids.add(id_key)
                    link_keys.add(link_key)
                    canonical_links.append((link_id, program_id, source, target, relation,
                                            link["metadata_json"], link["created_at"]))
                except (GraphValidationError, CrossProgramLinkError):
                    raise
                except (TypeError, ValueError, json.JSONDecodeError) as exc:
                    raise GraphValidationError("legacy link contains invalid data") from exc

            # Build replacement tables while the originals remain untouched.
            for statement in _GRAPH_SCHEMA_STATEMENTS:
                conn.execute(statement.replace("graph_nodes", "graph_nodes__new").replace("graph_links", "graph_links__new"))
            for node in canonical_nodes:
                conn.execute(
                    "INSERT INTO graph_nodes__new(id,program_id,name,node_type,entity_type,entity_id,entity_fingerprint,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                    node,
                )
            for link in canonical_links:
                conn.execute(
                    "INSERT INTO graph_links__new(id,program_id,source_node_id,target_node_id,relation,metadata_json,created_at) VALUES(?,?,?,?,?,?,?)",
                    link,
                )
            conn.execute("DROP TABLE graph_links")
            conn.execute("DROP TABLE graph_nodes")
            conn.execute("ALTER TABLE graph_nodes__new RENAME TO graph_nodes")
            conn.execute("ALTER TABLE graph_links__new RENAME TO graph_links")
            if conn.execute("PRAGMA foreign_key_check").fetchall():
                raise GraphValidationError("foreign_key_check failed after legacy migration")
            cls._assert_schema_compatible(conn)
            cls._audit(conn, "graph.legacy_migrated", None, {
                "nodes": len(nodes), "links": len(links),
                "historical_provenance_confirmed": False,
            })
        return cls(database)

    @staticmethod
    def _assert_schema_compatible(conn: sqlite3.Connection) -> None:
        if conn.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise GraphValidationError("graph schema requires SQLite foreign_keys enforcement")
        tables = {row["name"] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('graph_nodes','graph_links')"
        )}
        if tables != {"graph_nodes", "graph_links"}:
            raise GraphValidationError("incomplete or legacy graph schema; refusing unsafe migration")
        expected_columns = {
            "graph_nodes": {
                "id": ("TEXT", 1, 2, None), "program_id": ("INTEGER", 1, 1, None),
                "name": ("TEXT", 1, 0, None), "node_type": ("TEXT", 1, 0, None),
                "entity_type": ("TEXT", 1, 0, None), "entity_id": ("TEXT", 1, 0, None),
                "entity_fingerprint": ("TEXT", 1, 0, None),
                "metadata_json": ("TEXT", 1, 0, "'{}'"), "created_at": ("TEXT", 1, 0, None),
            },
            "graph_links": {
                "id": ("TEXT", 1, 2, None), "program_id": ("INTEGER", 1, 1, None),
                "source_node_id": ("TEXT", 1, 0, None), "target_node_id": ("TEXT", 1, 0, None),
                "relation": ("TEXT", 1, 0, None), "metadata_json": ("TEXT", 1, 0, "'{}'"),
                "created_at": ("TEXT", 1, 0, None),
            },
        }
        for table, wanted in expected_columns.items():
            columns = conn.execute(f"PRAGMA table_info({table})").fetchall()
            actual = {row["name"]: (row["type"].upper(), row["notnull"], row["pk"], row["dflt_value"]) for row in columns}
            if actual != wanted:
                raise GraphValidationError(f"incomplete or malformed {table} schema")

        def unique_constraints(table: str) -> set[tuple[str, ...]]:
            result = set()
            for index in conn.execute(f"PRAGMA index_list({table})"):
                if index["unique"]:
                    result.add(tuple(row["name"] for row in conn.execute(f"PRAGMA index_info('{index['name']}')")))
            return result

        if unique_constraints("graph_nodes") != {
            ("program_id", "id"), ("program_id", "entity_type", "entity_id"), ("program_id", "name")
        }:
            raise GraphValidationError("graph_nodes has incorrect uniqueness constraints")
        if unique_constraints("graph_links") != {("program_id", "id"), ("program_id", "source_node_id", "target_node_id", "relation")}:
            raise GraphValidationError("graph_links has incorrect uniqueness constraints")

        def foreign_key_groups(table: str) -> set[tuple[str, tuple[str, ...], tuple[str, ...], str]]:
            groups: dict[int, list[sqlite3.Row]] = defaultdict(list)
            for row in conn.execute(f"PRAGMA foreign_key_list({table})"):
                groups[row["id"]].append(row)
            return {
                (rows[0]["table"], tuple(row["from"] for row in sorted(rows, key=lambda r: r["seq"])),
                 tuple(row["to"] for row in sorted(rows, key=lambda r: r["seq"])), rows[0]["on_delete"].upper())
                for rows in groups.values()
            }

        if foreign_key_groups("graph_nodes") != {("programs", ("program_id",), ("id",), "CASCADE")}:
            raise GraphValidationError("graph_nodes has incorrect foreign keys")
        if foreign_key_groups("graph_links") != {
            ("programs", ("program_id",), ("id",), "CASCADE"),
            ("graph_nodes", ("program_id", "source_node_id"), ("program_id", "id"), "CASCADE"),
            ("graph_nodes", ("program_id", "target_node_id"), ("program_id", "id"), "CASCADE"),
        }:
            raise GraphValidationError("graph_links lacks true composite endpoint foreign keys")
        sql = " ".join(
            " ".join(row["sql"].lower().split())
            for row in conn.execute("SELECT sql FROM sqlite_master WHERE name IN ('graph_nodes','graph_links')")
        )
        if "check(source_node_id <> target_node_id)" not in sql:
            raise GraphValidationError("graph_links lacks self-link protection")

    @staticmethod
    def _program_for_entity(conn: sqlite3.Connection, entity_type: str, entity_id: Any) -> int:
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
        if entity_type in {"run", "evidence"}:
            capability_id = row["capability_id"]
            if capability_id is not None:
                capability = conn.execute("SELECT program_id FROM capabilities WHERE id=?", (capability_id,)).fetchone()
                if capability is not None and capability["program_id"] is not None:
                    return int(capability["program_id"])
        elif entity_type in {"finding", "hypothesis"}:
            try:
                evidence_ids = json.loads(row["evidence_ids_json"])
            except (TypeError, ValueError) as exc:
                raise GraphValidationError(f"{entity_type} has invalid evidence IDs") from exc
            if isinstance(evidence_ids, list) and evidence_ids:
                owners = set()
                for evidence_id in evidence_ids:
                    if not isinstance(evidence_id, str) or not evidence_id.strip():
                        raise GraphValidationError(f"{entity_type} has non-canonical evidence ID")
                    owners.add(EvidenceGraph._program_for_entity(conn, "evidence", evidence_id))
                if len(owners) == 1:
                    return owners.pop()
        raise GraphValidationError(f"{entity_type} has no confirmed program owner: {entity_id}")

    @staticmethod
    def _entity_row(conn: sqlite3.Connection, entity_type: str, entity_id: str) -> sqlite3.Row:
        if entity_type not in _ENTITY_TABLES:
            raise GraphValidationError(f"unsupported entity_type: {entity_type}")
        table, key = _ENTITY_TABLES[entity_type]
        row = conn.execute(f"SELECT * FROM {table} WHERE {key}=?", (entity_id,)).fetchone()
        if row is None:
            raise GraphValidationError(f"referenced {entity_type} does not exist: {entity_id}")
        return row

    @classmethod
    def _node_is_current(cls, conn: sqlite3.Connection, node: sqlite3.Row) -> bool:
        try:
            entity = cls._entity_row(conn, node["entity_type"], node["entity_id"])
            return cls._program_for_entity(conn, node["entity_type"], node["entity_id"]) == int(node["program_id"]) and _entity_fingerprint(entity) == node["entity_fingerprint"]
        except (GraphValidationError, KeyError, TypeError, ValueError):
            return False

    @staticmethod
    def _audit(conn: sqlite3.Connection, event_type: str, subject_id: str, detail: dict[str, Any]) -> None:
        conn.execute("INSERT INTO audit_log(event_type,subject_id,detail_json,created_at) VALUES(?,?,?,?)", (event_type, subject_id, json.dumps(detail, ensure_ascii=False, sort_keys=True), utc_now()))

    def add_node(self, program_id: int, name: str, node_type: str, entity_type: str, entity_id: Any, metadata: dict[str, Any] | None = None, *, node_id: str | None = None) -> dict[str, Any]:
        if not isinstance(program_id, int) or isinstance(program_id, bool) or program_id <= 0:
            raise GraphValidationError("program_id must be a positive integer")
        name = _text(name, "name")
        node_type = _text(node_type, "node_type", max_length=80)
        entity_type = _text(entity_type, "entity_type", max_length=40).lower()
        entity_id = _text(str(entity_id), "entity_id", max_length=200)
        node_id = _text(node_id, "node_id", max_length=100) if node_id is not None else str(uuid.uuid4())
        metadata_json = _metadata(metadata)
        with self.database.transaction() as conn:
            entity = self._entity_row(conn, entity_type, entity_id)
            owner = self._program_for_entity(conn, entity_type, entity_id)
            if owner != program_id:
                raise CrossProgramLinkError("entity belongs to a different program")
            if conn.execute("SELECT 1 FROM programs WHERE id=?", (program_id,)).fetchone() is None:
                raise GraphValidationError(f"program does not exist: {program_id}")
            existing = conn.execute("SELECT * FROM graph_nodes WHERE program_id=? AND entity_type=? AND entity_id=?", (program_id, entity_type, entity_id)).fetchone()
            if existing:
                return self._row(existing) | {"duplicate": True}
            try:
                conn.execute("INSERT INTO graph_nodes(id,program_id,name,node_type,entity_type,entity_id,entity_fingerprint,metadata_json,created_at) VALUES(?,?,?,?,?,?,?,?,?)", (node_id, program_id, name, node_type, entity_type, entity_id, _entity_fingerprint(entity), metadata_json, utc_now()))
            except sqlite3.IntegrityError as exc:
                raise GraphValidationError("node id or name already exists in this program") from exc
            self._audit(conn, "graph.node_created", node_id, {"program_id": program_id, "entity_type": entity_type, "entity_id": entity_id})
            return self.get_node(program_id, node_id) | {"duplicate": False}

    @staticmethod
    def _row(row: sqlite3.Row) -> dict[str, Any]:
        result = dict(row)
        result["metadata"] = json.loads(result.pop("metadata_json"))
        return result

    def get_node(self, program_id: int, node_id: str) -> dict[str, Any] | None:
        with self.database._lock:
            row = self.database._conn.execute("SELECT * FROM graph_nodes WHERE program_id=? AND id=?", (program_id, node_id)).fetchone()
            return self._row(row) if row and self._node_is_current(self.database._conn, row) else None

    def list_nodes(self, program_id: int) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database._conn.execute("SELECT * FROM graph_nodes WHERE program_id=? ORDER BY name COLLATE NOCASE, id", (program_id,)).fetchall()
            return [self._row(row) for row in rows if self._node_is_current(self.database._conn, row)]

    @staticmethod
    def _page_args(program_id: int, page: int, page_size: int) -> tuple[int, int, int]:
        if not isinstance(program_id, int) or isinstance(program_id, bool) or program_id <= 0:
            raise GraphValidationError("program_id must be a positive integer")
        if not isinstance(page, int) or isinstance(page, bool) or not 1 <= page <= MAX_GRAPH_PAGE_NUMBER:
            raise GraphValidationError(f"page must be an integer between 1 and {MAX_GRAPH_PAGE_NUMBER}")
        if not isinstance(page_size, int) or isinstance(page_size, bool) or not 1 <= page_size <= MAX_GRAPH_PAGE_SIZE:
            raise GraphValidationError(f"page_size must be an integer between 1 and {MAX_GRAPH_PAGE_SIZE}")
        return program_id, page, (page - 1) * page_size

    @staticmethod
    def _page(total: int, items: list[dict[str, Any]], page: int, page_size: int) -> GraphPage:
        return GraphPage(items=items, total=total, page=page, page_size=page_size)

    def list_nodes_page(self, program_id: int, page: int = 1, page_size: int = 100) -> GraphPage:
        """Return one live, bounded node page ordered by name and id."""
        program_id, page, offset = self._page_args(program_id, page, page_size)
        with self.database._lock:
            conn = self.database._conn
            total = conn.execute("SELECT COUNT(*) FROM graph_nodes WHERE program_id=?", (program_id,)).fetchone()[0]
            rows = conn.execute(
                "SELECT * FROM graph_nodes WHERE program_id=? ORDER BY name COLLATE NOCASE, id LIMIT ? OFFSET ?",
                (program_id, page_size, offset),
            ).fetchall()
            items = []
            for row in rows:
                if self._node_is_current(conn, row):
                    try:
                        items.append(self._row(row))
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
            return self._page(total, items, page, page_size)

    def add_link(self, program_id: int, source_node_id: str, target_node_id: str, relation: str, metadata: dict[str, Any] | None = None, *, link_id: str | None = None) -> dict[str, Any]:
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
            nodes = conn.execute("SELECT * FROM graph_nodes WHERE program_id=? AND id IN (?,?)", (program_id, source_node_id, target_node_id)).fetchall()
            if len(nodes) != 2:
                other = conn.execute("SELECT 1 FROM graph_nodes WHERE id IN (?,?) AND program_id<>?", (source_node_id, target_node_id, program_id)).fetchone()
                if other:
                    raise CrossProgramLinkError("links cannot cross program boundaries")
                raise GraphValidationError("both link endpoints must exist in this program")
            if any(not self._node_is_current(conn, node) for node in nodes):
                raise GraphValidationError("link endpoint refers to a deleted or rebound entity")
            existing = conn.execute("SELECT * FROM graph_links WHERE program_id=? AND source_node_id=? AND target_node_id=? AND relation=?", (program_id, source_node_id, target_node_id, relation)).fetchone()
            if existing:
                return self._row(existing) | {"duplicate": True}
            try:
                conn.execute("INSERT INTO graph_links(id,program_id,source_node_id,target_node_id,relation,metadata_json,created_at) VALUES(?,?,?,?,?,?,?)", (link_id, program_id, source_node_id, target_node_id, relation, metadata_json, utc_now()))
            except sqlite3.IntegrityError as exc:
                raise GraphValidationError("link id already exists or endpoint program mismatch") from exc
            self._audit(conn, "graph.link_created", link_id, {"program_id": program_id, "source_node_id": source_node_id, "target_node_id": target_node_id, "relation": relation})
            row = conn.execute("SELECT * FROM graph_links WHERE id=? AND program_id=?", (link_id, program_id)).fetchone()
            return self._row(row) | {"duplicate": False}

    def list_links(self, program_id: int) -> list[dict[str, Any]]:
        with self.database._lock:
            rows = self.database._conn.execute("SELECT l.* FROM graph_links l WHERE l.program_id=? ORDER BY l.created_at, l.id", (program_id,)).fetchall()
            result = []
            for row in rows:
                endpoints = self.database._conn.execute("SELECT * FROM graph_nodes WHERE program_id=? AND id IN (?,?)", (program_id, row["source_node_id"], row["target_node_id"])).fetchall()
                if len(endpoints) == 2 and all(self._node_is_current(self.database._conn, node) for node in endpoints):
                    result.append(self._row(row))
            return result

    def list_links_page(self, program_id: int, page: int = 1, page_size: int = 100) -> GraphPage:
        """Return one live, bounded link page ordered by created_at and id."""
        program_id, page, offset = self._page_args(program_id, page, page_size)
        with self.database._lock:
            conn = self.database._conn
            total = conn.execute("SELECT COUNT(*) FROM graph_links WHERE program_id=?", (program_id,)).fetchone()[0]
            rows = conn.execute(
                "SELECT l.* FROM graph_links l WHERE l.program_id=? ORDER BY l.created_at, l.id LIMIT ? OFFSET ?",
                (program_id, page_size, offset),
            ).fetchall()
            items = []
            for row in rows:
                endpoints = conn.execute(
                    "SELECT * FROM graph_nodes WHERE program_id=? AND id IN (?,?)",
                    (program_id, row["source_node_id"], row["target_node_id"]),
                ).fetchall()
                if len(endpoints) == 2 and all(self._node_is_current(conn, node) for node in endpoints):
                    try:
                        items.append(self._row(row))
                    except (TypeError, ValueError, json.JSONDecodeError):
                        continue
            return self._page(total, items, page, page_size)

    def neighbors(self, program_id: int, node_id: str) -> list[dict[str, Any]]:
        with self.database._lock:
            anchor = self.database._conn.execute("SELECT * FROM graph_nodes WHERE program_id=? AND id=?", (program_id, node_id)).fetchone()
            if anchor is None or not self._node_is_current(self.database._conn, anchor):
                return []
            rows = self.database._conn.execute("SELECT n.*, l.relation, l.id AS link_id, l.metadata_json AS link_metadata_json FROM graph_links l JOIN graph_nodes n ON n.program_id=l.program_id AND n.id=CASE WHEN l.source_node_id=? THEN l.target_node_id ELSE l.source_node_id END WHERE l.program_id=? AND (l.source_node_id=? OR l.target_node_id=?) ORDER BY n.name COLLATE NOCASE, n.id", (node_id, program_id, node_id, node_id)).fetchall()
            result = []
            for row in rows:
                if not self._node_is_current(self.database._conn, row):
                    continue
                item = dict(row)
                item["node_metadata"] = json.loads(item.pop("metadata_json"))
                item["metadata"] = json.loads(item.pop("link_metadata_json"))
                result.append(item)
            return result

    def neighbors_page(self, program_id: int, node_id: str, page: int = 1, page_size: int = 100) -> GraphPage:
        """Return one live, bounded neighbor page scoped to the anchor program."""
        program_id, page, offset = self._page_args(program_id, page, page_size)
        node_id = _text(node_id, "node_id", max_length=100)
        with self.database._lock:
            conn = self.database._conn
            anchor = conn.execute(
                "SELECT * FROM graph_nodes WHERE program_id=? AND id=?", (program_id, node_id)
            ).fetchone()
            if anchor is None or not self._node_is_current(conn, anchor):
                return self._page(0, [], page, page_size)
            total = conn.execute(
                "SELECT COUNT(*) FROM graph_links WHERE program_id=? AND (source_node_id=? OR target_node_id=?)",
                (program_id, node_id, node_id),
            ).fetchone()[0]
            rows = conn.execute(
                "SELECT n.*, l.relation, l.id AS link_id, l.metadata_json AS link_metadata_json "
                "FROM graph_links l JOIN graph_nodes n ON n.program_id=l.program_id "
                "AND n.id=CASE WHEN l.source_node_id=? THEN l.target_node_id ELSE l.source_node_id END "
                "WHERE l.program_id=? AND (l.source_node_id=? OR l.target_node_id=?) "
                "ORDER BY n.name COLLATE NOCASE, n.id, l.id LIMIT ? OFFSET ?",
                (node_id, program_id, node_id, node_id, page_size, offset),
            ).fetchall()
            items = []
            for row in rows:
                if not self._node_is_current(conn, row):
                    continue
                try:
                    item = dict(row)
                    item["node_metadata"] = json.loads(item.pop("metadata_json"))
                    item["metadata"] = json.loads(item.pop("link_metadata_json"))
                    items.append(item)
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue
            return self._page(total, items, page, page_size)


Graph = EvidenceGraph

__all__ = ["EvidenceGraph", "Graph", "GraphPage", "GraphError", "GraphValidationError", "CrossProgramLinkError"]
