from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

from nubl.core.database import Database
from nubl.core.graph import (
    CrossProgramLinkError,
    EvidenceGraph,
    GraphValidationError,
)


class EvidenceGraphTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.db = Database(Path(self.tmp.name) / "graph.sqlite3")
        self.program_a = self.db.add_program("Program A")
        self.program_b = self.db.add_program("Program B")
        self.asset_a = self.db.add_asset(self.program_a, "api.a.test", "in_scope")
        self.asset_b = self.db.add_asset(self.program_b, "api.b.test", "in_scope")
        self.graph = EvidenceGraph(self.db)

    def tearDown(self) -> None:
        self.db.close()
        self.tmp.cleanup()

    def test_nodes_and_named_links_are_persisted_and_audited(self) -> None:
        first = self.graph.add_node(self.program_a, "API", "service", "asset", self.asset_a)
        self.assertEqual(first["name"], "API")
        with self.assertRaises(GraphValidationError):
            self.graph.add_node(self.program_a, "Endpoint", "route", "asset", self.asset_a + 1000)
        self.assertEqual(len(self.graph.list_nodes(self.program_a)), 1)

    def test_node_requires_existing_entity_and_does_not_partially_write(self) -> None:
        with self.assertRaises(GraphValidationError):
            self.graph.add_node(self.program_a, "Missing", "asset", "asset", 999999)
        self.assertEqual(self.graph.list_nodes(self.program_a), [])

    def test_node_is_idempotent_for_same_program_entity(self) -> None:
        first = self.graph.add_node(self.program_a, "API", "service", "asset", self.asset_a)
        duplicate = self.graph.add_node(self.program_a, "Renamed", "other", "asset", self.asset_a)
        self.assertFalse(first["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(duplicate["id"], first["id"])
        self.assertEqual(len(self.graph.list_nodes(self.program_a)), 1)

    def test_cross_program_node_and_link_are_rejected(self) -> None:
        a = self.graph.add_node(self.program_a, "A asset", "asset", "asset", self.asset_a)
        b = self.graph.add_node(self.program_b, "B asset", "asset", "asset", self.asset_b)
        with self.assertRaises(CrossProgramLinkError):
            self.graph.add_link(self.program_a, a["id"], b["id"], "related_to")
        with self.assertRaises(CrossProgramLinkError):
            self.graph.add_node(self.program_a, "Wrong owner", "asset", "asset", self.asset_b)
        self.assertEqual(self.graph.list_links(self.program_a), [])

    def test_reads_require_program_context_and_do_not_leak_between_programs(self) -> None:
        node_a = self.graph.add_node(self.program_a, "A asset", "asset", "asset", self.asset_a, node_id="shared-looking-id")
        node_b = self.graph.add_node(self.program_b, "B asset", "asset", "asset", self.asset_b)
        self.assertEqual(self.graph.get_node(self.program_a, node_a["id"])["program_id"], self.program_a)
        self.assertIsNone(self.graph.get_node(self.program_b, node_a["id"]))
        self.assertEqual(self.graph.neighbors(self.program_a, node_b["id"]), [])

    def test_identifiers_are_unique_per_program_not_globally(self) -> None:
        node_a = self.graph.add_node(self.program_a, "A asset", "asset", "asset", self.asset_a, node_id="same-id")
        node_b = self.graph.add_node(self.program_b, "B asset", "asset", "asset", self.asset_b, node_id="same-id")
        self.assertEqual(node_a["id"], node_b["id"])
        self.assertEqual({row["program_id"] for row in self.graph.list_nodes(self.program_a) + self.graph.list_nodes(self.program_b)},
                         {self.program_a, self.program_b})

        program_node_a = self.graph.add_node(self.program_a, "A program", "program", "program", self.program_a)
        program_node_b = self.graph.add_node(self.program_b, "B program", "program", "program", self.program_b)
        link_a = self.graph.add_link(self.program_a, node_a["id"], program_node_a["id"], "describes", link_id="same-link")
        link_b = self.graph.add_link(self.program_b, node_b["id"], program_node_b["id"], "describes", link_id="same-link")
        self.assertEqual(link_a["id"], link_b["id"])
        self.assertEqual(len(self.graph.list_links(self.program_a)), 1)
        self.assertEqual(len(self.graph.list_links(self.program_b)), 1)

    def test_deleted_and_reused_entity_id_invalidates_old_node(self) -> None:
        node = self.graph.add_node(self.program_a, "old asset", "asset", "asset", self.asset_a)
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM assets WHERE id=?", (self.asset_a,))
            conn.execute(
                "INSERT INTO assets(id,program_id,host,scope_status,notes,created_at) VALUES(?,?,?,?,?,?)",
                (self.asset_a, self.program_a, "reused.a.test", "in_scope", "", "2026-01-01"),
            )
        self.assertIsNone(self.graph.get_node(self.program_a, node["id"]))
        self.assertEqual(self.graph.list_nodes(self.program_a), [])

    def test_sql_cannot_insert_cross_program_endpoint(self) -> None:
        a = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        b = self.graph.add_node(self.program_b, "B", "asset", "asset", self.asset_b)
        with self.assertRaises(sqlite3.IntegrityError):
            with self.db.transaction() as conn:
                conn.execute(
                    "INSERT INTO graph_links(id,program_id,source_node_id,target_node_id,relation,metadata_json,created_at) "
                    "VALUES(?,?,?,?,?,?,?)",
                    ("sql-cross-program", self.program_a, a["id"], b["id"], "bad", "{}", "2026-01-01"),
                )
        self.assertEqual(self.graph.list_links(self.program_a), [])

    def test_link_is_idempotent_and_neighbors_are_scoped(self) -> None:
        a = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        # Use the program entity for a second distinct graph node.
        p = self.graph.add_node(self.program_a, "Program", "program", "program", self.program_a)
        link = self.graph.add_link(self.program_a, a["id"], p["id"], "describes", {"confidence": 0.9})
        duplicate = self.graph.add_link(self.program_a, a["id"], p["id"], "describes", {"confidence": 0.1})
        self.assertFalse(link["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(len(self.graph.list_links(self.program_a)), 1)
        self.assertEqual(self.graph.neighbors(self.program_a, a["id"])[0]["relation"], "describes")
        self.assertEqual(self.graph.neighbors(self.program_a, a["id"])[0]["metadata"], {"confidence": 0.9})

    def test_invalid_inputs_are_rejected(self) -> None:
        with self.assertRaises(GraphValidationError):
            self.graph.add_node(self.program_a, "", "asset", "asset", self.asset_a)
        with self.assertRaises(GraphValidationError):
            self.graph.add_node(self.program_a, "A", "asset", "not-a-table", self.asset_a)
        node = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        with self.assertRaises(GraphValidationError):
            self.graph.add_link(self.program_a, node["id"], node["id"], "self")
        with self.assertRaises(GraphValidationError):
            self.graph.add_link(self.program_a, node["id"], "missing", "related")
        with self.assertRaises(GraphValidationError):
            self.graph.add_node(self.program_a, "B", "asset", "asset", self.asset_a, {"bad": object()})

    def test_graph_transaction_rolls_back_on_link_failure_and_preserves_sources(self) -> None:
        a = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        before = self.db.list_assets(self.program_a)
        with self.assertRaises(GraphValidationError):
            self.graph.add_link(self.program_a, a["id"], "missing", "related")
        self.assertEqual(self.db.list_assets(self.program_a), before)
        self.assertEqual(len(self.graph.list_links(self.program_a)), 0)

    def test_audit_log_contains_graph_events_without_source_deletion(self) -> None:
        node = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        program_node = self.graph.add_node(self.program_a, "Program", "program", "program", self.program_a)
        self.graph.add_link(self.program_a, node["id"], program_node["id"], "belongs_to")
        with self.db._lock:
            events = self.db._conn.execute(
                "SELECT event_type FROM audit_log WHERE event_type LIKE 'graph.%' ORDER BY id"
            ).fetchall()
        self.assertEqual([row["event_type"] for row in events], ["graph.node_created", "graph.node_created", "graph.link_created"])
        self.assertEqual(len(self.db.list_assets(self.program_a)), 1)

    def test_nullable_entities_fail_closed_without_confirmed_owner(self) -> None:
        evidence_id = "evidence-unowned"
        finding_id = "finding-unowned"
        hypothesis_id = "hypothesis-unowned"
        run_id = "run-unowned"
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO evidence(id,program_id,kind,captured_at,tool_name,tool_version,sha256,file_path) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (evidence_id, None, "note", "2026-01-01", "test", "1", "a" * 64, "/tmp/a"),
            )
            conn.execute(
                "INSERT INTO findings(id,title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (finding_id, "f", "candidate", 0.5, "r", "1", json.dumps([evidence_id]), "2026-01-01"),
            )
            conn.execute(
                "INSERT INTO hypotheses(id,title,status,evidence_ids_json,created_at) VALUES(?,?,?,?,?)",
                (hypothesis_id, "h", "candidate", json.dumps([evidence_id]), "2026-01-01"),
            )
            conn.execute(
                "INSERT INTO runs(id,name,status,started_at) VALUES(?,?,?,?)",
                (run_id, "r", "completed", "2026-01-01"),
            )
        for entity_type, entity_id in (("evidence", evidence_id), ("finding", finding_id),
                                       ("hypothesis", hypothesis_id), ("run", run_id)):
            with self.assertRaises(GraphValidationError):
                self.graph.add_node(self.program_a, entity_type, entity_type, entity_type, entity_id)

    def test_nullable_entities_use_only_canonical_confirmed_relationships(self) -> None:
        capability_id = "capability-canonical"
        evidence_id = "evidence-canonical"
        run_id = "run-canonical"
        finding_id = "finding-canonical"
        hypothesis_id = "hypothesis-canonical"
        with self.db.transaction() as conn:
            conn.execute(
                "INSERT INTO capabilities(id,program_id,allowed_hosts_json,excluded_hosts_json,allowed_actions_json,"
                "category,starts_at,expires_at,max_rps,max_concurrency,source_url,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                (capability_id, self.program_a, "[]", "[]", "[]", "test", "2026-01-01", "2027-01-01", 1, 1,
                 "https://example.test/policy", "2026-01-01"),
            )
            conn.execute(
                "INSERT INTO evidence(id,program_id,kind,captured_at,tool_name,tool_version,capability_id,sha256,file_path) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (evidence_id, None, "note", "2026-01-01", "test", "1", capability_id, "b" * 64, "/tmp/b"),
            )
            conn.execute(
                "INSERT INTO runs(id,name,status,capability_id,started_at) VALUES(?,?,?,?,?)",
                (run_id, "r", "completed", capability_id, "2026-01-01"),
            )
            conn.execute(
                "INSERT INTO findings(id,title,status,confidence,rule_id,rule_version,evidence_ids_json,created_at) "
                "VALUES(?,?,?,?,?,?,?,?)",
                (finding_id, "f", "candidate", 0.5, "r", "1", json.dumps([evidence_id]), "2026-01-01"),
            )
            conn.execute(
                "INSERT INTO hypotheses(id,title,status,evidence_ids_json,created_at) VALUES(?,?,?,?,?)",
                (hypothesis_id, "h", "candidate", json.dumps([evidence_id]), "2026-01-01"),
            )
        for entity_type, entity_id in (("evidence", evidence_id), ("run", run_id),
                                       ("finding", finding_id), ("hypothesis", hypothesis_id)):
            node = self.graph.add_node(self.program_a, entity_id, entity_type, entity_type, entity_id)
            self.assertEqual(node["entity_id"], entity_id)
        with self.assertRaises(CrossProgramLinkError):
            self.graph.add_node(self.program_b, "wrong", "evidence", "evidence", evidence_id)

    def test_schema_initialization_is_atomic_and_retryable(self) -> None:
        with patch("nubl.core.graph._GRAPH_SCHEMA_STATEMENTS", (
            "CREATE TABLE graph_atomic_probe (id INTEGER)",
            "CREATE TABLE graph_atomic_probe (id INTEGER)",
        )):
            with self.assertRaises(sqlite3.OperationalError):
                EvidenceGraph(self.db)
        with self.db._lock:
            self.assertIsNone(self.db._conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='graph_atomic_probe'"
            ).fetchone())
        retry = EvidenceGraph(self.db)
        self.assertIsInstance(retry, EvidenceGraph)

    def test_legacy_graph_schema_fails_closed_without_migration(self) -> None:
        with self.db.transaction() as conn:
            conn.execute("DROP TABLE graph_links")
            conn.execute("DROP TABLE graph_nodes")
            conn.execute("CREATE TABLE graph_nodes (id TEXT PRIMARY KEY, program_id INTEGER NOT NULL, name TEXT NOT NULL, node_type TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL)")
            conn.execute("CREATE TABLE graph_links (id TEXT PRIMARY KEY, program_id INTEGER NOT NULL, source_node_id TEXT NOT NULL, target_node_id TEXT NOT NULL, relation TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL)")
        with self.assertRaises(GraphValidationError):
            EvidenceGraph(self.db)
        with self.db._lock:
            columns = {row["name"] for row in self.db._conn.execute("PRAGMA table_info(graph_nodes)")}
        self.assertNotIn("entity_fingerprint", columns)

    def test_fake_split_endpoint_foreign_keys_fail_closed(self) -> None:
        with self.db.transaction() as conn:
            conn.execute("DROP TABLE graph_links")
            conn.execute("""
                CREATE TABLE graph_links (
                    id TEXT NOT NULL, program_id INTEGER NOT NULL, source_node_id TEXT NOT NULL,
                    target_node_id TEXT NOT NULL, relation TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL, PRIMARY KEY(program_id, id),
                    UNIQUE(program_id, source_node_id, target_node_id, relation),
                    CHECK(source_node_id <> target_node_id),
                    FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE,
                    FOREIGN KEY(source_node_id) REFERENCES graph_nodes(id) ON DELETE CASCADE,
                    FOREIGN KEY(target_node_id) REFERENCES graph_nodes(id) ON DELETE CASCADE
                )
            """)
        with self.assertRaises(GraphValidationError):
            EvidenceGraph(self.db)

    def test_missing_operational_constraint_fails_closed(self) -> None:
        with self.db.transaction() as conn:
            conn.execute("DROP TABLE graph_links")
            conn.execute("""
                CREATE TABLE graph_links (
                    id TEXT NOT NULL, program_id INTEGER NOT NULL, source_node_id TEXT NOT NULL,
                    target_node_id TEXT NOT NULL, relation TEXT NOT NULL, metadata_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL, PRIMARY KEY(program_id, id),
                    UNIQUE(program_id, source_node_id, target_node_id, relation),
                    FOREIGN KEY(program_id) REFERENCES programs(id) ON DELETE CASCADE,
                    FOREIGN KEY(program_id, source_node_id) REFERENCES graph_nodes(program_id, id) ON DELETE CASCADE,
                    FOREIGN KEY(program_id, target_node_id) REFERENCES graph_nodes(program_id, id) ON DELETE CASCADE
                )
            """)
        with self.assertRaises(GraphValidationError):
            EvidenceGraph(self.db)

    def _install_exact_legacy_schema(self) -> None:
        with self.db.transaction() as conn:
            conn.execute("DROP TABLE graph_links")
            conn.execute("DROP TABLE graph_nodes")
            conn.execute("CREATE TABLE graph_nodes (id TEXT PRIMARY KEY, program_id INTEGER NOT NULL, name TEXT NOT NULL, node_type TEXT NOT NULL, entity_type TEXT NOT NULL, entity_id TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL)")
            conn.execute("CREATE TABLE graph_links (id TEXT PRIMARY KEY, program_id INTEGER NOT NULL, source_node_id TEXT NOT NULL, target_node_id TEXT NOT NULL, relation TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL)")

    def test_explicit_legacy_migration_preserves_rows_and_enforces_fks(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("legacy-a", self.program_a, "A", "asset", "asset", str(self.asset_a), '{"x":1}', "2025-01-01"))
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("legacy-p", self.program_a, "P", "program", "program", str(self.program_a), '{"keep":"yes"}', "2025-01-02"))
            conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("legacy-l", self.program_a, "legacy-a", "legacy-p", "describes", '{"old":true}', "2025-01-03"))
        migrated = EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        self.assertEqual(migrated.get_node(self.program_a, "legacy-a")["metadata"], {"x": 1})
        self.assertEqual(migrated.list_links(self.program_a)[0]["metadata"], {"old": True})
        with self.db._lock:
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0], 2)
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_links").fetchone()[0], 1)
            self.assertEqual(self.db._conn.execute("PRAGMA foreign_key_check").fetchall(), [])
            self.assertTrue(self.db._conn.execute("SELECT entity_fingerprint FROM graph_nodes WHERE id='legacy-a'").fetchone()[0])

    def test_legacy_migration_requires_unverified_history_confirmation_and_is_idempotent(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("legacy-a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
        with self.assertRaises(GraphValidationError):
            EvidenceGraph.migrate_legacy_schema(self.db)
        EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.assertRaises(GraphValidationError):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        self.assertEqual(len(EvidenceGraph(self.db).list_nodes(self.program_a)), 1)

    def test_legacy_migration_rejects_unowned_data_and_rolls_back(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("bad", self.program_a, "bad", "asset", "asset", str(self.asset_b), "{}", "2025-01-01"))
        with self.assertRaises(CrossProgramLinkError):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.db._lock:
            columns = {row["name"] for row in self.db._conn.execute("PRAGMA table_info(graph_nodes)")}
            self.assertNotIn("entity_fingerprint", columns)
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0], 1)

    def test_legacy_migration_rejects_missing_endpoint_without_data_loss(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("bad-link", self.program_a, "a", "missing", "related", "{}", "2025-01-02"))
        with self.assertRaises(GraphValidationError):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.db._lock:
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_links").fetchone()[0], 1)

    def test_legacy_migration_reuses_write_validators_and_rolls_back_node_errors(self) -> None:
        invalid_rows = {
            "name": "",
            "node_type": "",
            "metadata_json": "[]",
            "created_at": "",
        }
        for field, invalid_value in invalid_rows.items():
            with self.subTest(field=field):
                self._install_exact_legacy_schema()
                valid = ("legacy-a", self.program_a, "A", "asset", "asset", str(self.asset_a), '{"x":1}', "2025-01-01")
                row = list(valid)
                field_indexes = {"name": 2, "node_type": 3, "metadata_json": 6, "created_at": 7}
                row[field_indexes[field]] = invalid_value
                with self.db.transaction() as conn:
                    conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", valid)
                    conn.execute("UPDATE graph_nodes SET %s=? WHERE id='legacy-a'" % field, (invalid_value,))
                with self.assertRaises(GraphValidationError):
                    EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
                with self.db._lock:
                    self.assertEqual(tuple(self.db._conn.execute("SELECT * FROM graph_nodes").fetchone()), tuple(row))
                    self.assertEqual(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_nodes__new'").fetchone(), None)

    def test_legacy_migration_reuses_link_validators_and_rolls_back(self) -> None:
        for field, invalid_value in (("relation", ""), ("metadata_json", "[]"), ("created_at", "")):
            with self.subTest(field=field):
                self._install_exact_legacy_schema()
                with self.db.transaction() as conn:
                    conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
                    conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("p", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-01"))
                    conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("legacy-l", self.program_a, "a", "p", "describes", '{"keep":true}', "2025-01-02"))
                    conn.execute("UPDATE graph_links SET %s=? WHERE id='legacy-l'" % field, (invalid_value,))
                    before = tuple(conn.execute("SELECT * FROM graph_links").fetchone())
                with self.assertRaises(GraphValidationError):
                    EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
                with self.db._lock:
                    self.assertEqual(tuple(self.db._conn.execute("SELECT * FROM graph_links").fetchone()), before)
                    self.assertIsNone(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_links__new'").fetchone())

    def test_legacy_migration_validates_link_id_before_copy(self) -> None:
        # TEXT affinity converts numbers to text, so exercise a value that
        # remains non-text in SQLite as well as the normal text violations.
        invalid_ids = (None, b"binary-id", "", "   ", "x" * 101)
        for invalid_id in invalid_ids:
            with self.subTest(invalid_id=invalid_id):
                self._install_exact_legacy_schema()
                with self.db.transaction() as conn:
                    conn.execute(
                        "INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)",
                        ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"),
                    )
                    conn.execute(
                        "INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)",
                        ("p", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-01"),
                    )
                    conn.execute(
                        "INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)",
                        (invalid_id, self.program_a, "a", "p", "describes", "{}", "2025-01-02"),
                    )
                    before = tuple(conn.execute("SELECT * FROM graph_links").fetchone())
                with self.assertRaises(GraphValidationError):
                    EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
                with self.db._lock:
                    self.assertEqual(tuple(self.db._conn.execute("SELECT * FROM graph_links").fetchone()), before)
                    self.assertIsNone(
                        self.db._conn.execute(
                            "SELECT name FROM sqlite_master WHERE name IN ('graph_nodes__new', 'graph_links__new')"
                        ).fetchone()
                    )

    def test_legacy_migration_rejects_noncanonical_node_text_without_rewriting_history(self) -> None:
        for field, invalid_value in (("name", " A "), ("node_type", " asset ")):
            with self.subTest(field=field):
                self._install_exact_legacy_schema()
                with self.db.transaction() as conn:
                    conn.execute(
                        "INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)",
                        ("legacy-a", self.program_a, "A", "asset", "asset", str(self.asset_a),
                         '{"keep": true}', "2025-01-01"),
                    )
                    conn.execute("UPDATE graph_nodes SET %s=? WHERE id='legacy-a'" % field, (invalid_value,))
                    before = tuple(conn.execute("SELECT * FROM graph_nodes").fetchone())
                with self.assertRaisesRegex(GraphValidationError, "not canonical"):
                    EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
                with self.db._lock:
                    self.assertEqual(tuple(self.db._conn.execute("SELECT * FROM graph_nodes").fetchone()), before)
                    self.assertIsNone(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_nodes__new'").fetchone())

    def test_legacy_migration_rejects_noncanonical_relation_without_rewriting_history(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("p", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("legacy-l", self.program_a, "a", "p", " rel ", '{"keep": true}', "2025-01-02"))
            before = tuple(conn.execute("SELECT * FROM graph_links").fetchone())
        with self.assertRaisesRegex(GraphValidationError, "not canonical"):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.db._lock:
            self.assertEqual(tuple(self.db._conn.execute("SELECT * FROM graph_links").fetchone()), before)
            self.assertIsNone(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_links__new'").fetchone())

    def test_legacy_migration_detects_node_and_link_uniqueness_conflicts_before_insert(self) -> None:
        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("p", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("p2", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-02"))
        with self.assertRaisesRegex(GraphValidationError, "conflict after canonicalization"):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.db._lock:
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_nodes").fetchone()[0], 3)
            self.assertIsNone(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_nodes__new'").fetchone())

        self._install_exact_legacy_schema()
        with self.db.transaction() as conn:
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("a", self.program_a, "A", "asset", "asset", str(self.asset_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_nodes VALUES(?,?,?,?,?,?,?,?)", ("p", self.program_a, "P", "program", "program", str(self.program_a), "{}", "2025-01-01"))
            conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("l1", self.program_a, "a", "p", "rel", "{}", "2025-01-02"))
            conn.execute("INSERT INTO graph_links VALUES(?,?,?,?,?,?,?)", ("l2", self.program_a, "a", "p", "rel", "{}", "2025-01-03"))
        with self.assertRaisesRegex(GraphValidationError, "conflict after canonicalization"):
            EvidenceGraph.migrate_legacy_schema(self.db, confirm_unverified_history=True)
        with self.db._lock:
            self.assertEqual(self.db._conn.execute("SELECT COUNT(*) FROM graph_links").fetchone()[0], 2)
            self.assertIsNone(self.db._conn.execute("SELECT name FROM sqlite_master WHERE name='graph_links__new'").fetchone())


if __name__ == "__main__":
    unittest.main()
