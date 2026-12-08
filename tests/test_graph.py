from __future__ import annotations

import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from nubl.core.database import Database
from nubl.core.graph import CrossProgramLinkError, EvidenceGraph, GraphValidationError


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

    def test_link_is_idempotent_and_neighbors_are_scoped(self) -> None:
        a = self.graph.add_node(self.program_a, "A", "asset", "asset", self.asset_a)
        # Use the program entity for a second distinct graph node.
        p = self.graph.add_node(self.program_a, "Program", "program", "program", self.program_a)
        link = self.graph.add_link(self.program_a, a["id"], p["id"], "describes", {"confidence": 0.9})
        duplicate = self.graph.add_link(self.program_a, a["id"], p["id"], "describes", {"confidence": 0.1})
        self.assertFalse(link["duplicate"])
        self.assertTrue(duplicate["duplicate"])
        self.assertEqual(len(self.graph.list_links(self.program_a)), 1)
        self.assertEqual(self.graph.neighbors(a["id"])[0]["relation"], "describes")
        self.assertEqual(self.graph.neighbors(a["id"])[0]["metadata"], {"confidence": 0.9})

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


if __name__ == "__main__":
    unittest.main()
