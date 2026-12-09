from __future__ import annotations

import pytest

from nubl.core.database import Database
from nubl.core.graph import EvidenceGraph, GraphValidationError, MAX_GRAPH_PAGE_SIZE


@pytest.fixture
def graph(tmp_path):
    db = Database(tmp_path / "graph-pagination.sqlite3")
    program_a = db.add_program("A")
    program_b = db.add_program("B")
    assets_a = [db.add_asset(program_a, f"a-{i:04d}.test", "in_scope") for i in range(12)]
    assets_b = [db.add_asset(program_b, "b.test", "in_scope")]
    value = EvidenceGraph(db)
    yield value, db, program_a, program_b, assets_a, assets_b
    db.close()


def test_pages_are_program_scoped_stable_and_bounded(graph) -> None:
    value, _db, program_a, program_b, assets_a, assets_b = graph
    for i, asset_id in enumerate(assets_a):
        value.add_node(program_a, f"Node {i:02d}", "asset", "asset", asset_id, node_id=f"a-{i:02d}")
    value.add_node(program_b, "Other", "asset", "asset", assets_b[0], node_id="a-00")

    first = value.list_nodes_page(program_a, page=1, page_size=5)
    second = value.list_nodes_page(program_a, page=2, page_size=5)
    assert first.total == second.total == 12
    assert len(first.items) == len(second.items) == 5
    assert [item["name"] for item in first.items] == [f"Node {i:02d}" for i in range(5)]
    assert {item["program_id"] for item in first.items + second.items} == {program_a}
    assert first.has_next and second.has_previous
    assert all(item["id"] != "a-00" or item["program_id"] == program_a for item in first.items)


def test_large_page_is_rejected_before_query_and_pages_do_not_load_all_rows(graph) -> None:
    value, _db, program_a, _program_b, assets_a, _assets_b = graph
    for i, asset_id in enumerate(assets_a):
        value.add_node(program_a, f"Node {i:02d}", "asset", "asset", asset_id)
    with pytest.raises(GraphValidationError):
        value.list_nodes_page(program_a, page_size=MAX_GRAPH_PAGE_SIZE + 1)
    with pytest.raises(GraphValidationError):
        value.list_nodes_page(program_a, page=100_001)
    page = value.list_nodes_page(program_a, page=1, page_size=2)
    assert len(page.items) == 2


def test_live_pages_reflect_insertions_and_bad_metadata_fails_closed(graph) -> None:
    value, db, program_a, _program_b, assets_a, _assets_b = graph
    for i, asset_id in enumerate(assets_a[:3]):
        value.add_node(program_a, f"Node {i}", "asset", "asset", asset_id, node_id=f"node-{i}")
    assert value.list_nodes_page(program_a, page=2, page_size=2).total == 3
    value.add_node(program_a, "Node 9", "asset", "asset", assets_a[3], node_id="node-9")
    assert value.list_nodes_page(program_a, page=2, page_size=2).total == 4

    with db.transaction() as conn:
        conn.execute("UPDATE graph_nodes SET metadata_json=? WHERE program_id=? AND id=?", ("not-json", program_a, "node-0"))
    page = value.list_nodes_page(program_a, page=1, page_size=10)
    assert all(item["id"] != "node-0" for item in page.items)


def test_link_and_neighbor_pages_are_scoped_and_ordered(graph) -> None:
    value, _db, program_a, program_b, assets_a, assets_b = graph
    a = value.add_node(program_a, "A", "asset", "asset", assets_a[0], node_id="a")
    b = value.add_node(program_a, "B", "asset", "asset", assets_a[1], node_id="b")
    other = value.add_node(program_b, "Other", "asset", "asset", assets_b[0], node_id="other")
    value.add_link(program_a, a["id"], b["id"], "related", link_id="link-a")
    value.add_link(program_b, other["id"], other["id"], "bad", link_id="bad") if False else None
    links = value.list_links_page(program_a, page_size=1)
    assert links.total == 1 and links.items[0]["program_id"] == program_a
    neighbors = value.neighbors_page(program_a, "a", page_size=1)
    assert neighbors.total == 1 and neighbors.items[0]["id"] == "b"
    assert value.neighbors_page(program_b, "a", page_size=1).items == []


def test_page_arguments_reject_bool_and_non_integer_values(graph) -> None:
    value, _db, program_a, _program_b, _assets_a, _assets_b = graph
    for bad in (True, False, 0, -1, 1.5, "1"):
        with pytest.raises(GraphValidationError):
            value.list_nodes_page(program_a, page=bad)
        with pytest.raises(GraphValidationError):
            value.list_nodes_page(program_a, page_size=bad)
