from __future__ import annotations

import pytest

from nubl.core.database import Database


def _insert(database: Database, number: int, captured_at: str | None = None) -> None:
    database.insert_evidence({
        "id": f"evidence-{number:03d}",
        "kind": "local_note",
        "captured_at": captured_at or f"2026-12-09T00:{number // 60:02d}:{number % 60:02d}+00:00",
        "tool_name": "test",
        "tool_version": "1",
        "sha256": f"{number:064x}"[-64:],
        "file_path": f"/tmp/evidence-{number:03d}",
        "metadata": {"number": number},
    })


@pytest.fixture
def database(tmp_path):
    db = Database(tmp_path / "evidence.sqlite3")
    yield db
    db.close()


def test_pages_expose_all_items_and_count_over_101(database) -> None:
    for number in range(105):
        _insert(database, number)

    first = database.list_evidence_page(page=1, page_size=100)
    second = database.list_evidence_page(page=2, page_size=100)

    assert first.total == second.total == 105
    assert first.page_count == 2
    assert len(first.items) == 100
    assert len(second.items) == 5
    assert {item["id"] for item in first.items + second.items} == {
        f"evidence-{number:03d}" for number in range(105)
    }
    assert first.items[0]["metadata"]["number"] == 104
    assert second.items[-1]["metadata"]["number"] == 0
    assert first.has_next and not first.has_previous
    assert second.has_previous and not second.has_next


def test_page_values_are_validated_and_legacy_list_stays_bounded(database) -> None:
    for value in (0, -1, True, False, 1.0, "2", 10_001):
        with pytest.raises(ValueError):
            database.list_evidence_page(page=value, page_size=10)
        with pytest.raises(ValueError):
            database.list_evidence_page(page=1, page_size=value)
    _insert(database, 1)
    assert len(database.list_evidence(page=1, page_size=1)) == 1


def test_page_metadata_reflects_additions_and_deletions_without_snapshot_claim(database) -> None:
    for number in range(101):
        _insert(database, number)
    second = database.list_evidence_page(2, 100)
    assert second.total == 101 and len(second.items) == 1

    _insert(database, 101, captured_at="2026-12-09T23:59:59+00:00")
    after_add = database.list_evidence_page(2, 100)
    assert after_add.total == 102
    assert len(after_add.items) == 2

    database._conn.execute("DELETE FROM evidence WHERE id=?", ("evidence-101",))
    database._conn.commit()
    after_delete = database.list_evidence_page(2, 100)
    assert after_delete.total == 101
    assert len(after_delete.items) == 1
