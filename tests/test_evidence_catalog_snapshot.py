from __future__ import annotations

import pytest

from nubl.core.evidence_catalog_snapshot import (
    CatalogSnapshotError,
    MAX_PAGE_RECORDS,
    create_snapshot,
)


def test_snapshot_is_order_independent_and_pages_are_stable() -> None:
    left = [{"id": "b", "kind": "dns"}, {"id": "a", "kind": "http"}]
    right = list(reversed(left))
    first = create_snapshot(left)
    second = create_snapshot(right)

    assert first.sha256 == second.sha256
    assert first.records == ({"id": "a", "kind": "http"}, {"id": "b", "kind": "dns"})
    page = first.page(offset=0, limit=1)
    assert page.records == ({"id": "a", "kind": "http"},)
    assert page.has_next
    assert first.page(offset=1, limit=1).records == ({"id": "b", "kind": "dns"},)


def test_snapshot_copies_input_and_returns_fresh_records() -> None:
    source = [{"id": 1, "metadata": {"tag": "original"}}]
    snapshot = create_snapshot(source)
    source[0]["metadata"]["tag"] = "changed"
    returned = snapshot.records[0]
    returned["metadata"]["tag"] = "also changed"

    assert snapshot.records[0]["metadata"]["tag"] == "original"


def test_rejects_duplicate_or_missing_identity_and_bad_values() -> None:
    with pytest.raises(CatalogSnapshotError):
        create_snapshot([{"id": 1}, {"id": 1}])
    with pytest.raises(CatalogSnapshotError):
        create_snapshot([{"kind": "dns"}])
    with pytest.raises(CatalogSnapshotError):
        create_snapshot([{"id": 1, "value": float("nan")}])
    with pytest.raises(CatalogSnapshotError):
        create_snapshot([{"id": 1}], identity_fields=("id", "id"))


def test_bounds_stop_an_unbounded_generator() -> None:
    def endless():
        value = 0
        while True:
            yield {"id": value}
            value += 1

    with pytest.raises(CatalogSnapshotError):
        create_snapshot(endless(), max_records=2)


def test_total_bytes_are_checked_incrementally() -> None:
    with pytest.raises(CatalogSnapshotError, match="total byte"):
        create_snapshot([{"id": "a", "secret": "not retained"}], max_total_bytes=10)

    with pytest.raises(CatalogSnapshotError):
        create_snapshot([{"id": "a"}], max_total_bytes=1)


def test_pagination_has_explicit_record_bound_and_validates_offset_and_limit() -> None:
    snapshot = create_snapshot([{"id": 1}])
    with pytest.raises(CatalogSnapshotError):
        snapshot.page(offset=2)
    with pytest.raises(CatalogSnapshotError):
        snapshot.page(limit=0)
    with pytest.raises(CatalogSnapshotError):
        snapshot.page(limit=MAX_PAGE_RECORDS + 1)
    with pytest.raises(CatalogSnapshotError):
        snapshot.page(offset=True)  # bool must not masquerade as an integer


def test_full_materialization_is_restricted_to_small_snapshots() -> None:
    snapshot = create_snapshot(({"id": index} for index in range(1_001)))
    with pytest.raises(CatalogSnapshotError, match="materialization"):
        _ = snapshot.records
