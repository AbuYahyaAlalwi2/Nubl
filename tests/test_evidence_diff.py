from __future__ import annotations

from typing import Any

import pytest

from nubl.core.database import Database
from nubl.core.evidence_diff import EvidenceDiffError, diff_evidence


def record(identifier: str | int | None, host: str | None, digest: str, **extra: object) -> dict[str, object]:
    return {
        "id": identifier,
        "asset_host": host,
        "kind": "http-response",
        "source_url": f"https://{host}/" if host else None,
        "tool_name": "fixture",
        "tool_version": "1",
        "sha256": digest,
        "captured_at": "2026-12-09T00:00:00+00:00",
        "file_path": f"/evidence/{digest}.bin",
        "sensitivity": "unclassified",
        "metadata": {},
        **extra,
    }


def test_id_is_default_identity_and_classifies_capture_addition_separately_from_update() -> None:
    before = [
        record("old-id", "same.example", "old"),
        record("same-id", "same.example", "same"),
        record("changed-id", "same.example", "before"),
    ]
    after = [
        record("new-id", "same.example", "new"),
        record("same-id", "same.example", "same", captured_at="2026-12-10T00:00:00+00:00"),
        record("changed-id", "same.example", "after"),
    ]

    result = diff_evidence(before, after)

    assert [item["id"] for item in result.added] == ["new-id"]
    assert [item["id"] for item in result.removed] == ["old-id"]
    assert [item.key for item in result.changed] == [("changed-id",)]
    assert [item["id"] for item in result.unchanged] == ["same-id"]
    assert result.total_changes == 3


def test_real_database_list_evidence_keeps_repeated_captures_distinct(tmp_path) -> None:
    database = Database(tmp_path / "evidence.sqlite3")
    database.insert_evidence(record("capture-1", "host", "one"))
    database.insert_evidence(record("capture-2", "host", "two"))

    rows = database.list_evidence()
    result = diff_evidence([], rows)

    assert {item["id"] for item in result.added} == {"capture-1", "capture-2"}
    assert len(result.added) == 2
    database.close()


def test_volatile_fields_do_not_create_false_change_but_sensitivity_and_metadata_do() -> None:
    before = [record("same", None, "same", metadata={"nullable": None})]
    after = [record("same", None, "same", captured_at="2027-01-01", file_path="C:/new.bin", sensitivity="sensitive", metadata={"nullable": None})]

    result = diff_evidence(before, after)
    assert [change.key for change in result.changed] == [("same",)]


def test_nullable_fields_and_equal_metadata_are_supported() -> None:
    snapshot = [record("nullable", None, "same", source_url=None, metadata={"value": None})]
    result = diff_evidence(snapshot, snapshot)
    assert len(result.unchanged) == 1
    assert not result.has_changes


def test_custom_identity_fields_support_multiple_observations() -> None:
    before = [record("one", "example.test", "one", source_url="https://example.test/a")]
    after = [
        record("one", "example.test", "one", source_url="https://example.test/a"),
        record("two", "example.test", "two", source_url="https://example.test/b"),
    ]
    result = diff_evidence(before, after, identity_fields=("asset_host", "source_url"))
    assert len(result.added) == 1


def test_deterministic_order_is_independent_of_input_order() -> None:
    left = [record("b", "b", "b"), record("a", "a", "a")]
    right = [record("a", "a", "a"), record("b", "b", "b")]
    assert diff_evidence([], left).added == diff_evidence([], right).added


def test_limits_stop_infinite_generators_and_bound_fields_metadata() -> None:
    def endless() -> Any:
        index = 0
        while True:
            yield record(str(index), "host", str(index))
            index += 1

    with pytest.raises(EvidenceDiffError, match="max_records"):
        diff_evidence(endless(), [], max_records=3)
    with pytest.raises(EvidenceDiffError, match="max_fields"):
        diff_evidence([record("x", "h", "x", extra=1)], [], max_fields=11)
    with pytest.raises(EvidenceDiffError, match="max_metadata_items"):
        diff_evidence([record("x", "h", "x", metadata={"a": 1, "b": 2})], [], max_metadata_items=1)


@pytest.mark.parametrize("bad", [None, 1, True, object(), "not-a-snapshot", b"bytes"])
def test_trivial_non_snapshot_inputs_are_rejected(bad: object) -> None:
    with pytest.raises(EvidenceDiffError):
        diff_evidence(bad, [])  # type: ignore[arg-type]


def test_identity_type_distinguishes_one_from_true() -> None:
    result = diff_evidence([record(1, "h", "one")], [record(True, "h", "true")])
    assert len(result.added) == len(result.removed) == 1
    assert result.changed == ()


@pytest.mark.parametrize(
    ("left", "right"),
    [(1, True), (1, 1.0), (False, 0)],
)
def test_nested_metadata_comparison_distinguishes_python_equal_types(left: object, right: object) -> None:
    before = [record("same", "h", "digest", metadata={"nested": [{"value": left}]})]
    after = [record("same", "h", "digest", metadata={"nested": [{"value": right}]})]

    result = diff_evidence(before, after)

    assert [change.key for change in result.changed] == [("same",)]
    assert result.unchanged == ()


def test_real_database_rows_compare_nullable_and_nested_metadata(tmp_path) -> None:
    database = Database(tmp_path / "evidence.sqlite3")
    database.insert_evidence(record("sql-1", None, "one", metadata={"v": 1, "nested": [None]}))
    database.insert_evidence(record("sql-2", "host", "two", metadata={"v": True, "nested": [None]}))

    rows = database.list_evidence()
    expected_by_id = {row["id"]: dict(row) for row in rows}
    expected_by_id["sql-2"]["metadata"] = {"v": False, "nested": [None]}
    expected = list(expected_by_id.values())
    result = diff_evidence(rows, expected)

    assert [change.key for change in result.changed] == [("sql-2",)]
    assert [item["id"] for item in result.unchanged] == ["sql-1"]
    database.close()


def test_string_limits_reject_ten_mb_before_copy_and_accept_exact_boundary() -> None:
    ten_mb = "x" * (10 * 1024 * 1024)
    small = {"id": "x", "metadata": ten_mb}
    with pytest.raises(EvidenceDiffError, match="max_string_length"):
        diff_evidence([small], [], max_string_length=10 * 1024 * 1024 - 1)

    result = diff_evidence([{"id": "x", "metadata": "x" * 8}], [], max_string_length=8)
    assert result.removed[0]["id"] == "x"


def test_total_value_size_limit_is_snapshot_wide_and_exact() -> None:
    def rows() -> Any:
        yield {"id": "a", "metadata": "1234"}
        yield {"id": "b", "metadata": "5678"}

    assert len(diff_evidence(rows(), [], max_total_value_size=10).removed) == 2
    with pytest.raises(EvidenceDiffError, match="max_total_value_size"):
        diff_evidence(rows(), [], max_total_value_size=9)


def test_large_integer_and_nested_limits_are_rejected() -> None:
    with pytest.raises(EvidenceDiffError, match="max_number_digits"):
        diff_evidence([record("x", "h", "d", metadata={"n": 10**100})], [], max_number_digits=100)
    nested = {"a": {"b": {"c": 1}}}
    with pytest.raises(EvidenceDiffError, match="max_value_depth"):
        diff_evidence([record("x", "h", "d", metadata=nested)], [], max_value_depth=2)


def test_malformed_snapshots_fail_closed() -> None:
    with pytest.raises(EvidenceDiffError, match="duplicate evidence identity"):
        diff_evidence([record("x", "h", "a"), record("x", "h", "b")], [])
    with pytest.raises(EvidenceDiffError, match="missing identity fields"):
        diff_evidence([{"asset_host": "example.test"}], [])
    with pytest.raises(EvidenceDiffError, match="each evidence record"):
        diff_evidence([object()], [])  # type: ignore[list-item]


def test_identity_and_limit_configuration_is_validated() -> None:
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], identity_fields=())
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], identity_fields=("id", "id"))
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], identity_fields="id")  # type: ignore[arg-type]
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], max_records=True)
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], max_string_length=0)
    with pytest.raises(EvidenceDiffError):
        diff_evidence([], [], max_number_digits=0)


def test_no_changes_returns_empty_categories() -> None:
    result = diff_evidence([record("same", "example.test", "same")], [record("same", "example.test", "same")])
    assert not result.has_changes
    assert result.total_changes == 0
    assert result.added == result.removed == result.changed == ()
