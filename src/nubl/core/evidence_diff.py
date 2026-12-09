"""Deterministic, metadata-only comparison of evidence snapshots.

This module compares records supplied by the caller.  It never reads evidence
files, follows paths, contacts a database, or exports/redacts sensitive data.
Callers should pass the result of ``Database.list_evidence`` explicitly.
"""
from __future__ import annotations

from dataclasses import dataclass
from math import isfinite
from typing import Any, Iterable, Mapping, Sequence


class EvidenceDiffError(ValueError):
    """Raised when a snapshot cannot be compared safely."""


DEFAULT_IDENTITY_FIELDS: tuple[str, ...] = ("id",)
_VOLATILE_FIELDS = frozenset({"id", "captured_at", "file_path"})
_DEFAULT_MAX_RECORDS = 10_000
_DEFAULT_MAX_FIELDS = 128
_DEFAULT_MAX_METADATA_ITEMS = 256
_DEFAULT_MAX_METADATA_DEPTH = 8
_DEFAULT_MAX_STRING_LENGTH = 1_000_000
_DEFAULT_MAX_TOTAL_VALUE_SIZE = 8_000_000
_DEFAULT_MAX_NUMBER_DIGITS = 1_000
_DEFAULT_MAX_VALUE_ITEMS = 4_096
_DEFAULT_MAX_VALUE_DEPTH = 16
_SIMPLE_TYPES = (type(None), str, int, float, bool)


@dataclass(frozen=True)
class EvidenceChange:
    """One changed evidence record, represented by before/after values."""

    key: tuple[Any, ...]
    before: Mapping[str, Any]
    after: Mapping[str, Any]


@dataclass(frozen=True)
class EvidenceDiff:
    """Stable result of comparing two evidence snapshots."""

    added: tuple[Mapping[str, Any], ...]
    removed: tuple[Mapping[str, Any], ...]
    changed: tuple[EvidenceChange, ...]
    unchanged: tuple[Mapping[str, Any], ...]

    @property
    def has_changes(self) -> bool:
        return bool(self.added or self.removed or self.changed)

    @property
    def total_changes(self) -> int:
        return len(self.added) + len(self.removed) + len(self.changed)


def _positive_limit(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise EvidenceDiffError(f"{name} must be a positive integer")
    return value


def _validate_identity_fields(identity_fields: Sequence[str]) -> tuple[str, ...]:
    if isinstance(identity_fields, (str, bytes)) or not identity_fields:
        raise EvidenceDiffError("identity_fields must be a non-empty sequence")
    fields = tuple(identity_fields)
    if any(not isinstance(field, str) or not field.strip() for field in fields):
        raise EvidenceDiffError("identity fields must be non-empty strings")
    if len(set(fields)) != len(fields):
        raise EvidenceDiffError("identity fields must be unique")
    return fields


def _scalar_token(value: Any) -> tuple[str, Any]:
    """Make Python values with equal semantics (1 and True) distinct."""
    if type(value) not in _SIMPLE_TYPES:
        raise EvidenceDiffError(
            "identity field values must be simple scalar types (None, str, int, float, bool)"
        )
    if isinstance(value, float) and not isfinite(value):
        raise EvidenceDiffError("identity field floats must be finite")
    return (type(value).__name__, value)


def _number_digits(value: int) -> int:
    """Bound huge integers without converting an unbounded integer to text."""
    if value == 0:
        return 1
    return (abs(value).bit_length() * 30103) // 100000 + 1


def _validate_value(
    value: Any,
    *,
    depth: int,
    state: dict[str, int],
    max_string_length: int,
    max_total_value_size: int,
    max_number_digits: int,
    max_value_items: int,
    max_value_depth: int,
    max_metadata_items: int | None = None,
    active: set[int] | None = None,
) -> None:
    """Validate and size-account a value before it is copied or compared."""
    if depth > max_value_depth:
        raise EvidenceDiffError("value nesting exceeds max_value_depth")
    if active is None:
        active = set()

    if isinstance(value, str):
        length = len(value.encode("utf-8"))
        if length > max_string_length:
            raise EvidenceDiffError("string exceeds max_string_length")
        state["size"] += length
        if state["size"] > max_total_value_size:
            raise EvidenceDiffError("snapshot values exceed max_total_value_size")
        return
    if type(value) is int:
        if _number_digits(value) > max_number_digits:
            raise EvidenceDiffError("integer exceeds max_number_digits")
        return
    if type(value) is float:
        if not isfinite(value):
            raise EvidenceDiffError("float values must be finite")
        return
    if type(value) not in (type(None), bool) and not isinstance(value, (Mapping, list, tuple, set, frozenset)):
        raise EvidenceDiffError("record contains an unsupported value type")
    if type(value) in (type(None), bool):
        return
    if isinstance(value, (set, frozenset)):
        raise EvidenceDiffError("metadata sets are not supported")

    identity = id(value)
    if identity in active:
        raise EvidenceDiffError("record contains cyclic values")
    active.add(identity)
    try:
        if isinstance(value, Mapping):
            if len(value) > max_value_items:
                raise EvidenceDiffError("value exceeds max_value_items")
            for key, child in value.items():
                if not isinstance(key, str):
                    raise EvidenceDiffError("mapping keys must be strings")
                _validate_value(child, depth=depth + 1, state=state,
                                max_string_length=max_string_length,
                                max_total_value_size=max_total_value_size,
                                max_number_digits=max_number_digits,
                                max_value_items=max_value_items,
                                max_value_depth=max_value_depth,
                                active=active)
        else:
            if len(value) > max_value_items:
                raise EvidenceDiffError("value exceeds max_value_items")
            for child in value:
                _validate_value(child, depth=depth + 1, state=state,
                                max_string_length=max_string_length,
                                max_total_value_size=max_total_value_size,
                                max_number_digits=max_number_digits,
                                max_value_items=max_value_items,
                                max_value_depth=max_value_depth,
                                active=active)
    finally:
        active.remove(identity)


def _metadata_size(value: Any, *, depth: int, maximum: int, max_depth: int) -> int:
    """Retained compatibility helper for callers/tests of the old boundary."""
    if depth > max_depth:
        raise EvidenceDiffError("metadata nesting exceeds max_metadata_depth")
    if isinstance(value, Mapping):
        if len(value) > maximum:
            raise EvidenceDiffError("metadata exceeds max_metadata_items")
        total = len(value)
        for key, child in value.items():
            if not isinstance(key, str):
                raise EvidenceDiffError("metadata keys must be strings")
            total += _metadata_size(child, depth=depth + 1, maximum=maximum, max_depth=max_depth)
            if total > maximum:
                raise EvidenceDiffError("metadata exceeds max_metadata_items")
        return total
    if isinstance(value, (list, tuple)):
        if len(value) > maximum:
            raise EvidenceDiffError("metadata exceeds max_metadata_items")
        total = len(value)
        for child in value:
            total += _metadata_size(child, depth=depth + 1, maximum=maximum, max_depth=max_depth)
            if total > maximum:
                raise EvidenceDiffError("metadata exceeds max_metadata_items")
        return total
    if isinstance(value, (set, frozenset)):
        raise EvidenceDiffError("metadata sets are not supported")
    if type(value) not in _SIMPLE_TYPES:
        raise EvidenceDiffError("metadata contains an unsupported value type")
    return 0


def _validate_record(
    record: Mapping[str, Any], *, max_fields: int, max_metadata_items: int,
    max_metadata_depth: int, max_string_length: int, max_total_value_size: int,
    max_number_digits: int, max_value_items: int, max_value_depth: int,
    state: dict[str, int],
) -> None:
    if len(record) > max_fields:
        raise EvidenceDiffError("record exceeds max_fields")
    for key, value in record.items():
        if not isinstance(key, str):
            raise EvidenceDiffError("record keys must be strings")
        _validate_value(value, depth=0, state=state,
                        max_string_length=max_string_length,
                        max_total_value_size=max_total_value_size,
                        max_number_digits=max_number_digits,
                        max_value_items=max_value_items,
                        max_value_depth=max_value_depth)
    if "metadata" in record:
        _metadata_size(record["metadata"], depth=0, maximum=max_metadata_items, max_depth=max_metadata_depth)


def _normalise_snapshot(
    snapshot: Iterable[Mapping[str, Any]], identity_fields: tuple[str, ...], *,
    max_records: int, max_fields: int, max_metadata_items: int, max_metadata_depth: int,
    max_string_length: int, max_total_value_size: int, max_number_digits: int,
    max_value_items: int, max_value_depth: int,
) -> dict[tuple[tuple[str, Any], ...], tuple[tuple[Any, ...], dict[str, Any]]]:
    if isinstance(snapshot, (str, bytes, bytearray, Mapping)):
        raise EvidenceDiffError("snapshot must be an iterable of record mappings")
    try:
        iterator = iter(snapshot)
    except TypeError as exc:
        raise EvidenceDiffError("snapshot must be iterable") from exc
    records: dict[tuple[tuple[str, Any], ...], tuple[tuple[Any, ...], dict[str, Any]]] = {}
    value_state = {"size": 0}
    for count, record in enumerate(iterator, 1):
        if count > max_records:
            raise EvidenceDiffError("snapshot exceeds max_records")
        if not isinstance(record, Mapping):
            raise EvidenceDiffError("each evidence record must be a mapping")
        _validate_record(record, max_fields=max_fields, max_metadata_items=max_metadata_items,
                         max_metadata_depth=max_metadata_depth, max_string_length=max_string_length,
                         max_total_value_size=max_total_value_size, max_number_digits=max_number_digits,
                         max_value_items=max_value_items, max_value_depth=max_value_depth,
                         state=value_state)
        missing = [field for field in identity_fields if field not in record]
        if missing:
            raise EvidenceDiffError(f"record is missing identity fields: {', '.join(missing)}")
        raw_key = tuple(record[field] for field in identity_fields)
        token = tuple(_scalar_token(value) for value in raw_key)
        if token in records:
            raise EvidenceDiffError(f"duplicate evidence identity: {raw_key!r}")
        records[token] = (raw_key, dict(record))
    return records


def _sort_key(token: tuple[tuple[str, Any], ...]) -> tuple[str, ...]:
    return tuple(f"{kind}:{value!r}" for kind, value in token)


def _typed_equal(left: Any, right: Any, active: set[tuple[int, int]] | None = None) -> bool:
    """Compare supported values recursively without Python's cross-type equality."""
    if type(left) is not type(right):
        return False
    if type(left) in _SIMPLE_TYPES:
        return left == right
    if active is None:
        active = set()
    pair = (id(left), id(right))
    if pair in active:
        return True
    active.add(pair)
    try:
        if isinstance(left, Mapping):
            if len(left) != len(right):
                return False
            if set(left) != set(right):
                return False
            return all(_typed_equal(left[key], right[key], active) for key in left)
        if isinstance(left, (list, tuple)):
            return len(left) == len(right) and all(_typed_equal(a, b, active) for a, b in zip(left, right))
        return left == right
    finally:
        active.remove(pair)


def _content_equal(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    left_content = {key: value for key, value in left.items() if key not in _VOLATILE_FIELDS}
    right_content = {key: value for key, value in right.items() if key not in _VOLATILE_FIELDS}
    return _typed_equal(left_content, right_content)


def diff_evidence(
    before: Iterable[Mapping[str, Any]],
    after: Iterable[Mapping[str, Any]],
    *,
    identity_fields: Sequence[str] = DEFAULT_IDENTITY_FIELDS,
    max_records: int = _DEFAULT_MAX_RECORDS,
    max_fields: int = _DEFAULT_MAX_FIELDS,
    max_metadata_items: int = _DEFAULT_MAX_METADATA_ITEMS,
    max_metadata_depth: int = _DEFAULT_MAX_METADATA_DEPTH,
    max_string_length: int = _DEFAULT_MAX_STRING_LENGTH,
    max_total_value_size: int = _DEFAULT_MAX_TOTAL_VALUE_SIZE,
    max_number_digits: int = _DEFAULT_MAX_NUMBER_DIGITS,
    max_value_items: int = _DEFAULT_MAX_VALUE_ITEMS,
    max_value_depth: int = _DEFAULT_MAX_VALUE_DEPTH,
) -> EvidenceDiff:
    """Compare bounded evidence metadata snapshots deterministically.

    Limits apply while consuming each iterable, before record copies and
    sorting. They bound individual strings, total UTF-8 value bytes per row,
    integer digits, nested nodes and depth; they do not claim to bound memory
    already materialized by a database service such as ``list_evidence``.
    """
    fields = _validate_identity_fields(identity_fields)
    limits = {
        "max_records": _positive_limit("max_records", max_records),
        "max_fields": _positive_limit("max_fields", max_fields),
        "max_metadata_items": _positive_limit("max_metadata_items", max_metadata_items),
        "max_metadata_depth": _positive_limit("max_metadata_depth", max_metadata_depth),
        "max_string_length": _positive_limit("max_string_length", max_string_length),
        "max_total_value_size": _positive_limit("max_total_value_size", max_total_value_size),
        "max_number_digits": _positive_limit("max_number_digits", max_number_digits),
        "max_value_items": _positive_limit("max_value_items", max_value_items),
        "max_value_depth": _positive_limit("max_value_depth", max_value_depth),
    }
    old = _normalise_snapshot(before, fields, **limits)
    new = _normalise_snapshot(after, fields, **limits)
    old_keys, new_keys = set(old), set(new)
    added = tuple(new[key][1] for key in sorted(new_keys - old_keys, key=_sort_key))
    removed = tuple(old[key][1] for key in sorted(old_keys - new_keys, key=_sort_key))
    changed = tuple(
        EvidenceChange(new[key][0], old[key][1], new[key][1])
        for key in sorted(old_keys & new_keys, key=_sort_key)
        if not _content_equal(old[key][1], new[key][1])
    )
    unchanged = tuple(
        new[key][1]
        for key in sorted(old_keys & new_keys, key=_sort_key)
        if _content_equal(old[key][1], new[key][1])
    )
    return EvidenceDiff(added=added, removed=removed, changed=changed, unchanged=unchanged)
