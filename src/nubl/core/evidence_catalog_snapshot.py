"""Bounded, deterministic metadata snapshots for offline evidence review.

This module deliberately operates on caller-supplied mappings only. It performs
no database, filesystem, or network I/O. Input is treated as trusted at the
Python-object boundary: callers must not use this as a sanitizer, authenticity
check, or secret-removal mechanism.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from typing import Any, Iterable, Mapping


MAX_RECORDS = 100_000
MAX_RECORD_BYTES = 10 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_PAGE_RECORDS = 1_000
MAX_PAGE_BYTES = 16 * 1024 * 1024
MAX_MATERIALIZE_RECORDS = 1_000
MAX_MATERIALIZE_BYTES = 8 * 1024 * 1024


class CatalogSnapshotError(ValueError):
    """Raised when records or pagination limits cannot be safely bounded."""


def _canonical(record: Mapping[str, Any]) -> str:
    try:
        return json.dumps(
            dict(record), ensure_ascii=False, sort_keys=True,
            separators=(",", ":"), allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise CatalogSnapshotError("records must contain finite JSON-compatible values") from exc


def _validate_limit(name: str, value: int, maximum: int, *, minimum: int = 1) -> int:
    if type(value) is not int or value < minimum or value > maximum:
        raise CatalogSnapshotError(f"{name} must be an integer in the bounded range")
    return value


@dataclass(frozen=True)
class CatalogPage:
    """A bounded page read from one immutable-in-memory catalog snapshot."""

    records: tuple[dict[str, Any], ...]
    offset: int
    total: int
    snapshot_sha256: str

    @property
    def has_next(self) -> bool:
        return self.offset + len(self.records) < self.total


@dataclass(frozen=True)
class EvidenceCatalogSnapshot:
    """Canonical metadata records and their reproducible content digest.

    The canonical strings remain in memory. The digest is computed by feeding
    them to hashlib in order; no second, concatenated payload is materialized.
    """

    _canonical_records: tuple[str, ...]
    sha256: str

    @property
    def total(self) -> int:
        return len(self._canonical_records)

    @property
    def records(self) -> tuple[dict[str, Any], ...]:
        """Materialize all records only for small snapshots.

        Use :meth:`page` for normal access. Full materialization is capped to
        ``MAX_MATERIALIZE_RECORDS`` and ``MAX_MATERIALIZE_BYTES`` because fresh
        Python dictionaries can be substantially larger than their JSON text.
        """
        encoded_bytes = sum(len(value.encode("utf-8")) for value in self._canonical_records)
        if self.total > MAX_MATERIALIZE_RECORDS or encoded_bytes > MAX_MATERIALIZE_BYTES:
            raise CatalogSnapshotError("full materialization is limited; use page()")
        return tuple(json.loads(value) for value in self._canonical_records)

    def page(self, *, offset: int = 0, limit: int = 100) -> CatalogPage:
        """Read one bounded, stable page from the snapshot."""
        if type(offset) is not int or offset < 0 or offset > self.total:
            raise CatalogSnapshotError("offset must be a non-negative integer within the snapshot")
        _validate_limit("limit", limit, MAX_PAGE_RECORDS)
        selected = self._canonical_records[offset:offset + limit]
        selected_bytes = sum(len(value.encode("utf-8")) for value in selected)
        if selected_bytes > MAX_PAGE_BYTES:
            raise CatalogSnapshotError("page exceeds the total page byte limit")
        return CatalogPage(
            records=tuple(json.loads(value) for value in selected),
            offset=offset,
            total=self.total,
            snapshot_sha256=self.sha256,
        )


def create_snapshot(
    records: Iterable[Mapping[str, Any]],
    *,
    identity_fields: tuple[str, ...] = ("id",),
    max_records: int = MAX_RECORDS,
    max_record_bytes: int = MAX_RECORD_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
) -> EvidenceCatalogSnapshot:
    """Capture and canonically order bounded metadata records.

    ``identity_fields`` determine deterministic ordering and duplicate
    detection. Names must be unique; missing names are rejected. The input is
    caller-trusted and may contain secrets: this function performs no redaction,
    filtering, provenance, authenticity, or authorization check. Use a
    field-filtering projection before calling it when records may contain data
    that must not be retained.
    """
    _validate_limit("max_records", max_records, MAX_RECORDS)
    _validate_limit("max_record_bytes", max_record_bytes, MAX_RECORD_BYTES)
    _validate_limit("max_total_bytes", max_total_bytes, MAX_TOTAL_BYTES, minimum=2)
    if not isinstance(identity_fields, tuple) or not identity_fields or any(
        type(field) is not str or not field for field in identity_fields
    ) or len(set(identity_fields)) != len(identity_fields):
        raise CatalogSnapshotError("identity_fields must be a non-empty tuple of unique names")

    canonical: list[tuple[tuple[str, ...], str]] = []
    total_bytes = 2  # '[' and ']'; commas are charged as records are appended.
    try:
        iterator = iter(records)
    except TypeError as exc:
        raise CatalogSnapshotError("records must be an iterable of mappings") from exc
    for index in range(max_records + 1):
        try:
            record = next(iterator)
        except StopIteration:
            break
        if not isinstance(record, Mapping):
            raise CatalogSnapshotError("each record must be a mapping")
        encoded = _canonical(record)
        encoded_bytes = len(encoded.encode("utf-8"))
        if encoded_bytes > max_record_bytes:
            raise CatalogSnapshotError("record exceeds the per-record size limit")
        additional = encoded_bytes + (1 if canonical else 0)
        if total_bytes + additional > max_total_bytes:
            raise CatalogSnapshotError("records exceed the total byte limit")
        try:
            identity = tuple(_canonical({field: record[field]}) for field in identity_fields)
        except KeyError as exc:
            raise CatalogSnapshotError("every record must contain all identity fields") from exc
        canonical.append((identity, encoded))
        total_bytes += additional
    else:
        raise CatalogSnapshotError("records exceed max_records")

    identities = [identity for identity, _ in canonical]
    if len(set(identities)) != len(identities):
        raise CatalogSnapshotError("duplicate identity fields are not allowed")
    ordered = tuple(encoded for _, encoded in sorted(canonical, key=lambda item: (item[0], item[1])))

    digest = hashlib.sha256()
    digest.update(b"[")
    for index, encoded in enumerate(ordered):
        if index:
            digest.update(b",")
        digest.update(encoded.encode("utf-8"))
    digest.update(b"]")
    return EvidenceCatalogSnapshot(ordered, digest.hexdigest())
