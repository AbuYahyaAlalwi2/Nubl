"""Read-only, privacy-preserving view model for persisted running records.

This module deliberately does not infer liveness, change a run, or coordinate with
other application processes.  A ``running`` row is only a persisted observation.
"""
from __future__ import annotations

import math
import sqlite3
from dataclasses import dataclass
from typing import Any

MAX_PAGE_SIZE = 50
MAX_TOTAL = 10_000
MAX_TEXT = 160


@dataclass(frozen=True)
class RunningRun:
    """Safe display fields; target, capability and detail are intentionally omitted."""

    run_id: str
    name: str
    started_at: str


@dataclass(frozen=True)
class RunningRunsPage:
    items: tuple[RunningRun, ...]
    total: int
    page: int
    page_size: int
    error: str | None = None
    total_truncated: bool = False

    @property
    def has_more(self) -> bool:
        """Whether more than the bounded total can exist and is not browsable."""
        return self.total_truncated

    @property
    def page_count(self) -> int:
        return max(1, math.ceil(self.total / self.page_size))


def _safe_text(value: Any, *, fallback: str = "غير معروف") -> str:
    """Bound text and remove controls so persisted values cannot become UI markup."""
    if not isinstance(value, str):
        return fallback
    cleaned = "".join(char if char.isprintable() else " " for char in value).strip()
    return cleaned[:MAX_TEXT] or fallback


def read_running_runs(database: Any, *, page: int = 1, page_size: int = 25) -> RunningRunsPage:
    """Read one bounded live page without mutating SQLite.

    ``total`` is capped at ``MAX_TOTAL`` so a pathological/very large legacy table
    cannot cause unbounded pagination; ``total_truncated`` records that the bounded
    count found at least one additional row. SQLite/schema/data failures become a
    generic UI-safe error marker; the caller can keep the rest of the application usable.
    """
    if isinstance(page, bool) or not isinstance(page, int) or page < 1:
        raise ValueError("page must be a positive integer")
    if isinstance(page_size, bool) or not isinstance(page_size, int) or not 1 <= page_size <= MAX_PAGE_SIZE:
        raise ValueError(f"page_size must be between 1 and {MAX_PAGE_SIZE}")
    max_page = max(1, math.ceil(MAX_TOTAL / page_size))
    if page > max_page:
        raise ValueError(f"page must be between 1 and {max_page} for the bounded running-runs view")
    try:
        with database._lock:
            conn = database._conn
            # Count only up to the display ceiling; COUNT(*) on the bounded
            # subquery remains useful for old databases without extra indexes.
            counted_total = int(conn.execute(
                "SELECT COUNT(*) FROM (SELECT 1 FROM runs WHERE status=? LIMIT ?)",
                ("running", MAX_TOTAL + 1),
            ).fetchone()[0])
            total_truncated = counted_total > MAX_TOTAL
            total = min(counted_total, MAX_TOTAL)
            offset = (page - 1) * page_size
            rows = conn.execute(
                "SELECT id, name, started_at FROM runs "
                "WHERE status=? ORDER BY started_at DESC, id DESC LIMIT ? OFFSET ?",
                ("running", page_size, offset),
            ).fetchall()
        items = tuple(
            RunningRun(
                _safe_text(row["id"]),
                _safe_text(row["name"]),
                _safe_text(row["started_at"]),
            )
            for row in rows
        )
        return RunningRunsPage(items, total, page, page_size, total_truncated=total_truncated)
    except (sqlite3.DatabaseError, TypeError, ValueError, KeyError, IndexError):
        return RunningRunsPage((), 0, page, page_size, "تعذر قراءة سجل التشغيل المحلي")
