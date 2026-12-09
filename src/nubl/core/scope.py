"""Fail-closed scope and capability checks for any future active adapter."""
from __future__ import annotations

import math
from datetime import datetime, timezone
from numbers import Real
from typing import Any

from .database import Database
from .hosts import normalize_host, normalize_scope_pattern
from .scope_errors import ScopeDenied

CATEGORIES = {"passive", "active-safe", "intrusive", "state-changing"}


def _utc(value: str) -> datetime:
    """Parse an explicitly timezone-aware ISO-8601 timestamp as UTC."""
    if not isinstance(value, str):
        raise ValueError("يجب أن يكون الوقت نصًا")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ValueError("يجب أن يتضمن الوقت منطقة زمنية")
    return parsed.astimezone(timezone.utc)


def _aware_utc(value: datetime | None) -> datetime:
    """Normalize caller-supplied time, rejecting naive datetimes."""
    if value is None:
        return datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("يجب أن يتضمن الوقت منطقة زمنية")
    return value.astimezone(timezone.utc)


def _valid_finite_real(value: Any) -> bool:
    return isinstance(value, Real) and not isinstance(value, bool) and math.isfinite(value)


def _validate_capability(cap: Any) -> None:
    """Validate the complete capability shape before evaluating authorization."""
    if not isinstance(cap, dict):
        raise ValueError("capability غير صالحة")

    required = {
        "status", "approved", "category", "starts_at", "expires_at",
        "allowed_actions", "allowed_hosts", "source_url", "max_rps", "max_concurrency",
    }
    if not required.issubset(cap):
        raise ValueError("capability ناقصة")
    approved = cap["approved"]
    if (cap["status"] != "active" or type(approved) not in (bool, int)
            or approved != 1):
        raise ValueError("حالة capability غير صالحة")
    if not isinstance(cap["category"], str) or cap["category"] not in CATEGORIES:
        raise ValueError("فئة التنفيذ غير معروفة")
    if not isinstance(cap["allowed_actions"], list) or not cap["allowed_actions"]:
        raise ValueError("قائمة العمليات غير صالحة")
    if any(not isinstance(action, str) or not action for action in cap["allowed_actions"]):
        raise ValueError("قائمة العمليات غير صالحة")
    if not isinstance(cap["allowed_hosts"], list) or not cap["allowed_hosts"]:
        raise ValueError("قائمة الأصول غير صالحة")
    if any(not isinstance(pattern, str) or not pattern for pattern in cap["allowed_hosts"]):
        raise ValueError("قائمة الأصول غير صالحة")
    excluded_hosts = cap.get("excluded_hosts", [])
    if not isinstance(excluded_hosts, list):
        raise ValueError("قائمة استثناءات الأصول غير صالحة")
    if any(not isinstance(pattern, str) or not pattern for pattern in excluded_hosts):
        raise ValueError("قائمة استثناءات الأصول غير صالحة")
    # Validate every pattern before matching; a matching early allow entry
    # must not hide malformed later entries through any() short-circuiting.
    for pattern in (*cap["allowed_hosts"], *excluded_hosts):
        normalize_scope_pattern(pattern)
    if not isinstance(cap["source_url"], str) or not cap["source_url"].startswith(("https://", "http://")):
        raise ValueError("مصدر الإذن غير صالح")
    if not _valid_finite_real(cap["max_rps"]) or cap["max_rps"] <= 0:
        raise ValueError("معدل التنفيذ غير صالح")
    if (not isinstance(cap["max_concurrency"], int) or isinstance(cap["max_concurrency"], bool)
            or cap["max_concurrency"] < 1):
        raise ValueError("حدود التنفيذ غير صالحة")

    starts = _utc(cap["starts_at"])
    expires = _utc(cap["expires_at"])
    if starts >= expires:
        raise ValueError("الفترة الزمنية غير صالحة")


def host_matches(pattern: str, host: str) -> bool:
    pattern = normalize_scope_pattern(pattern)
    host = normalize_host(host)
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


class ScopeEnforcer:
    def __init__(self, database: Database):
        self.database = database

    def require(self, capability_id: str, target: str, action: str, *, now: datetime | None = None) -> dict:
        try:
            cap = self.database.get_capability(capability_id)
        except Exception as exc:
            raise ScopeDenied("تعذر التحقق من التصريح") from exc
        if not cap:
            raise ScopeDenied("التصريح غير موجود")
        try:
            _validate_capability(cap)
            if cap["category"] in {"intrusive", "state-changing"}:
                raise ScopeDenied("هذه الفئة معطلة في إصدار الأساس")
            current = _aware_utc(now)
            if current < _utc(cap["starts_at"]) or current >= _utc(cap["expires_at"]):
                raise ScopeDenied("التصريح غير ساري في هذا الوقت")
            if not isinstance(action, str) or action not in cap["allowed_actions"]:
                raise ScopeDenied("العملية غير مدرجة في التصريح")
            host = normalize_host(target)
            try:
                # Exclusions are evaluated first: a deny always wins, even
                # when a broader wildcard in allowed_hosts also matches.
                if any(host_matches(pattern, host) for pattern in cap.get("excluded_hosts", [])):
                    raise ScopeDenied("الهدف مستثنى صراحة من النطاق")
                in_scope = any(host_matches(pattern, host) for pattern in cap["allowed_hosts"])
            except ScopeDenied:
                raise
            except (TypeError, ValueError):
                raise ScopeDenied("نمط الأصول في التصريح غير صالح")
            if not in_scope:
                raise ScopeDenied("الهدف خارج النطاق المصرح به")
            return cap
        except ScopeDenied:
            raise
        except (TypeError, ValueError, OverflowError, ArithmeticError) as exc:
            raise ScopeDenied("التصريح غير صالح") from exc
