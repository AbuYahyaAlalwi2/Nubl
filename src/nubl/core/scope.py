"""Fail-closed scope and capability checks for any future active adapter."""
from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .database import Database

CATEGORIES = {"passive", "active-safe", "intrusive", "state-changing"}


class ScopeDenied(PermissionError):
    """Raised whenever an operation cannot be proven authorized."""


def _utc(value: str) -> datetime:
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("يجب أن يتضمن الوقت منطقة زمنية")
    return parsed.astimezone(timezone.utc)


def normalize_host(target: str) -> str:
    raw = target.strip()
    parsed = urlsplit(raw if "://" in raw else "//" + raw)
    if parsed.username or parsed.password:
        raise ScopeDenied("لا تقبل بيانات اعتماد مضمنة في الهدف")
    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or not re.fullmatch(r"[a-z0-9.-]+", host):
        raise ScopeDenied("اسم مضيف غير صالح")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopeDenied("عناوين IP المباشرة غير مدعومة في إصدار الأساس")
    if len(host) > 253 or any(not label or len(label) > 63 for label in host.split(".")):
        raise ScopeDenied("اسم مضيف غير صالح")
    return host


def host_matches(pattern: str, host: str) -> bool:
    pattern = pattern.strip().lower().rstrip(".")
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


class ScopeEnforcer:
    def __init__(self, database: Database):
        self.database = database

    def require(self, capability_id: str, target: str, action: str, *, now: datetime | None = None) -> dict:
        cap = self.database.get_capability(capability_id)
        if not cap:
            raise ScopeDenied("التصريح غير موجود")
        if cap["status"] != "active":
            raise ScopeDenied("التصريح ملغى")
        if not cap["approved"]:
            raise ScopeDenied("التصريح يحتاج موافقة بشرية صريحة")
        if cap["category"] not in CATEGORIES:
            raise ScopeDenied("فئة التنفيذ غير معروفة")
        if cap["category"] in {"intrusive", "state-changing"}:
            raise ScopeDenied("هذه الفئة معطلة في إصدار الأساس")
        current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
        if current < _utc(cap["starts_at"]) or current >= _utc(cap["expires_at"]):
            raise ScopeDenied("التصريح غير ساري في هذا الوقت")
        if action not in cap["allowed_actions"]:
            raise ScopeDenied("العملية غير مدرجة في التصريح")
        host = normalize_host(target)
        if not any(host_matches(pattern, host) for pattern in cap["allowed_hosts"]):
            raise ScopeDenied("الهدف خارج النطاق المصرح به")
        if not cap["source_url"].startswith(("https://", "http://")):
            raise ScopeDenied("مصدر الإذن غير صالح")
        if cap["max_rps"] <= 0 or cap["max_concurrency"] < 1:
            raise ScopeDenied("حدود التنفيذ غير صالحة")
        return cap
