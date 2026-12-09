"""Database-backed authorization decisions for active research.

This module only decides.  It never starts jobs, performs HTTP, resolves DNS,
or mutates authorization data.  Every decision is made from one SQLite
transaction snapshot containing the capability and all assets for its program.
The snapshot is not a lease: persisted authorization may change after the
decision, including while the caller is executing.  The caller is an internal
trusted caller; this service does not enforce RPS or concurrency, perform
revocation of running work, or connect to any port.
It is not wired into the job executor and cannot be nested inside an existing
Database transaction. SQLite INTEGER does not retain a distinction between
boolean and integer values after storage.
"""
from __future__ import annotations

import json
import math
from dataclasses import dataclass
from datetime import datetime
from numbers import Real
from typing import Any
from urllib.parse import urlsplit

from .database import Database
from .scope import CATEGORIES, _aware_utc, _validate_capability, _utc, host_matches
from .scope_errors import ScopeDenied
from .hosts import normalize_host, normalize_scope_pattern


ENABLED_TECHNICAL_CATEGORIES = frozenset({"passive", "active-safe"})


@dataclass(frozen=True)
class AuthorizationDecision:
    """A stable, side-effect-free authorization result."""

    allowed: bool
    reason: str
    capability_id: str
    program_id: int | None = None
    target_host: str | None = None
    technical_category: str | None = None


class AuthorizationService:
    """Decide whether an operation is currently authorized from persisted data."""

    def __init__(self, database: Database):
        self.database = database

    @staticmethod
    def _decision(base: dict[str, Any], **updates: Any) -> AuthorizationDecision:
        values = dict(base)
        values.update(updates)
        return AuthorizationDecision(**values)

    @staticmethod
    def _decode_capability(row: Any) -> dict[str, Any]:
        """Decode one raw row without trusting SQLite's JSON text."""
        capability = dict(row)
        for column, field in (
            ("allowed_hosts_json", "allowed_hosts"),
            ("excluded_hosts_json", "excluded_hosts"),
            ("allowed_actions_json", "allowed_actions"),
        ):
            capability[field] = json.loads(capability.pop(column))
        return capability

    @staticmethod
    def _validate_persisted_capability(capability: dict[str, Any], capability_id: str) -> None:
        # scope.py is the shared complete capability validator.  Tighten its
        # legacy SQLite-compatible approval check here: bool True is not int 1.
        _validate_capability(capability)
        if capability.get("id") != capability_id:
            raise ValueError("معرّف التصريح غير متسق")
        program_id = capability.get("program_id")
        if type(program_id) is not int or program_id < 1:
            raise ValueError("البرنامج المرتبط بالتصريح غير صالح")
        if type(capability.get("approved")) is not int or capability["approved"] != 1:
            raise ValueError("حالة اعتماد التصريح غير صالحة")
        source = capability.get("source_url")
        parsed = urlsplit(source) if isinstance(source, str) else None
        if (
            parsed is None
            or parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("مصدر التصريح غير صالح")
        if not isinstance(capability.get("allowed_actions"), list) or any(
            type(action) is not str or not action.strip()
            for action in capability["allowed_actions"]
        ):
            raise ValueError("قائمة العمليات غير صالحة")
        # Validate every pattern, not only the one that might match.
        for pattern in (*capability["allowed_hosts"], *capability.get("excluded_hosts", [])):
            normalize_scope_pattern(pattern)
        max_rps = capability.get("max_rps")
        if not isinstance(max_rps, Real) or isinstance(max_rps, bool) or not math.isfinite(max_rps) or max_rps <= 0:
            raise ValueError("معدل التنفيذ غير صالح")
        max_concurrency = capability.get("max_concurrency")
        if type(max_concurrency) is not int or max_concurrency < 1:
            raise ValueError("حدود التنفيذ غير صالحة")

    @staticmethod
    def _validate_assets(rows: list[Any], program_id: int) -> list[dict[str, Any]]:
        """Validate every related asset, including rows after a valid match."""
        if not isinstance(rows, list):
            raise ValueError("سجل الأصول غير صالح")
        assets: list[dict[str, Any]] = []
        for row in rows:
            asset = dict(row)
            if type(asset.get("program_id")) is not int or asset["program_id"] != program_id:
                raise ValueError("سجل أصل غير صالح")
            if asset.get("scope_status") not in {"in_scope", "out_of_scope", "needs_review"}:
                raise ValueError("سجل أصل غير صالح")
            if not isinstance(asset.get("host"), str):
                raise ValueError("سجل أصل غير صالح")
            normalize_scope_pattern(asset["host"])
            assets.append(asset)
        return assets

    def decide(
        self,
        capability_id: str,
        target: str,
        action: str,
        technical_category: str,
        *,
        now: datetime | None = None,
    ) -> AuthorizationDecision:
        """Return allow/deny from one consistent capability/assets snapshot.

        This is a point-in-time decision only.  It does not prevent later
        changes, including changes during execution, and does not rate-limit,
        revoke running work, or perform network connections.
        """
        base = dict(
            allowed=False,
            reason="تعذر إثبات التفويض",
            capability_id=capability_id if isinstance(capability_id, str) else "",
            technical_category=technical_category if isinstance(technical_category, str) else None,
        )
        try:
            if not isinstance(capability_id, str) or not capability_id.strip():
                return self._decision(base, reason="معرّف التصريح غير صالح")
            if type(action) is not str or not action.strip():
                return self._decision(base, reason="العملية غير صالحة")
            if type(technical_category) is not str or not technical_category.strip():
                return self._decision(base, reason="الفئة التقنية غير صالحة")
            if technical_category not in ENABLED_TECHNICAL_CATEGORIES or technical_category not in CATEGORIES:
                return self._decision(base, reason="الفئة التقنية غير مفعلة")
            current = _aware_utc(now)
            host = normalize_host(target)

            # Database.transaction uses the Database RLock and BEGIN IMMEDIATE;
            # both reads therefore share one snapshot and cannot interleave with
            # a writer on this Database connection.
            with self.database.transaction() as conn:
                row = conn.execute("SELECT * FROM capabilities WHERE id=?", (capability_id,)).fetchone()
                if row is None:
                    return self._decision(base, reason="التصريح غير موجود", target_host=host)
                capability = self._decode_capability(row)
                self._validate_persisted_capability(capability, capability_id)
                program_id = capability["program_id"]
                result_base = dict(base, program_id=program_id)
                if capability["status"] != "active":
                    return self._decision(result_base, reason="التصريح غير معتمد أو ملغى", target_host=host)
                if capability["category"] != technical_category:
                    return self._decision(result_base, reason="الفئة التقنية لا تطابق التصريح", target_host=host)
                if action not in capability["allowed_actions"]:
                    return self._decision(result_base, reason="العملية غير مدرجة في التصريح", target_host=host)
                if current < _utc(capability["starts_at"]) or current >= _utc(capability["expires_at"]):
                    return self._decision(result_base, reason="التصريح غير ساري في هذا الوقت", target_host=host)
                assets_rows = conn.execute(
                    "SELECT * FROM assets WHERE program_id=? ORDER BY host COLLATE NOCASE, id",
                    (program_id,),
                ).fetchall()
                assets = self._validate_assets(assets_rows, program_id)

            excluded = capability["excluded_hosts"]
            if any(host_matches(pattern, host) for pattern in excluded):
                return self._decision(result_base, target_host=host, reason="الهدف مستثنى صراحة من التصريح")
            if not any(host_matches(pattern, host) for pattern in capability["allowed_hosts"]):
                return self._decision(result_base, target_host=host, reason="الهدف لا يطابق أصول التصريح")
            if not any(
                asset["scope_status"] == "in_scope" and host_matches(asset["host"], host)
                for asset in assets
            ):
                return self._decision(result_base, target_host=host, reason="الهدف ليس أصلاً in_scope مسجلاً")
            return AuthorizationDecision(
                allowed=True,
                reason="مصرح",
                capability_id=capability_id,
                program_id=program_id,
                target_host=host,
                technical_category=technical_category,
            )
        except (ScopeDenied, TypeError, ValueError, KeyError, OverflowError, ArithmeticError, json.JSONDecodeError):
            return self._decision(base, reason="بيانات التفويض غير صالحة")
        except Exception:
            return self._decision(base, reason="تعذر التحقق من التفويض")

    def require(self, capability_id: str, target: str, action: str, technical_category: str, *, now: datetime | None = None) -> AuthorizationDecision:
        decision = self.decide(capability_id, target, action, technical_category, now=now)
        if not decision.allowed:
            raise ScopeDenied(decision.reason)
        return decision
