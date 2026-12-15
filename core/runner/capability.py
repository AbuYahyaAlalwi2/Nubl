import hashlib
import hmac
import inspect
import ipaddress
import json
import re
import threading
import uuid
from collections import defaultdict, deque
from collections.abc import Callable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from functools import wraps
from typing import Any
from urllib.parse import urlsplit

_RATE_LIMIT_RE = re.compile(r"^([1-5])\s+req/s$")
_DNS_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_POLICY_HASH_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
_SIGNATURE_RE = re.compile(r"^hmac-sha256:[a-f0-9]{64}$")
_MIN_KEY_BYTES = 32


class TechniqueClass(str, Enum):
    PASSIVE = "passive"
    ACTIVE_SAFE = "active-safe"
    TIER3 = "tier3"
    STATE_CHANGING = "state-changing"


class CapabilityRefused(PermissionError):
    def __init__(self, reason: str, capability_id: str = ""):
        self.reason = reason
        self.capability_id = capability_id
        super().__init__(reason)


@dataclass(frozen=True)
class Capability:
    id: str
    program_id: str
    asset_pattern: str
    technique_class: TechniqueClass
    rate_limit: str
    issued_at: str
    expires_at: str
    issued_by: str
    policy_snapshot_hash: str
    signature: str

    def payload(self) -> dict[str, str]:
        return {
            "id": self.id,
            "program_id": self.program_id,
            "asset_pattern": self.asset_pattern,
            "technique_class": self.technique_class.value,
            "rate_limit": self.rate_limit,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "issued_by": self.issued_by,
            "policy_snapshot_hash": self.policy_snapshot_hash,
        }

    def as_dict(self) -> dict[str, str]:
        return {**self.payload(), "signature": self.signature}


def issue_capability(
    *,
    program_id: str,
    asset_pattern: str,
    technique_class: TechniqueClass | str,
    rate_limit: str,
    issued_by: str,
    policy_snapshot_hash: str,
    signing_key: bytes,
    expires_at: datetime,
    issued_at: datetime | None = None,
    capability_id: str | None = None,
) -> Capability:
    _validate_key(signing_key)
    created = _utc_datetime(issued_at or datetime.now(UTC))
    expiry = _utc_datetime(expires_at)
    try:
        technique = TechniqueClass(technique_class)
    except (TypeError, ValueError) as error:
        raise ValueError("فئة التقنية غير معروفة.") from error
    capability = Capability(
        id=str(uuid.UUID(capability_id)) if capability_id else str(uuid.uuid4()),
        program_id=_required_text(program_id, "معرّف البرنامج"),
        asset_pattern=_normalize_pattern(asset_pattern),
        technique_class=technique,
        rate_limit=_validate_rate_limit(rate_limit),
        issued_at=_format_utc(created),
        expires_at=_format_utc(expiry),
        issued_by=_required_text(issued_by, "جهة إصدار التصريح"),
        policy_snapshot_hash=_validate_policy_hash(policy_snapshot_hash),
        signature="",
    )
    if expiry <= created:
        raise ValueError("وقت انتهاء التصريح يجب أن يأتي بعد وقت إصداره.")
    signature = _sign(capability.payload(), signing_key)
    return replace(capability, signature=signature)


def verify_signature(capability: Capability, signing_key: bytes) -> bool:
    _validate_key(signing_key)
    _validate_capability_shape(capability)
    if not _SIGNATURE_RE.fullmatch(capability.signature):
        return False
    expected = _sign(capability.payload(), signing_key)
    return hmac.compare_digest(capability.signature, expected)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-capability request limiter."""

    def __init__(self, window: timedelta = timedelta(seconds=1)):
        if window.total_seconds() <= 0:
            raise ValueError("نافذة تحديد المعدل يجب أن تكون موجبة.")
        self.window = window
        self._events: dict[str, deque[datetime]] = defaultdict(deque)
        self._lock = threading.Lock()

    def consume(self, capability: Capability, now: datetime) -> None:
        limit = _rate_limit_count(capability.rate_limit)
        timestamp = _utc_datetime(now)
        cutoff = timestamp - self.window
        with self._lock:
            if len(self._events) > 128:
                for key, queued in list(self._events.items()):
                    while queued and queued[0] <= cutoff:
                        queued.popleft()
                    if not queued:
                        self._events.pop(key, None)
            events = self._events[capability.id]
            while events and events[0] <= cutoff:
                events.popleft()
            if len(events) >= limit:
                raise CapabilityRefused("rate_limit_exceeded", capability.id)
            events.append(timestamp)


def authorize_capability(
    capability: Capability,
    signing_key: bytes,
    asset: str,
    technique: TechniqueClass | str,
    rate_limiter: SlidingWindowRateLimiter | None = None,
    now: datetime | None = None,
) -> None:
    """يتحقق من التوقيع والنطاق والفئة والعمر، ثم يستهلك محدّد المعدل إن مُرِّر.

    ``rate_limiter`` اختياري: مرّر ``None`` للعمليات المصرّح بها التي لا تُجري
    أي طلب شبكي إلى الهدف (مثل استعلام DNS محلي) حتى لا تستهلك حصة معدل الهدف.
    """
    current_time = _utc_datetime(now or datetime.now(UTC))
    _validate_key(signing_key)
    capability_id = getattr(capability, "id", "")
    try:
        signature_valid = verify_signature(capability, signing_key)
    except (AttributeError, TypeError, ValueError) as error:
        raise CapabilityRefused("invalid_capability", capability_id) from error
    if not signature_valid:
        raise CapabilityRefused("invalid_signature", capability.id)

    issued = _parse_utc(capability.issued_at)
    expires = _parse_utc(capability.expires_at)
    if issued > current_time:
        raise CapabilityRefused("not_yet_valid", capability.id)
    if expires <= current_time:
        raise CapabilityRefused("expired", capability.id)

    try:
        requested_technique = TechniqueClass(technique)
    except (TypeError, ValueError) as error:
        raise CapabilityRefused("unknown_technique", capability.id) from error
    if requested_technique is not capability.technique_class:
        raise CapabilityRefused("wrong_technique_class", capability.id)
    if not _asset_matches(capability.asset_pattern, asset):
        raise CapabilityRefused("asset_out_of_scope", capability.id)
    if rate_limiter is not None:
        rate_limiter.consume(capability, current_time)


def require_capability(
    *,
    capability_provider: Callable[[], Capability],
    signing_key_provider: Callable[[], bytes],
    technique: TechniqueClass | str,
    rate_limiter: SlidingWindowRateLimiter,
    asset_parameter: str = "asset",
) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
    """Guard a function before it can perform its bounded operation."""

    def decorate(function: Callable[..., Any]) -> Callable[..., Any]:
        signature = inspect.signature(function)

        def check(args: tuple[Any, ...], kwargs: dict[str, Any]) -> None:
            bound = signature.bind(*args, **kwargs)
            if asset_parameter not in bound.arguments:
                raise TypeError("الدالة المحمية يجب أن تتضمن وسيط الأصل المحدد.")
            authorize_capability(
                capability_provider(),
                signing_key_provider(),
                bound.arguments[asset_parameter],
                technique,
                rate_limiter,
            )

        if inspect.iscoroutinefunction(function):

            @wraps(function)
            async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
                check(args, kwargs)
                return await function(*args, **kwargs)

            return async_wrapper

        @wraps(function)
        def sync_wrapper(*args: Any, **kwargs: Any) -> Any:
            check(args, kwargs)
            return function(*args, **kwargs)

        return sync_wrapper

    return decorate


def _sign(payload: dict[str, str], signing_key: bytes) -> str:
    canonical = json.dumps(
        payload,
        ensure_ascii=True,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    digest = hmac.new(signing_key, canonical, hashlib.sha256).hexdigest()
    return "hmac-sha256:" + digest


def _asset_matches(pattern: str, asset: str) -> bool:
    host = _normalize_host(asset)
    if pattern.startswith("*."):
        suffix = pattern[2:]
        return host != suffix and host.endswith("." + suffix)
    return host == pattern


def _normalize_pattern(pattern: str) -> str:
    if not isinstance(pattern, str) or not pattern.strip():
        raise ValueError("نمط الأصل غير صالح.")
    value = pattern.strip().lower().rstrip(".")
    if value.startswith("*."):
        suffix = value[2:]
        if "*" in suffix:
            raise ValueError("يسمح بعلامة wildcard واحدة في بداية النمط فقط.")
        _validate_host(suffix)
        return "*." + suffix
    if "*" in value:
        raise ValueError("نمط wildcard غير صالح.")
    return _validate_host(value)


def _normalize_host(asset: str) -> str:
    if not isinstance(asset, str) or not asset.strip():
        raise CapabilityRefused("invalid_asset")
    value = asset.strip()
    try:
        if "://" in value:
            parsed = urlsplit(value)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
                raise CapabilityRefused("invalid_asset")
            if parsed.username is not None or parsed.password is not None:
                raise CapabilityRefused("invalid_asset")
            host = parsed.hostname
        else:
            parsed = urlsplit("//" + value)
            if (
                not parsed.netloc
                or parsed.username is not None
                or parsed.password is not None
            ):
                raise CapabilityRefused("invalid_asset")
            host = parsed.hostname
    except ValueError as error:
        if isinstance(error, CapabilityRefused):
            raise
        raise CapabilityRefused("invalid_asset") from error
    if not host:
        raise CapabilityRefused("invalid_asset")
    try:
        return _validate_host(host)
    except ValueError as error:
        raise CapabilityRefused("invalid_asset") from error


def _validate_host(host: str) -> str:
    value = host.strip().lower().rstrip(".")
    if not value or len(value) > 253:
        raise ValueError("اسم المضيف غير صالح.")
    try:
        return ipaddress.ip_address(value).compressed
    except ValueError:
        labels = value.split(".")
        if any(not _DNS_LABEL_RE.fullmatch(label) for label in labels):
            raise ValueError("اسم المضيف غير صالح.")
        return value


def _validate_capability_shape(capability: Capability) -> None:
    if not isinstance(capability, Capability):
        raise TypeError("صيغة capability غير صالحة.")
    try:
        uuid.UUID(capability.id)
    except (TypeError, ValueError, AttributeError) as error:
        raise ValueError("معرّف capability غير صالح.") from error
    _required_text(capability.program_id, "معرّف البرنامج")
    if _normalize_pattern(capability.asset_pattern) != capability.asset_pattern:
        raise ValueError("نمط الأصل غير موحّد.")
    TechniqueClass(capability.technique_class)
    _validate_rate_limit(capability.rate_limit)
    _parse_utc(capability.issued_at)
    _parse_utc(capability.expires_at)
    _required_text(capability.issued_by, "جهة إصدار التصريح")
    _validate_policy_hash(capability.policy_snapshot_hash)


def _validate_rate_limit(value: str) -> str:
    if not isinstance(value, str) or not _RATE_LIMIT_RE.fullmatch(value):
        raise ValueError("حد المعدل يجب أن يكون من 1 إلى 5 طلبات في الثانية.")
    return value


def _rate_limit_count(value: str) -> int:
    match = _RATE_LIMIT_RE.fullmatch(value)
    if not match:
        raise CapabilityRefused("invalid_rate_limit")
    return int(match.group(1))


def _validate_policy_hash(value: str) -> str:
    if not isinstance(value, str) or not _POLICY_HASH_RE.fullmatch(value):
        raise ValueError("بصمة السياسة يجب أن تكون بصيغة sha256.")
    return value


def _required_text(value: str, label: str) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError(f"{label} غير صالح.")
    return value.strip()


def _validate_key(signing_key: bytes) -> None:
    if not isinstance(signing_key, bytes) or len(signing_key) < _MIN_KEY_BYTES:
        raise ValueError("مفتاح HMAC يجب أن يكون 32 بايت على الأقل.")


def _utc_datetime(value: datetime) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise ValueError("يجب استخدام توقيت UTC واعٍ بالمنطقة الزمنية.")
    result = value.astimezone(UTC)
    if value.utcoffset() != timedelta(0):
        raise ValueError("يجب أن تكون التواريخ بتوقيت UTC.")
    return result


def _parse_utc(value: str) -> datetime:
    if not isinstance(value, str):
        raise TypeError("صيغة الوقت غير صالحة.")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as error:
        raise ValueError("صيغة الوقت غير صالحة.") from error
    return _utc_datetime(parsed)


def _format_utc(value: datetime) -> str:
    return value.isoformat(timespec="seconds").replace("+00:00", "Z")
