"""طبقة Tier3 والعمليات المغيّرة للحالة.

كل عملية تُصرّح بمستوى أثرها وما سيتغيّر ووسيلة التراجع. العمليات المدمّرة مرفوضة،
والعمليات المغيّرة للحالة تتطلب: تصريحاً موقّعاً بفئة ``state-changing``، وخطة
معتمدة من بوابة الموافقات، وموافقة بشرية مستقلة، ووسيلة تراجع صريحة.
"""

import json
import os
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlsplit

from core.runner.capability import (
    SlidingWindowRateLimiter,
    TechniqueClass,
    authorize_capability,
)

MAX_RESPONSE_BYTES = 64 * 1024
SOCKET_TIMEOUT_SECONDS = 10
ALLOWLIST_ENV = "NUBL_STATE_CHANGE_ALLOWLIST"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class StateChangeRefused(PermissionError):
    def __init__(self, reason="state_change_refused"):
        self.reason = reason
        super().__init__(reason)


@dataclass(frozen=True)
class StateOperation:
    name: str
    description: str
    technique_class: TechniqueClass
    impact: str  # read_only | state_changing
    destructive: bool = False
    requires_rollback: bool = False
    expected_requests: int = 1

    def preview(self, asset, arguments=None):
        raise NotImplementedError

    def execute(self, asset, arguments=None):
        raise NotImplementedError

    def rollback(self, asset, arguments=None, result=None):
        return None

    @property
    def has_rollback(self):
        return type(self).rollback is not StateOperation.rollback


def _normalize_host(asset):
    if not isinstance(asset, str) or not asset.strip():
        raise StateChangeRefused("invalid_target")
    parsed = urlsplit(asset if "://" in asset else "//" + asset)
    host = parsed.hostname
    if not host or "*" in host:
        raise StateChangeRefused("invalid_target")
    return host.lower().rstrip(".")


def _connect(host, port, *, allow_loopback=False):
    from page_reader import resolve_public_addresses

    if host in LOOPBACK_HOSTS:
        if not allow_loopback:
            raise StateChangeRefused("loopback_not_allowed")
        addresses = [
            (socket.AF_INET, socket.SOCK_STREAM, 0, "", (host, port))
        ]
    else:
        addresses = resolve_public_addresses(host, port)
    last_error = None
    for family, socktype, protocol, _canonname, sockaddr in addresses:
        connection = socket.socket(family, socktype, protocol)
        connection.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            connection.connect(sockaddr)
            return connection
        except OSError as error:
            last_error = error
            connection.close()
    raise StateChangeRefused("connect_failed: {}".format(last_error))


def _host_allowed(host):
    if host in LOOPBACK_HOSTS:
        return True
    allowlist = {
        item.strip().lower()
        for item in os.environ.get(ALLOWLIST_ENV, "").split(",")
        if item.strip()
    }
    return host in allowlist


def _result(operation, host, requests_made, observations, findings, rollback=None):
    return {
        "check": operation,
        "asset": host,
        "technique_class": "tier3"
        if operation == "probe_http_options"
        else "state-changing",
        "requests_made": requests_made,
        "network_requests_made": requests_made,
        "observations": observations,
        "findings": findings,
        "rollback": rollback,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


class ProbeHttpOptions(StateOperation):
    """فحص Tier3 للقراءة فقط: طلب OPTIONS واحد لرصد الطرق المعلنة."""

    def __init__(self):
        super().__init__(
            name="probe_http_options",
            description="طلب OPTIONS واحد غير مغيّر للحالة لرصد الطرق المعلنة.",
            technique_class=TechniqueClass.TIER3,
            impact="read_only",
            destructive=False,
            requires_rollback=False,
            expected_requests=1,
        )

    def preview(self, asset, arguments=None):
        host = _normalize_host(asset)
        return {
            "operation": self.name,
            "impact": self.impact,
            "destructive": self.destructive,
            "changes": [],
            "target": "https://{}/".format(host),
            "expected_requests": 1,
            "rollback": "",
        }

    def execute(self, asset, arguments=None):
        host = _normalize_host(asset)
        connection = _connect(host, 443)
        try:
            request = (
                "OPTIONS / HTTP/1.1\r\n"
                "Host: {}\r\n"
                "User-Agent: Nubl-Tier3/1.0\r\n"
                "Connection: close\r\n\r\n"
            ).format(host).encode("ascii", "ignore")
            connection.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < MAX_RESPONSE_BYTES:
                block = connection.recv(4096)
                if not block:
                    break
                data += block
        finally:
            connection.close()
        head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
        lines = head.split("\r\n") if head else []
        allow = ""
        for line in lines[1:]:
            name, _, value = line.partition(":")
            if name.strip().lower() == "allow":
                allow = value.strip()[:512]
        observations = {
            "status_line": (lines[0] if lines else "")[:200],
            "allow": allow,
        }
        return _result(self.name, host, 1, observations, [])


class ReversibleMarker(StateOperation):
    """عملية مغيّرة للحالة قابلة للتراجع بالكامل: إنشاء علامة ثم حذفها.

    مسموحة فقط على مضيف حلقي (127.0.0.1) أو مضيف مُدرَج صراحةً في متغيّر البيئة
    ``NUBL_STATE_CHANGE_ALLOWLIST``. أي هدف آخر يُرفض.
    """

    def __init__(self):
        super().__init__(
            name="reversible_marker",
            description=(
                "إنشاء علامة قابلة للحذف على هدف محلي/مُدرَج صراحةً، مع تراجع إلزامي."
            ),
            technique_class=TechniqueClass.STATE_CHANGING,
            impact="state_changing",
            destructive=False,
            requires_rollback=True,
            expected_requests=2,
        )

    def _target(self, asset, arguments):
        host = _normalize_host(asset)
        if not _host_allowed(host):
            raise StateChangeRefused("target_not_allowlisted")
        arguments = arguments or {}
        port = arguments.get("port", 8000)
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise StateChangeRefused("invalid_port")
        path = arguments.get("path", "/nubl-marker")
        if not isinstance(path, str) or not path.startswith("/") or ".." in path:
            raise StateChangeRefused("invalid_path")
        return host, port, path

    def preview(self, asset, arguments=None):
        host, port, path = self._target(asset, arguments)
        return {
            "operation": self.name,
            "impact": self.impact,
            "destructive": self.destructive,
            "changes": ["إنشاء مورد مؤقت على {}".format(path)],
            "target": "http://{}:{}{}".format(host, port, path),
            "data_written": ["علامة تعريف مؤقتة (معرّف عشوائي فقط)"],
            "expected_requests": 2,
            "rollback": "حذف المورد المؤقت بنفس المسار (طلب DELETE واحد)",
        }

    def _request(self, host, port, method, path, body=None):
        connection = _connect(host, port, allow_loopback=True)
        try:
            headers = [
                "{} {} HTTP/1.1".format(method, path),
                "Host: {}:{}".format(host, port),
                "User-Agent: Nubl-Tier3/1.0",
                "Connection: close",
            ]
            payload = b""
            if body is not None:
                payload = json.dumps(body).encode("utf-8")
                headers.append("Content-Type: application/json")
                headers.append("Content-Length: {}".format(len(payload)))
            connection.sendall(("\r\n".join(headers) + "\r\n\r\n").encode("ascii", "ignore"))
            if payload:
                connection.sendall(payload)
            data = b""
            while len(data) < MAX_RESPONSE_BYTES:
                block = connection.recv(4096)
                if not block:
                    break
                data += block
        finally:
            connection.close()
        head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
        status_line = head.split("\r\n", 1)[0] if head else ""
        return status_line[:200]

    def execute(self, asset, arguments=None):
        host, port, path = self._target(asset, arguments)
        marker_id = os.urandom(8).hex()
        status_line = self._request(
            host, port, "POST", path, {"marker": marker_id}
        )
        observations = {
            "target": "http://{}:{}{}".format(host, port, path),
            "marker_id": marker_id,
            "create_status": status_line,
            "changes_applied": True,
        }
        return _result(
            self.name,
            host,
            1,
            observations,
            [],
            rollback={
                "available": True,
                "method": "DELETE",
                "path": path,
                "marker_id": marker_id,
            },
        )

    def rollback(self, asset, arguments=None, result=None):
        host, port, path = self._target(asset, arguments)
        status_line = self._request(host, port, "DELETE", path)
        return {"rolled_back": True, "status": status_line, "path": path}


STATE_OPERATIONS = {
    "probe_http_options": ProbeHttpOptions(),
    "reversible_marker": ReversibleMarker(),
}
TIER3_OPERATIONS = frozenset(
    name
    for name, op in STATE_OPERATIONS.items()
    if op.technique_class is TechniqueClass.TIER3
)
STATE_CHANGING_OPERATIONS = frozenset(
    name
    for name, op in STATE_OPERATIONS.items()
    if op.technique_class is TechniqueClass.STATE_CHANGING
)


def register_operation(operation, registry=None):
    if not isinstance(operation, StateOperation):
        raise StateChangeRefused("invalid_operation")
    target = STATE_OPERATIONS if registry is None else registry
    target[operation.name] = operation
    return operation


def preview_operation(tool_name, asset, arguments=None):
    operation = STATE_OPERATIONS.get(tool_name)
    if operation is None:
        raise StateChangeRefused("unknown_operation")
    return operation.preview(asset, arguments)


class StateChangeRunner:
    """ينفّذ عمليات Tier3/State-Changing بعد كل بوابات الأمان."""

    def __init__(self, db, capability_store, approval_gate=None, rate_limiter=None):
        self.db = db
        self.store = capability_store
        self.gate = approval_gate
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()

    @property
    def signing_key(self):
        return self.store.signing_key()

    def capability_for(self, program_id, asset, technique_class, now=None):
        return self.store.grant_for_asset(
            program_id,
            asset,
            now=now,
            technique_class=technique_class,
        )

    def run(self, plan, step_id, capability, *, human_approved=False, arguments=None, now=None):
        if plan is None or not getattr(plan, "plan_id", ""):
            raise StateChangeRefused("plan_required")
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise StateChangeRefused("unknown_step")
        operation = STATE_OPERATIONS.get(step.tool)
        if operation is None:
            raise StateChangeRefused("unknown_operation")
        if operation.destructive:
            raise StateChangeRefused("destructive_operation_refused")
        if operation.requires_rollback and not operation.has_rollback:
            raise StateChangeRefused("rollback_required")
        if capability.technique_class is not operation.technique_class:
            raise StateChangeRefused("wrong_technique_class")
        if (
            operation.technique_class is TechniqueClass.STATE_CHANGING
            and human_approved is not True
        ):
            raise StateChangeRefused("independent_approval_required")
        asset = _normalize_host(capability.asset_pattern)
        if self.gate is not None:
            self.gate.guard(plan, asset=asset)
        authorize_capability(
            capability,
            self.signing_key,
            asset,
            operation.technique_class,
            self.rate_limiter,
            now=now,
        )
        result = operation.execute(asset, arguments)
        result["capability_id"] = capability.id
        result["rate_limit"] = capability.rate_limit
        return result

    def rollback(self, plan, step_id, capability, *, arguments=None, result=None, now=None):
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise StateChangeRefused("unknown_step")
        operation = STATE_OPERATIONS.get(step.tool)
        if operation is None or not operation.has_rollback:
            raise StateChangeRefused("rollback_unavailable")
        asset = _normalize_host(capability.asset_pattern)
        authorize_capability(
            capability,
            self.signing_key,
            asset,
            operation.technique_class,
            self.rate_limiter,
            now=now,
        )
        return operation.rollback(asset, arguments, result)


def quarantine_state_change_result(db, program_id, result):
    """يحوّل ملاحظات العملية إلى نتائج محجورة، ويسجّل التراجع المتاح."""
    from core.runner.active_checks import quarantine_active_result

    created = quarantine_active_result(db, program_id, result)
    db.record_audit(
        "state_change_result",
        "asset",
        program_id,
        json.dumps(
            {
                "operation": result.get("check", ""),
                "asset": result.get("asset", ""),
                "requests_made": result.get("requests_made", 0),
                "rollback_available": bool(
                    (result.get("rollback") or {}).get("available")
                ),
                "pending_finding_ids": created,
            },
            ensure_ascii=False,
            sort_keys=True,
        ),
    )
    return created
