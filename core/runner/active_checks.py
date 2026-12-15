"""فحوصات نشطة آمنة (active-safe) غير تدخّلية على أصول مسجلة ومصرّح بها.

كل فحص يرصد ملاحظات فقط (ترويسات أمان، إعداد TLS، سجلات DNS) دون أي حمولة
هجومية أو مصادقة أو تغيير حالة. الحماية من SSRF عبر تثبيت عنوان IP العام من
``page_reader`` وإرسال طلب واحد فقط لكل فحص دون متابعة إعادة التوجيه.
"""

import hashlib
import json
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlsplit

from core.runner.capability import (
    SlidingWindowRateLimiter,
    TechniqueClass,
    authorize_capability,
)

MAX_HEADER_BYTES = 64 * 1024
SOCKET_TIMEOUT_SECONDS = 10

SECURITY_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "permissions-policy",
)
REQUIRED_HEADERS = (
    "strict-transport-security",
    "content-security-policy",
    "x-content-type-options",
)

ACTIVE_CHECK_NAMES = (
    "check_security_headers",
    "check_tls_config",
    "check_dns_records",
)

# فحوصات لا تُجري أي طلب شبكي إلى الهدف (استعلام DNS محلي فقط)،
# فلا تستهلك حصة معدل الطلبات المرتبطة بالتصريح.
NON_NETWORK_CHECKS = frozenset({"check_dns_records"})


def _normalize_host(asset):
    if not isinstance(asset, str) or not asset.strip():
        raise ValueError("الأصل مطلوب.")
    value = asset.strip()
    parsed = urlsplit(value if "://" in value else "//" + value)
    host = parsed.hostname
    if not host or "*" in host:
        raise ValueError("يجب أن يكون الأصل مضيفاً محدداً.")
    return host.lower().rstrip(".")


def _connect(host, port):
    from page_reader import resolve_public_addresses

    last_error = None
    for family, socktype, protocol, sockaddr in resolve_public_addresses(host, port):
        connection = socket.socket(family, socktype, protocol)
        connection.settimeout(SOCKET_TIMEOUT_SECONDS)
        try:
            connection.connect(sockaddr)
            return connection
        except OSError as error:
            last_error = error
            connection.close()
    raise OSError("تعذر الاتصال بعنوان الموقع العام.") from last_error


def _fingerprint(record):
    canonical = json.dumps(
        {
            "title": record["title"],
            "category": record["category"],
            "location": record["location"],
        },
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _finding(
    *,
    title,
    description,
    category,
    location,
    severity,
    confidence="high",
    confidence_score=0.7,
    reason="",
):
    record = {
        "title": title,
        "description": description,
        "category": category,
        "location": location,
        "severity": severity,
        "confidence": confidence,
        "confidence_score": confidence_score,
        "reason": reason,
    }
    record["fingerprint"] = _fingerprint(record)
    return record


def _result(check, host, requests_made, observations, findings):
    return {
        "check": check,
        "asset": host,
        "technique_class": "active-safe",
        "requests_made": requests_made,
        "network_requests_made": requests_made,
        "observations": observations,
        "findings": findings,
        "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def perform_security_headers(asset):
    host = _normalize_host(asset)
    connection = _connect(host, 443)
    try:
        context = ssl.create_default_context()
        tls = context.wrap_socket(connection, server_hostname=host)
    except (ssl.SSLError, OSError) as error:
        connection.close()
        return _result(
            "check_security_headers",
            host,
            1,
            {"handshake_ok": False, "error": str(error)},
            [],
        )
    try:
        request = (
            "GET / HTTP/1.1\r\n"
            "Host: {}\r\n"
            "User-Agent: Nubl-ActiveSafe/1.0\r\n"
            "Accept: text/html,*/*\r\n"
            "Connection: close\r\n\r\n"
        ).format(host).encode("ascii", "ignore")
        tls.sendall(request)
        data = b""
        while b"\r\n\r\n" not in data and len(data) < MAX_HEADER_BYTES:
            block = tls.recv(4096)
            if not block:
                break
            data += block
    finally:
        try:
            tls.close()
        except OSError:
            pass

    head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1", "replace")
    lines = head.split("\r\n") if head else []
    status_line = lines[0] if lines else ""
    headers = {}
    for line in lines[1:]:
        name, _, value = line.partition(":")
        if value:
            headers[name.strip().lower()] = value.strip()

    present = {
        name: headers[name][:512]
        for name in SECURITY_HEADERS
        if name in headers
    }
    missing = [name for name in SECURITY_HEADERS if name not in headers]
    observations = {
        "status_line": status_line[:200],
        "present_headers": present,
        "missing_headers": missing,
        "server_header": headers.get("server", "")[:200],
    }
    findings = []
    required_missing = [name for name in REQUIRED_HEADERS if name in missing]
    if required_missing:
        findings.append(
            _finding(
                title="ترويسات أمان HTTP الأساسية ناقصة",
                description=(
                    "لم تُرصد الترويسات التالية في الاستجابة: {}."
                ).format(", ".join(required_missing)),
                category="http_security_headers",
                location="https://{}/".format(host),
                severity="medium",
                confidence="high",
                confidence_score=0.8,
                reason="ملاحظة ترويسات مرصودة بطلب GET واحد آمن",
            )
        )
    else:
        optional_missing = [name for name in missing if name not in REQUIRED_HEADERS]
        if optional_missing:
            findings.append(
                _finding(
                    title="ترويسات أمان HTTP اختيارية ناقصة",
                    description="لم تُرصد الترويسات الاختيارية: {}.".format(
                        ", ".join(optional_missing)
                    ),
                    category="http_security_headers",
                    location="https://{}/".format(host),
                    severity="low",
                    confidence="high",
                    confidence_score=0.6,
                    reason="ملاحظة ترويسات مرصودة بطلب GET واحد آمن",
                )
            )
    return _result("check_security_headers", host, 1, observations, findings)


def perform_tls_config(asset):
    host = _normalize_host(asset)
    try:
        connection = _connect(host, 443)
    except OSError as error:
        return _result(
            "check_tls_config",
            host,
            1,
            {"handshake_ok": False, "error": str(error)},
            [],
        )

    observations = {"handshake_ok": False, "verified": False}
    findings = []
    try:
        context = ssl.create_default_context()
        with context.wrap_socket(connection, server_hostname=host) as tls:
            observations["handshake_ok"] = True
            observations["verified"] = True
            observations["protocol"] = tls.version()
            cipher = tls.cipher()
            observations["cipher"] = cipher[0] if cipher else ""
            certificate = tls.getpeercert() or {}
            observations["certificate"] = {
                "subject": _name_tuple(certificate.get("subject")),
                "issuer": _name_tuple(certificate.get("issuer")),
                "not_after": certificate.get("notAfter", ""),
                "san_count": len(certificate.get("subjectAltName", ()) or ()),
            }
    except (ssl.SSLError, OSError) as error:
        observations["error"] = str(error)
        findings.append(
            _finding(
                title="فشل إتمام مصافحة TLS بشكل موثوق",
                description=(
                    "تعذّر إتمام مصافحة TLS موثوقة مع {}: {}."
                ).format(host, error),
                category="tls_configuration",
                location="{}:443".format(host),
                severity="medium",
                confidence="medium",
                confidence_score=0.55,
                reason="نتيجة مصافحة TLS دون التحقق من صحة أي حمولة",
            )
        )
    finally:
        try:
            connection.close()
        except OSError:
            pass

    protocol = observations.get("protocol")
    if observations["handshake_ok"] and protocol in {"TLSv1", "TLSv1.1"}:
        findings.append(
            _finding(
                title="بروتوكول TLS قديم",
                description="تم التفاوض على {} وهو إصدار قديم غير موصى به.".format(
                    protocol
                ),
                category="tls_configuration",
                location="{}:443".format(host),
                severity="medium",
                confidence="high",
                confidence_score=0.75,
                reason="ملاحظة إصدار البروتوكول المفاوض عليه",
            )
        )
    return _result("check_tls_config", host, 1, observations, findings)


def perform_dns_records(asset):
    host = _normalize_host(asset)
    from page_reader import resolve_public_addresses

    try:
        addresses = resolve_public_addresses(host, 443)
    except ValueError as error:
        return _result(
            "check_dns_records",
            host,
            0,
            {"resolved": False, "error": str(error)},
            [],
        )
    resolved = sorted({item[3][0] for item in addresses})
    observations = {"resolved": True, "addresses": resolved}
    findings = []
    if not resolved:
        findings.append(
            _finding(
                title="لا توجد عناوين عامة قابلة للحل",
                description="لم يُعد DNS أي عنوان IP عام لـ {}.".format(host),
                category="dns_records",
                location=host,
                severity="low",
                confidence="medium",
                confidence_score=0.5,
                reason="نتيجة استعلام DNS محلي فقط",
            )
        )
    return _result("check_dns_records", host, 0, observations, findings)


ACTIVE_CHECKS = {
    "check_security_headers": perform_security_headers,
    "check_tls_config": perform_tls_config,
    "check_dns_records": perform_dns_records,
}


class ActiveSafeRunner:
    """ينفّذ فحصاً نشطاً آمناً واحداً بعد التحقق من التصريح الموقّع ومعدله."""

    def __init__(self, db, capability_store, rate_limiter=None):
        self.db = db
        self.store = capability_store
        self.rate_limiter = rate_limiter or SlidingWindowRateLimiter()

    @property
    def signing_key(self):
        return self.store.signing_key()

    def capability_for(self, program_id, asset, now=None):
        return self.store.grant_for_asset(program_id, asset, now=now)

    def run(self, capability, check_name, now=None):
        if check_name not in ACTIVE_CHECKS:
            raise PermissionError("الفحص النشط الآمن غير معروف.")
        if capability.technique_class is not TechniqueClass.ACTIVE_SAFE:
            raise PermissionError("التصريح لا يسمح بالفحص النشط الآمن.")
        asset = capability.asset_pattern
        if "*" in asset:
            raise PermissionError("يجب إصدار التصريح لمضيف محدد بلا wildcard.")
        authorize_capability(
            capability,
            self.signing_key,
            asset,
            TechniqueClass.ACTIVE_SAFE,
            None if check_name in NON_NETWORK_CHECKS else self.rate_limiter,
            now=now,
        )
        result = ACTIVE_CHECKS[check_name](asset)
        result["capability_id"] = capability.id
        result["technique_class"] = capability.technique_class.value
        result["rate_limit"] = capability.rate_limit
        return result


def quarantine_active_result(db, program_id, result):
    """يحوّل نتائج الفحص إلى نتائج محجورة pending_findings للمراجعة البشرية."""
    created = []
    for finding in result.get("findings", ()):
        pending_id = db.add_pending_finding(
            program_id,
            None,
            {
                "title": finding["title"],
                "description": finding["description"],
                "category": finding["category"],
                "location": finding["location"],
                "severity": finding["severity"],
            },
            finding["fingerprint"],
            finding["confidence_score"],
            finding["confidence"],
            "pending",
            finding.get("reason", ""),
            related_item=result.get("check", ""),
        )
        created.append(pending_id)
    return created


def _name_tuple(sequence):
    if not sequence:
        return ""
    parts = []
    for entry in sequence:
        for key, value in entry:
            if key in {"commonName", "organizationName"}:
                parts.append(str(value))
    return " ".join(parts)
