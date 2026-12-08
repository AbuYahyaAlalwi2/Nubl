"""Conservative hostname validation shared by policy parsing and scope checks."""
from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import urlsplit

from .scope_errors import ScopeDenied


_HOST_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z")


def normalize_host(target: str) -> str:
    """Extract a DNS hostname, rejecting IPs, credentials and non-default ports.

    Explicit HTTP(S) URLs may contain paths and queries, which are not checked
    here; this is hostname matching only, not authorization for a whole URL.
    Callers must independently validate their complete URL and redirects.
    """
    if not isinstance(target, str):
        raise ScopeDenied("اسم المضيف غير صالح")
    raw = target.strip()
    if not raw:
        raise ScopeDenied("اسم المضيف غير صالح")

    has_scheme = "://" in raw
    try:
        parsed = urlsplit(raw if has_scheme else "//" + raw.lstrip("/"))
    except ValueError as exc:
        raise ScopeDenied("عنوان الهدف غير صالح") from exc
    if has_scheme and parsed.scheme.lower() not in {"http", "https"}:
        raise ScopeDenied("يسمح فقط بعناوين HTTP وHTTPS")
    if parsed.username is not None or parsed.password is not None:
        raise ScopeDenied("لا تقبل بيانات اعتماد مضمنة في الهدف")
    if not has_scheme and (parsed.path or parsed.query or parsed.fragment):
        raise ScopeDenied("اسم المضيف دون بروتوكول لا يقبل مساراً أو معاملات")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ScopeDenied("منفذ الهدف غير صالح") from exc
    if port is not None:
        default_port = 80 if parsed.scheme.lower() == "http" else 443 if parsed.scheme.lower() == "https" else None
        if not has_scheme or port != default_port:
            raise ScopeDenied("المنافذ غير القياسية غير مدعومة في إصدار الأساس")

    host = (parsed.hostname or "").rstrip(".").lower()
    if not host or not _HOST_RE.fullmatch(host):
        raise ScopeDenied("اسم مضيف DNS غير صالح")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScopeDenied("عناوين IP المباشرة غير مدعومة في إصدار الأساس")
    # Reject alternate IPv4 forms (e.g. 127.1 or 0x7f.1) accepted by some URL clients.
    try:
        socket.inet_aton(host)
    except OSError:
        pass
    else:
        raise ScopeDenied("عناوين IP المباشرة غير مدعومة في إصدار الأساس")
    if len(host) > 253:
        raise ScopeDenied("اسم مضيف DNS أطول من المسموح")
    return host


def normalize_scope_pattern(pattern: str) -> str:
    """Normalize a DNS name or a single leading wildcard scope pattern."""
    if not isinstance(pattern, str):
        raise ScopeDenied("نمط النطاق غير صالح")
    raw = pattern.strip()
    wildcard = raw.startswith("*.")
    host_text = raw[2:] if wildcard else raw
    if not host_text or "*" in host_text or any(ch in host_text for ch in "/\\?#@: "):
        raise ScopeDenied("نمط النطاق يجب أن يكون اسم DNS أو *.اسم DNS فقط")
    host = normalize_host(host_text)
    return f"*.{host}" if wildcard else host
