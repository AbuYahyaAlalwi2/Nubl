"""A deliberately small HTTP client for registered localhost test fixtures.

This is a test contract, not a target adapter.  Callers can address only a
fixture id previously registered by the test harness and a relative path.  A
fixture is accepted only when its already-bound server address is exactly
127.0.0.1; no URL supplied by a worker is parsed, resolved, or followed.
"""
from __future__ import annotations

import math
import re
import errno
import select
import socket
import threading
import time
from dataclasses import dataclass
from typing import Mapping
from urllib.parse import urlsplit

from .authorization import AuthorizationService
from .request_limiter import AcquireTimeout, RequestCancelled, RequestLimiter
from .scope_errors import ScopeDenied


class FixtureTransportError(RuntimeError):
    """Base class for fixture transport failures."""


class InvalidFixture(FixtureTransportError, ValueError):
    pass


class FixtureNotFound(FixtureTransportError, LookupError):
    pass


class FixtureCancelled(FixtureTransportError):
    pass


class FixtureTimeout(FixtureTransportError, TimeoutError):
    pass


class FixtureSizeLimit(FixtureTransportError):
    pass


@dataclass(frozen=True)
class FixtureResponse:
    status: int
    reason: str
    headers: Mapping[str, str]
    body: bytes


@dataclass(frozen=True)
class _FixtureEndpoint:
    host: str
    port: int

    @property
    def authorization_host(self) -> str:
        # AuthorizationService intentionally rejects literal IP targets.  This
        # stable label is used only for the local scope decision; the socket is
        # still opened directly to the already-validated 127.0.0.1 address.
        return "fixture.localhost"


_FIXTURE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_POLL_INTERVAL = 0.05
_MAX_HEADERS = 64 * 1024
_MAX_STATUS_LINE = 8 * 1024
_MAX_HEADER_LINE = 8 * 1024
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_ASCII_DECIMAL = re.compile(r"^[0-9]+$")


def _check_cancel(cancel_event: threading.Event | None) -> None:
    if cancel_event is not None and cancel_event.is_set():
        raise FixtureCancelled("fixture request was cancelled")


def _validate_timeout(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise InvalidFixture("timeout must be a finite positive number")
    if not math.isfinite(value) or value <= 0:
        raise InvalidFixture("timeout must be a finite positive number")
    return float(value)


def _validate_size(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise InvalidFixture("max_bytes must be a non-negative integer")
    return value


def _relative_path(value: str) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise InvalidFixture("path must be a non-empty relative path")
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in value):
        raise InvalidFixture("path contains control characters")
    if "\\" in value:
        raise InvalidFixture("path must not contain backslashes")
    try:
        parsed = urlsplit(value)
    except ValueError as exc:
        # urlsplit raises for malformed bracketed hosts and similar URL-like
        # input.  Keep that implementation detail behind our input contract.
        raise InvalidFixture("path is not a valid relative path") from exc
    if parsed.scheme or parsed.netloc or parsed.fragment:
        raise InvalidFixture("path must not contain a URL or fragment")
    path = parsed.path
    if not path.startswith("/"):
        path = "/" + path
    segments = path.split("/")
    if any(segment in {".", ".."} for segment in segments):
        raise InvalidFixture("path traversal is not allowed")
    if path.startswith("//"):
        raise InvalidFixture("authority-form paths are not allowed")
    return path + (("?" + parsed.query) if parsed.query else "")


class _SocketReader:
    """Small non-blocking socket reader with cooperative cancellation.

    Every wait is bounded by ``_POLL_INTERVAL``.  Thus a slow-drip header or
    body cannot hide either cancellation or the network-phase deadline.
    """

    def __init__(self, sock: socket.socket, deadline: float, cancel_event: threading.Event | None):
        self.sock = sock
        self.deadline = deadline
        self.cancel_event = cancel_event

    def _wait(self, readable: bool) -> None:
        while True:
            _check_cancel(self.cancel_event)
            remaining = self.deadline - time.monotonic()
            if remaining <= 0:
                raise FixtureTimeout("fixture response timed out")
            readers = [self.sock] if readable else []
            writers = [] if readable else [self.sock]
            try:
                ready, writable, exceptional = select.select(readers, writers, [self.sock], min(_POLL_INTERVAL, remaining))
            except (OSError, ValueError) as exc:
                raise FixtureTransportError("fixture socket wait failed") from exc
            if exceptional:
                raise FixtureTransportError("fixture socket reported an error")
            if (readable and ready) or (not readable and writable):
                return

    def recv(self, size: int) -> bytes:
        while True:
            self._wait(readable=True)
            try:
                return self.sock.recv(size)
            except BlockingIOError:
                continue
            except socket.timeout:
                continue
            except OSError as exc:
                raise FixtureTransportError("fixture response read failed") from exc

    def sendall(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            self._wait(readable=False)
            try:
                sent = self.sock.send(view)
            except BlockingIOError:
                continue
            except OSError as exc:
                raise FixtureTransportError("fixture request write failed") from exc
            if sent <= 0:
                raise FixtureTransportError("fixture request write failed")
            view = view[sent:]

    def read_headers(self) -> tuple[int, str, dict[str, str], bytes]:
        data = bytearray()
        while b"\r\n\r\n" not in data:
            if len(data) >= _MAX_HEADERS:
                raise FixtureTransportError("fixture response headers are too large")
            chunk = self.recv(min(4096, _MAX_HEADERS + 1 - len(data)))
            if not chunk:
                raise FixtureTransportError("fixture response ended before headers")
            data.extend(chunk)
        header_bytes, body_start = bytes(data).split(b"\r\n\r\n", 1)
        lines = header_bytes.split(b"\r\n")
        if not lines or len(lines[0]) > _MAX_STATUS_LINE:
            raise FixtureTransportError("invalid fixture response status")
        try:
            status_line = lines[0].decode("ascii")
            version, status_text = status_line.split(" ", 1)
            status_parts = status_text.split(" ", 1)
            status_digits = status_parts[0]
            if len(status_digits) != 3 or not status_digits.isascii() or not status_digits.isdecimal():
                raise ValueError
            status = int(status_digits, 10)
            reason = status_parts[1] if len(status_parts) == 2 else ""
            if any(ord(char) < 0x20 or ord(char) == 0x7F for char in reason):
                raise ValueError
        except (ValueError, UnicodeError) as exc:
            raise FixtureTransportError("invalid fixture response status") from exc
        if (
            version not in {"HTTP/1.0", "HTTP/1.1"}
            or not 200 <= status <= 599
            or status in {204, 304}
        ):
            raise FixtureTransportError("unsupported fixture response status")
        headers: dict[str, str] = {}
        seen_names: set[str] = set()
        for line in lines[1:]:
            if not line or len(line) > _MAX_HEADER_LINE or b":" not in line:
                raise FixtureTransportError("invalid fixture response headers")
            try:
                name_bytes, value_bytes = line.split(b":", 1)
                name = name_bytes.decode("ascii")
                value = value_bytes.decode("ascii").strip(" \t")
            except UnicodeError as exc:
                raise FixtureTransportError("invalid fixture response headers") from exc
            if not _TOKEN.fullmatch(name) or name.lower() in seen_names:
                raise FixtureTransportError("invalid fixture response headers")
            if any(ord(char) < 0x20 and char != "\t" for char in value) or ord("\x7f") in map(ord, value):
                raise FixtureTransportError("invalid fixture response headers")
            seen_names.add(name.lower())
            if name.lower() == "transfer-encoding":
                raise FixtureTransportError("Transfer-Encoding is not supported")
            headers[name] = value
        return status, reason, headers, body_start


class FixtureRegistry:
    """In-process registry populated by tests, never by a worker or URL."""

    def __init__(self) -> None:
        self._items: dict[str, _FixtureEndpoint] = {}
        self._lock = threading.RLock()

    def register(self, fixture_id: str, server: object) -> None:
        if not isinstance(fixture_id, str) or not _FIXTURE_ID.fullmatch(fixture_id):
            raise InvalidFixture("fixture_id is invalid")
        try:
            address = getattr(server, "server_address")
            host, port = address[0], address[1]
        except (AttributeError, IndexError, TypeError) as exc:
            raise InvalidFixture("server must expose a bound server_address") from exc
        if host != "127.0.0.1" or type(port) is not int or not (1 <= port <= 65535):
            raise InvalidFixture("fixture server must be bound to 127.0.0.1")
        with self._lock:
            if fixture_id in self._items:
                raise InvalidFixture("fixture_id is already registered")
            self._items[fixture_id] = _FixtureEndpoint(host, port)

    def unregister(self, fixture_id: str) -> None:
        with self._lock:
            self._items.pop(fixture_id, None)

    def _resolve(self, fixture_id: str) -> _FixtureEndpoint:
        if not isinstance(fixture_id, str) or not _FIXTURE_ID.fullmatch(fixture_id):
            raise FixtureNotFound("fixture_id is not registered")
        with self._lock:
            endpoint = self._items.get(fixture_id)
        if endpoint is None:
            raise FixtureNotFound("fixture_id is not registered")
        return endpoint


class FixtureTransport:
    """Cooperative, GET-only client for a test-owned localhost fixture.

    Authorization is point-in-time: ``AuthorizationService`` decisions do not
    provide a live revocation guarantee.  This transport makes a second
    decision after acquiring the limiter and immediately before connecting,
    which narrows (but cannot eliminate) the revocation race.  The limiter
    covers connect, request, headers, body, and all cleanup paths.  ``timeout``
    starts after the first authorization decision and bounds limiter acquisition
    plus network I/O; ``AuthorizationService.decide`` is not interruptible and
    may itself run past that deadline.  The localhost port is not isolated from
    other local processes, and revocation is not immediate.
    """

    def __init__(
        self,
        registry: FixtureRegistry,
        authorization: AuthorizationService,
        limiter: RequestLimiter,
        *,
        max_bytes: int = 1_048_576,
        timeout: float = 5.0,
    ) -> None:
        if not isinstance(registry, FixtureRegistry):
            raise TypeError("registry must be a FixtureRegistry")
        if not isinstance(authorization, AuthorizationService):
            raise TypeError("authorization must be an AuthorizationService")
        if not isinstance(limiter, RequestLimiter):
            raise TypeError("limiter must be a RequestLimiter")
        self.registry = registry
        self.authorization = authorization
        self.limiter = limiter
        self.max_bytes = _validate_size(max_bytes)
        self.timeout = _validate_timeout(timeout)

    def get(
        self,
        fixture_id: str,
        path: str,
        *,
        capability_id: str,
        cancel_event: threading.Event | None = None,
        timeout: float | None = None,
        max_bytes: int | None = None,
    ) -> FixtureResponse:
        """Authorize and GET one path; timeout excludes the first decision.

        No redirects or caller-controlled hosts are supported.  Authorization
        decisions are synchronous and cannot be forcibly interrupted, so a
        slow decision may outlast the network timeout.  After the second
        decision, cancellation and the remaining deadline are checked before
        opening the socket.
        """
        _check_cancel(cancel_event)
        endpoint = self.registry._resolve(fixture_id)
        relative = _relative_path(path)
        request_timeout = self.timeout if timeout is None else _validate_timeout(timeout)
        limit = self.max_bytes if max_bytes is None else _validate_size(max_bytes)
        target = f"http://{endpoint.authorization_host}{relative}"

        decision = self.authorization.decide(capability_id, target, "http_get", "active-safe")
        if not decision.allowed:
            raise ScopeDenied(decision.reason)
        _check_cancel(cancel_event)

        lease = None
        direct_socket: socket.socket | None = None
        deadline = time.monotonic() + request_timeout
        try:
            lease = self.limiter.acquire(
                capability_id, timeout=max(0.0, deadline - time.monotonic()), cancel_event=cancel_event
            )
            _check_cancel(cancel_event)
            # This is deliberately a fresh point-in-time decision after the
            # resource reservation, not a claim of live revocation semantics.
            decision = self.authorization.decide(capability_id, target, "http_get", "active-safe")
            if not decision.allowed:
                raise ScopeDenied(decision.reason)
            _check_cancel(cancel_event)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise FixtureTimeout("fixture request timed out")

            direct_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            direct_socket.setblocking(False)
            reader = _SocketReader(direct_socket, deadline, cancel_event)
            try:
                err = direct_socket.connect_ex((endpoint.host, endpoint.port))
                if err not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK, errno.EALREADY):
                    raise OSError(err, "fixture connect failed")
                if err != 0:
                    reader._wait(readable=False)
                    so_error = direct_socket.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if so_error:
                        raise OSError(so_error, "fixture connect failed")
                request = (
                    f"GET {relative} HTTP/1.1\r\nHost: {endpoint.authorization_host}\r\n"
                    "Connection: close\r\n\r\n"
                ).encode("ascii")
                reader.sendall(request)
                status, reason, headers, pending = reader.read_headers()
                content_length = next((value for name, value in headers.items() if name.lower() == "content-length"), None)
                declared: int | None = None
                if content_length is not None:
                    if not _ASCII_DECIMAL.fullmatch(content_length):
                        raise FixtureSizeLimit("invalid Content-Length")
                    try:
                        declared = int(content_length, 10)
                    except (TypeError, ValueError, OverflowError) as exc:
                        raise FixtureSizeLimit("invalid Content-Length") from exc
                    if declared < 0 or declared > limit:
                        raise FixtureSizeLimit("fixture response exceeds max_bytes")
                chunks = [pending] if pending else []
                total = len(pending)
                if total > limit:
                    raise FixtureSizeLimit("fixture response exceeds max_bytes")
                if declared is not None:
                    if total > declared:
                        raise FixtureTransportError("fixture response has bytes beyond Content-Length")
                    while total < declared:
                        chunk = reader.recv(min(64 * 1024, declared - total))
                        if not chunk:
                            raise FixtureTransportError("fixture response ended before body")
                        total += len(chunk)
                        chunks.append(chunk)
                else:
                    while True:
                        chunk = reader.recv(64 * 1024)
                        if not chunk:
                            break
                        total += len(chunk)
                        if total > limit:
                            raise FixtureSizeLimit("fixture response exceeds max_bytes")
                        chunks.append(chunk)
                return FixtureResponse(status, reason, headers, b"".join(chunks))
            except (FixtureTransportError, FixtureTimeout, FixtureCancelled, FixtureSizeLimit):
                raise
            except socket.timeout as exc:
                raise FixtureTimeout("fixture request timed out") from exc
            except OSError as exc:
                raise FixtureTransportError("fixture socket operation failed") from exc
        except AcquireTimeout as exc:
            raise FixtureTimeout("fixture request timed out") from exc
        except RequestCancelled as exc:
            raise FixtureCancelled("fixture request was cancelled") from exc
        finally:
            if direct_socket is not None:
                try:
                    direct_socket.close()
                except OSError:
                    pass
            if lease is not None:
                lease.release()
