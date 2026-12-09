from __future__ import annotations

import threading
import socket
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from nubl.core.authorization import AuthorizationService
from nubl.core.database import Database
from nubl.core.fixture_transport import (
    FixtureCancelled,
    FixtureNotFound,
    FixtureRegistry,
    FixtureSizeLimit,
    FixtureTransportError,
    FixtureTimeout,
    FixtureTransport,
    InvalidFixture,
)
from nubl.core.request_limiter import RequestLimiter
from nubl.core.scope_errors import ScopeDenied


class Handler(BaseHTTPRequestHandler):
    body = b"fixture-ok"
    delay = 0.0

    def do_GET(self):  # noqa: N802 - stdlib handler API
        if self.delay:
            import time

            time.sleep(self.delay)
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.body)))
        self.end_headers()
        self.wfile.write(self.body)

    def log_message(self, *_args):
        pass


class RawDripServer:
    def __init__(self, chunks, *, pause=0.02):
        self.chunks = chunks
        self.pause = pause
        self.ready = threading.Event()
        self.closed = threading.Event()
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(("127.0.0.1", 0))
        self.server.listen(1)
        self.server_address = self.server.getsockname()
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()

    def _run(self):
        conn = None
        try:
            conn, _ = self.server.accept()
            conn.recv(4096)
            self.ready.set()
            for chunk in self.chunks:
                conn.sendall(chunk)
                time.sleep(self.pause)
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            if conn is not None:
                conn.close()
            self.server.close()
            self.closed.set()

    def shutdown(self):
        self.server.close()
        self.thread.join(timeout=2)


@pytest.fixture
def server():
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    thread.join(timeout=2)
    httpd.server_close()


@pytest.fixture
def setup(server, tmp_path):
    db = Database(tmp_path / "fixture.sqlite3")
    program = db.add_program("local fixture")
    host, port = server.server_address
    assert host == "127.0.0.1"
    db.add_asset(program, "fixture.localhost", "in_scope", "test-only")
    now = datetime.now(timezone.utc)
    db.create_capability(
        {
            "id": "fixture-cap",
            "program_id": program,
            "allowed_hosts": ["fixture.localhost"],
            "excluded_hosts": [],
            "allowed_actions": ["http_get"],
            "category": "active-safe",
            "starts_at": (now - timedelta(minutes=1)).isoformat(),
            "expires_at": (now + timedelta(minutes=1)).isoformat(),
            "max_rps": 1000.0,
            "max_concurrency": 1,
            "source_url": "https://local.fixture.test/policy",
            "approved": True,
        }
    )
    registry = FixtureRegistry()
    registry.register("local", server)
    transport = FixtureTransport(
        registry,
        AuthorizationService(db),
        RequestLimiter(rps=1000, max_concurrent=1),
        max_bytes=1024,
        timeout=1.0,
    )
    yield transport, db
    db.close()


def test_registered_local_fixture_get_is_authorized_and_has_no_redirects(setup):
    transport, _db = setup
    result = transport.get("local", "/ok", capability_id="fixture-cap")
    assert result.status == 200
    assert result.body == b"fixture-ok"


def test_worker_cannot_supply_url_host_or_escape_relative_path(setup):
    transport, _db = setup
    for fixture_id, path in (
        ("http://127.0.0.1:1", "/ok"),
        ("missing", "/ok"),
        ("local", "http://127.0.0.1:1/ok"),
        ("local", "//127.0.0.1:1/ok"),
        ("local", "/a/../ok"),
        ("local", "/a\\..\\ok"),
    ):
        with pytest.raises((FixtureNotFound, InvalidFixture)):
            transport.get(fixture_id, path, capability_id="fixture-cap")


def test_unregistered_non_loopback_server_is_rejected():
    registry = FixtureRegistry()

    class Fake:
        server_address = ("localhost", 12345)

    with pytest.raises(InvalidFixture):
        registry.register("bad", Fake())


def test_authorization_is_rechecked_and_denial_prevents_connection(setup, monkeypatch):
    transport, db = setup
    db.revoke_capability("fixture-cap")
    with pytest.raises(ScopeDenied):
        transport.get("local", "/ok", capability_id="fixture-cap")

    def fail(*_args, **_kwargs):
        raise AssertionError("network must not be reached after denial")

    monkeypatch.setattr(socket, "socket", fail)
    with pytest.raises(ScopeDenied):
        transport.get("local", "/ok", capability_id="fixture-cap")


def test_revocation_between_authorization_decisions_denies_without_socket_and_releases_lease(
    setup, monkeypatch
):
    transport, db = setup
    original_decide = transport.authorization.decide
    calls = []
    active_counts = []

    def decide_then_revoke_after_acquire(*args, **kwargs):
        calls.append(len(calls) + 1)
        if len(calls) == 2:
            active_counts.append(transport.limiter.active_count)
            db.revoke_capability("fixture-cap")
        return original_decide(*args, **kwargs)

    monkeypatch.setattr(transport.authorization, "decide", decide_then_revoke_after_acquire)

    def fail_socket(*_args, **_kwargs):
        raise AssertionError("socket must not open after revocation")

    monkeypatch.setattr(socket, "socket", fail_socket)
    with pytest.raises(ScopeDenied):
        transport.get("local", "/revoked-after-acquire", capability_id="fixture-cap")

    assert calls == [1, 2]
    assert active_counts == [1]
    assert transport.limiter.active_count == 0


def test_size_limit_applies_to_declared_and_streamed_body(setup, server):
    transport, _db = setup
    Handler.body = b"x" * 20
    with pytest.raises(FixtureSizeLimit):
        transport.get("local", "/large", capability_id="fixture-cap", max_bytes=10)
    Handler.body = b"fixture-ok"


def test_cancellation_is_checked_before_read_and_lease_is_released(setup):
    transport, _db = setup
    cancelled = threading.Event()
    cancelled.set()
    with pytest.raises(FixtureCancelled):
        transport.get("local", "/ok", capability_id="fixture-cap", cancel_event=cancelled)
    assert transport.limiter.active_count == 0


def test_cancellation_during_body_read_releases_limiter(setup, server):
    transport, _db = setup
    Handler.delay = 0.2
    cancelled = threading.Event()
    result = []

    def run():
        try:
            transport.get("local", "/slow", capability_id="fixture-cap", cancel_event=cancelled)
        except BaseException as exc:
            result.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    import time

    time.sleep(0.05)
    cancelled.set()
    thread.join(timeout=2)
    Handler.delay = 0.0
    assert not thread.is_alive()
    assert result and isinstance(result[0], FixtureCancelled)
    assert transport.limiter.active_count == 0


def test_timeout_is_bounded_and_releases_limiter(setup):
    transport, _db = setup
    Handler.delay = 0.2
    try:
        with pytest.raises(FixtureTimeout):
            transport.get("local", "/slow", capability_id="fixture-cap", timeout=0.05)
    finally:
        Handler.delay = 0.0
    assert transport.limiter.active_count == 0


def test_timeout_starts_after_slow_first_authorization_decision(setup, monkeypatch):
    transport, _db = setup
    original_decide = transport.authorization.decide
    calls = []

    def slow_first_decision(*args, **kwargs):
        calls.append(time.monotonic())
        if len(calls) == 1:
            time.sleep(0.08)
        return original_decide(*args, **kwargs)

    monkeypatch.setattr(transport.authorization, "decide", slow_first_decision)
    result = transport.get("local", "/slow-decision", capability_id="fixture-cap", timeout=0.05)
    assert result.body == b"fixture-ok"
    assert len(calls) == 2
    assert transport.limiter.active_count == 0


def test_slow_second_authorization_can_exceed_timeout_but_never_opens_socket(setup, monkeypatch):
    transport, _db = setup
    original_decide = transport.authorization.decide
    calls = []

    def slow_second_decision(*args, **kwargs):
        calls.append(time.monotonic())
        if len(calls) == 2:
            time.sleep(0.08)
        return original_decide(*args, **kwargs)

    monkeypatch.setattr(transport.authorization, "decide", slow_second_decision)

    def fail_socket(*_args, **_kwargs):
        raise AssertionError("socket must not open after the deadline")

    monkeypatch.setattr(socket, "socket", fail_socket)
    with pytest.raises(FixtureTimeout):
        transport.get("local", "/slow-second-decision", capability_id="fixture-cap", timeout=0.01)
    assert len(calls) == 2
    assert transport.limiter.active_count == 0


def test_raw_socket_slow_drip_headers_honor_total_deadline_and_release(setup):
    transport, _db = setup
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\n", b"Content-Length: 2\r\n", b"\r\nOK"], pause=0.06)
    transport.registry.register("raw-headers", raw)
    started = time.monotonic()
    try:
        with pytest.raises(FixtureTimeout):
            transport.get("raw-headers", "/", capability_id="fixture-cap", timeout=0.1)
    finally:
        raw.shutdown()
    assert time.monotonic() - started < 0.5
    assert transport.limiter.active_count == 0


def test_raw_socket_rejects_headers_over_64kib(setup):
    transport, _db = setup
    oversized_headers = b"".join(
        f"X-Test-{index}: {'x' * 700}\r\n".encode("ascii") for index in range(100)
    )
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\n" + oversized_headers + b"\r\n"], pause=0)
    transport.registry.register("raw-oversized-headers", raw)
    try:
        with pytest.raises(FixtureTransportError, match="headers are too large"):
            transport.get("raw-oversized-headers", "/", capability_id="fixture-cap")
    finally:
        raw.shutdown()
    assert transport.limiter.active_count == 0


def test_raw_socket_slow_drip_body_honors_total_deadline_and_release(setup):
    transport, _db = setup
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nO", b"K", b"!", b"!"], pause=0.06)
    transport.registry.register("raw-body", raw)
    try:
        with pytest.raises(FixtureTimeout):
            transport.get("raw-body", "/", capability_id="fixture-cap", timeout=0.1)
    finally:
        raw.shutdown()
    assert transport.limiter.active_count == 0


def test_raw_socket_cancellation_during_headers_is_prompt_and_releases(setup):
    transport, _db = setup
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\n", b"Content-Length: 2\r\n", b"\r\nOK"], pause=0.2)
    transport.registry.register("raw-cancel", raw)
    cancelled = threading.Event()
    result = []

    def run():
        try:
            transport.get("raw-cancel", "/", capability_id="fixture-cap", cancel_event=cancelled, timeout=1)
        except BaseException as exc:
            result.append(exc)

    thread = threading.Thread(target=run)
    thread.start()
    assert raw.ready.wait(1)
    cancelled.set()
    thread.join(timeout=1)
    raw.shutdown()
    assert not thread.is_alive()
    assert result and isinstance(result[0], FixtureCancelled)
    assert transport.limiter.active_count == 0


def test_connect_failure_closes_socket_and_releases_limiter(setup, monkeypatch):
    transport, _db = setup
    endpoint = transport.registry._resolve("local")
    transport.registry._items["unreachable"] = type(endpoint)(endpoint.host, endpoint.port + 1)
    real_socket = socket.socket
    closed = []

    class FailingSocket:
        def __init__(self, *args, **kwargs):
            self.sock = real_socket(*args, **kwargs)

        def setblocking(self, value):
            return self.sock.setblocking(value)

        def connect_ex(self, address):
            raise OSError("connect failed")

        def close(self):
            closed.append(True)
            self.sock.close()

    monkeypatch.setattr(socket, "socket", FailingSocket)
    with pytest.raises(FixtureTransportError):
        transport.get("unreachable", "/", capability_id="fixture-cap")
    assert closed == [True]
    assert transport.limiter.active_count == 0


def test_raw_socket_request_and_read_failures_release_limiter(setup):
    transport, _db = setup
    request_failure = RawDripServer([], pause=0)
    transport.registry.register("raw-request-failure", request_failure)
    try:
        with pytest.raises(FixtureTransportError):
            transport.get("raw-request-failure", "/", capability_id="fixture-cap")
    finally:
        request_failure.shutdown()
    assert transport.limiter.active_count == 0

    read_failure = RawDripServer([b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort"], pause=0)
    transport.registry.register("raw-read-failure", read_failure)
    try:
        with pytest.raises(FixtureTransportError):
            transport.get("raw-read-failure", "/", capability_id="fixture-cap")
    finally:
        read_failure.shutdown()
    assert transport.limiter.active_count == 0


@pytest.mark.parametrize(
    "head",
    [
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\nX",
        b"HTTP/1.1 200 OK\r\nX-Test: one\r\nx-test: two\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nOK",
        b"HTTP/1.1 200 OK\r\nContent-Length: 1_0\r\n\r\n0123456789",
        b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\n\r\n",
        b"HTTP/1.1 200 OK\r\nx bad: value\r\n\r\n",
        b"HTTP/1.1 200\xff OK\r\nContent-Length: 0\r\n\r\n",
    ],
)
def test_raw_socket_rejects_ambiguous_or_unsupported_response_headers(setup, head):
    transport, _db = setup
    raw = RawDripServer([head], pause=0)
    transport.registry.register("raw-invalid-" + str(abs(hash(head))), raw)
    try:
        with pytest.raises(FixtureTransportError):
            transport.get("raw-invalid-" + str(abs(hash(head))), "/", capability_id="fixture-cap")
    finally:
        raw.shutdown()
    assert transport.limiter.active_count == 0


def test_raw_socket_rejects_body_already_pending_beyond_content_length(setup):
    transport, _db = setup
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nextra"], pause=0)
    transport.registry.register("raw-pending-extra", raw)
    try:
        with pytest.raises(FixtureTransportError):
            transport.get("raw-pending-extra", "/", capability_id="fixture-cap")
    finally:
        raw.shutdown()


def test_raw_socket_accepts_delimiter_split_and_exact_content_length(setup):
    transport, _db = setup
    raw = RawDripServer(
        [b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r", b"\nOK"], pause=0
    )
    transport.registry.register("raw-split-delimiter", raw)
    try:
        result = transport.get("raw-split-delimiter", "/", capability_id="fixture-cap")
    finally:
        raw.shutdown()
    assert result.body == b"OK"


def test_raw_socket_does_not_wait_for_bytes_after_exact_content_length(setup):
    transport, _db = setup
    raw = RawDripServer([b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK"], pause=1)
    transport.registry.register("raw-exact-no-wait", raw)
    started = time.monotonic()
    try:
        result = transport.get("raw-exact-no-wait", "/", capability_id="fixture-cap", timeout=0.2)
        elapsed = time.monotonic() - started
    finally:
        raw.shutdown()
    assert result.body == b"OK"
    assert elapsed < 0.8
