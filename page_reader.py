import ipaddress
import select
import socket
import threading
import time
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from playwright.sync_api import Error as PlaywrightError
from playwright.sync_api import sync_playwright


MAX_PAGE_CHARS = 200_000
MAX_HTML_CHARS = 4_000_000
MAX_REQUESTS = 80
MAX_RESPONSE_BYTES = 12 * 1024 * 1024
MAX_SESSION_BYTES = 40 * 1024 * 1024
MAX_PROXY_CONNECTION_SECONDS = 30
PROXY_IDLE_TIMEOUT_SECONDS = 10
CONNECT_TIMEOUT_SECONDS = 8
MAX_LINKS = 200


@dataclass
class PolicyCapture:
    requested_url: str
    final_url: str
    title: str
    text: str
    screenshot: bytes


@dataclass
class PageCapture:
    requested_url: str
    final_url: str
    title: str
    text: str
    links: tuple
    screenshot: bytes
    html: str = ""


def resolve_public_addresses(host, port):
    normalized_host = host.rstrip(".").lower()
    if (
        normalized_host == "localhost"
        or normalized_host.endswith(".localhost")
        or normalized_host.endswith(".local")
    ):
        raise ValueError("العناوين المحلية غير مسموحة.")
    try:
        literal = ipaddress.ip_address(normalized_host)
        if not literal.is_global:
            raise ValueError("الموقع يجب أن يحل إلى عناوين IP عامة فقط.")
        results = socket.getaddrinfo(
            str(literal), port, type=socket.SOCK_STREAM, flags=socket.AI_NUMERICHOST
        )
    except ValueError as error:
        try:
            ipaddress.ip_address(normalized_host)
        except ValueError:
            try:
                results = socket.getaddrinfo(
                    normalized_host, port, type=socket.SOCK_STREAM
                )
            except OSError as resolve_error:
                raise ValueError("تعذر التحقق من عنوان الموقع.") from resolve_error
        else:
            raise error
    except OSError as error:
        raise ValueError("تعذر تجهيز اتصال الموقع.") from error

    addresses = []
    seen = set()
    for family, socktype, protocol, _canonical_name, sockaddr in results:
        try:
            address = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
        except ValueError as error:
            raise ValueError("أعاد DNS عنوان IP غير صالح.") from error
        if not address.is_global:
            raise ValueError("الموقع يجب أن يحل إلى عناوين IP عامة فقط.")
        key = (family, socktype, protocol, sockaddr)
        if key not in seen:
            seen.add(key)
            addresses.append((family, socktype, protocol, sockaddr))
    if not addresses:
        raise ValueError("لم يُعِد DNS أي عنوان IP صالح.")
    return addresses


def validate_public_url(url):
    normalized_url = validate_url_syntax(url)
    parsed = urlsplit(normalized_url)
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    resolve_public_addresses(parsed.hostname, port)
    return normalized_url


def validate_url_syntax(url):
    try:
        parsed = urlsplit(url.strip())
        port = parsed.port
    except ValueError as error:
        raise ValueError("عنوان URL غير صالح.") from error
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise ValueError("يسمح بروابط HTTP أو HTTPS العامة فقط.")
    if parsed.username or parsed.password:
        raise ValueError("لا تضع بيانات دخول ضمن الرابط.")
    sensitive_query_names = {
        "token", "access_token", "api_key", "apikey", "key", "auth",
        "password", "signature", "session", "code", "client_secret",
    }
    if any(name.lower() in sensitive_query_names for name, _value in parse_qsl(parsed.query)):
        raise ValueError("أزل مفاتيح الوصول والرموز السرية من الرابط.")
    expected_port = 80 if parsed.scheme == "http" else 443
    if port not in (None, expected_port):
        raise ValueError("يسمح بمنفذ HTTP أو HTTPS القياسي فقط.")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError:
        address = None
    if address is not None and not address.is_global:
        raise ValueError("العناوين المحلية غير مسموحة.")
    return parsed.geturl()


def _connect_to_pinned_public_ip(host, port):
    last_error = None
    for family, socktype, protocol, sockaddr in resolve_public_addresses(host, port):
        connection = socket.socket(family, socktype, protocol)
        connection.settimeout(CONNECT_TIMEOUT_SECONDS)
        try:
            connection.connect(sockaddr)
            return connection
        except OSError as error:
            last_error = error
            connection.close()
    raise OSError("تعذر الاتصال بعنوان الموقع العام.") from last_error


class _ProxyState:
    def __init__(self):
        self.lock = threading.Lock()
        self.request_count = 0
        self.total_bytes = 0

    def reserve_request(self):
        with self.lock:
            self.request_count += 1
            return self.request_count <= MAX_REQUESTS

    def account_response_bytes(self, count):
        with self.lock:
            self.total_bytes += count
            return self.total_bytes <= MAX_SESSION_BYTES


def _relay_sockets(client, remote, state):
    client.settimeout(PROXY_IDLE_TIMEOUT_SECONDS)
    remote.settimeout(PROXY_IDLE_TIMEOUT_SECONDS)
    destinations = {client: remote, remote: client}
    active = set(destinations)
    start_time = time.monotonic()
    connection_bytes = 0
    while active and time.monotonic() - start_time < MAX_PROXY_CONNECTION_SECONDS:
        try:
            readable, _writable, _exceptional = select.select(
                list(active), [], [], 1
            )
        except (OSError, ValueError):
            return
        for source in readable:
            try:
                block = source.recv(64 * 1024)
            except OSError:
                return
            if not block:
                active.discard(source)
                try:
                    destinations[source].shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                continue
            if source is remote:
                connection_bytes += len(block)
                if (
                    connection_bytes > MAX_RESPONSE_BYTES
                    or not state.account_response_bytes(len(block))
                ):
                    return
            try:
                destinations[source].sendall(block)
            except OSError:
                return


class _PinnedProxyHandler(BaseHTTPRequestHandler):
    server_version = "NublPolicyProxy"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    @property
    def state(self):
        return self.server.proxy_state

    def log_message(self, _format, *_args):
        return

    def _reject(self, status):
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True

    def do_CONNECT(self):
        try:
            target = urlsplit("//" + self.path)
            host = target.hostname
            port = target.port
            if not host or port != 443 or not self.state.reserve_request():
                self._reject(403)
                return
            remote = _connect_to_pinned_public_ip(host, port)
        except ValueError:
            self._reject(403)
            return
        except OSError:
            self._reject(502)
            return
        try:
            self.send_response(200, "Connection Established")
            self.end_headers()
            self.close_connection = True
            _relay_sockets(self.connection, remote, self.state)
        finally:
            remote.close()

    def do_GET(self):
        try:
            if len(self.path) > 8192:
                self._reject(414)
                return
            target_url = validate_url_syntax(self.path)
            target = urlsplit(target_url)
            if target.scheme != "http" or not self.state.reserve_request():
                self._reject(403)
                return
            host = target.hostname
            port = target.port or 80
            remote = _connect_to_pinned_public_ip(host, port)
        except ValueError:
            self._reject(403)
            return
        except OSError:
            self._reject(502)
            return

        request_target = urlunsplit(("", "", target.path or "/", target.query, ""))
        blocked_headers = {
            "authorization", "connection", "cookie", "cookie2", "host",
            "keep-alive", "origin", "proxy-authorization", "proxy-connection",
            "referer", "te", "trailer", "transfer-encoding", "upgrade",
        }
        host_header = target.hostname
        if ":" in host_header:
            host_header = "[{}]".format(host_header)
        if port != 80:
            host_header += ":{}".format(port)
        headers = ["Host: {}".format(host_header), "Connection: close"]
        headers.extend(
            "{}: {}".format(name, value)
            for name, value in self.headers.items()
            if name.lower() not in blocked_headers
        )
        request = "GET {} HTTP/1.1\r\n{}\r\n\r\n".format(
            request_target, "\r\n".join(headers)
        ).encode("iso-8859-1", errors="replace")
        try:
            remote.sendall(request)
            self.close_connection = True
            _relay_sockets(self.connection, remote, self.state)
        except OSError:
            self._reject(502)
        finally:
            remote.close()

    def do_POST(self):
        self._reject(405)

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST
    do_OPTIONS = do_POST
    do_HEAD = do_POST


class _PinnedProxyServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, handler, proxy_state):
        self.proxy_state = proxy_state
        super().__init__(address, handler)


class _PinnedProxy:
    def __enter__(self):
        self.server = _PinnedProxyServer(
            ("127.0.0.1", 0), _PinnedProxyHandler, _ProxyState()
        )
        self.thread = threading.Thread(
            target=self.server.serve_forever,
            kwargs={"poll_interval": 0.1},
            daemon=True,
        )
        self.thread.start()
        self.address = "http://127.0.0.1:{}".format(self.server.server_address[1])
        return self

    def __exit__(self, _exc_type, _exc_value, _traceback):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


def _collect_links(page, base_url):
    try:
        hrefs = page.eval_on_selector_all("a[href]", "els => els.map(e => e.href)")
    except PlaywrightError:
        return ()
    links = []
    seen = set()
    for href in hrefs or ():
        if not isinstance(href, str):
            continue
        try:
            candidate = validate_url_syntax(urljoin(base_url, href.strip()))
        except ValueError:
            continue
        key = candidate.split("#", 1)[0]
        if key in seen:
            continue
        seen.add(key)
        links.append(key)
        if len(links) >= MAX_LINKS:
            break
    return tuple(links)


def read_page(url):
    """يقرأ صفحة عامة واحدة ويعيد النص والروابط العامة فقط (بلا نماذج أو إدخال)."""
    requested_url = validate_url_syntax(url)
    with _PinnedProxy() as proxy, sync_playwright() as playwright:
        browser = None
        try:
            browser = playwright.chromium.launch(
                headless=True,
                proxy={"server": proxy.address, "bypass": "<-loopback>"},
                args=["--disable-quic", "--disable-webrtc", "--disable-features=AsyncDns"],
            )
            context = browser.new_context(
                accept_downloads=False,
                service_workers="block",
                viewport={"width": 1280, "height": 900},
            )
            page = context.new_page()
            page.set_default_navigation_timeout(20_000)
            page.set_default_timeout(10_000)
            page.add_init_script(
                "Object.defineProperty(window, 'RTCPeerConnection', {value: undefined});"
                "Object.defineProperty(window, 'webkitRTCPeerConnection', {value: undefined});"
                "Object.defineProperty(window, 'WebSocket', {value: undefined});"
            )
            page.route_web_socket(
                "**/*", lambda websocket: websocket.close(1000, "WebSocket disabled")
            )
            request_count = [0]

            def guard_request(route):
                request_count[0] += 1
                if request_count[0] > MAX_REQUESTS or route.request.method != "GET":
                    route.abort()
                    return
                try:
                    validate_url_syntax(route.request.url)
                except ValueError:
                    route.abort()
                    return
                route.continue_()

            page.route("**/*", guard_request)
            page.goto(requested_url, wait_until="domcontentloaded")
            validate_url_syntax(page.url)
            text = page.locator("body").inner_text()
            if len(text) > MAX_PAGE_CHARS:
                text = text[:MAX_PAGE_CHARS]
            links = _collect_links(page, page.url)
            html = page.content()
            if len(html) > MAX_HTML_CHARS:
                html = html[:MAX_HTML_CHARS]
            screenshot = page.screenshot(type="png", full_page=False, animations="disabled")
            if len(screenshot) > MAX_RESPONSE_BYTES:
                raise RuntimeError("لقطة الشاشة تجاوزت حد الحجم.")
            return PageCapture(
                requested_url=requested_url,
                final_url=page.url,
                title=page.title(),
                text=text,
                links=links,
                screenshot=screenshot,
                html=html,
            )
        except PlaywrightError as error:
            raise RuntimeError("تعذرت قراءة الصفحة: {}".format(error)) from error
        finally:
            if browser is not None:
                browser.close()


def capture_policy_page(url):
    capture = read_page(url)
    return PolicyCapture(
        requested_url=capture.requested_url,
        final_url=capture.final_url,
        title=capture.title,
        text=capture.text,
        screenshot=capture.screenshot,
    )
