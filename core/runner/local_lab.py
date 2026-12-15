"""مختبر HTTP محلي آمن لفحص تثبيت محركات نُبل دون اتصال بالشبكة الخارجية."""

import hashlib
import http.client
import threading
from urllib.parse import urlsplit


MAX_RESPONSE_BYTES = 64 * 1024
SECURITY_HEADERS = (
    "content-security-policy",
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
)


class LocalSecurityLab:
    VERSION = "1.0"

    def __init__(self, timeout_seconds=3, stop_event=None, db=None):
        if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, (int, float)):
            raise ValueError("مهلة المختبر غير صالحة.")
        if timeout_seconds <= 0 or timeout_seconds > 30:
            raise ValueError("مهلة المختبر يجب أن تكون بين صفر و30 ثانية.")
        self.timeout_seconds = float(timeout_seconds)
        self.stop_event = stop_event or threading.Event()
        self.db = db

    def probe(self, url):
        if self.stop_event.is_set():
            raise PermissionError("أُلغي المختبر قبل إرسال أي طلب.")

        parsed = urlsplit(url)
        if (
            parsed.scheme != "http"
            or parsed.hostname != "127.0.0.1"
            or parsed.username
            or parsed.password
            or parsed.fragment
            or parsed.query
        ):
            raise PermissionError("مختبر نُبل المحلي يسمح فقط بـ 127.0.0.1 دون حسابات أو استعلامات.")
        if parsed.port is None or not 1 <= parsed.port <= 65535:
            raise PermissionError("منفذ المختبر المحلي غير صالح.")
        if parsed.path not in {"", "/"}:
            raise PermissionError("مختبر البداية يسمح بطلب الجذر / فقط.")

        connection = http.client.HTTPConnection(
            "127.0.0.1",
            parsed.port,
            timeout=self.timeout_seconds,
        )
        try:
            connection.request(
                "GET",
                "/",
                headers={
                    "Accept": "text/html",
                    "User-Agent": "Nubl-LocalSecurityLab/1.0",
                    "Connection": "close",
                },
            )
            response = connection.getresponse()
            data = response.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                raise RuntimeError("استجابة المختبر تتجاوز الحد الأقصى.")
            headers = {
                name.lower(): value[:512]
                for name, value in response.getheaders()
                if isinstance(name, str) and isinstance(value, str)
            }
        finally:
            connection.close()

        present = {
            name: headers[name]
            for name in SECURITY_HEADERS
            if name in headers
        }
        missing = [name for name in SECURITY_HEADERS if name not in headers]
        digest = hashlib.sha256(data).hexdigest()
        result = {
            "url": "http://127.0.0.1:{}/".format(parsed.port),
            "status": int(response.status),
            "present_headers": present,
            "missing_headers": missing,
            "response_sha256": digest,
            "network_requests_made": 1,
            "network_scope": "127.0.0.1",
            "lab_only": True,
        }

        if self.db is not None:
            self.db.record_audit(
                "local_security_lab_probe",
                "local_lab",
                "127.0.0.1",
                (
                    '{"status":%d,"response_sha256":"%s",'
                    '"network_requests_made":1,"lab_only":true}'
                    % (int(response.status), digest)
                ),
            )
        return result
