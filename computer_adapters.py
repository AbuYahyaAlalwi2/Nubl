import json
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, response, code, message, headers, new_url):
        return None


class OpenClawAdapter:
    name = "openclaw"
    VERSION = "1.0"

    def __init__(self, endpoint=None, enabled=False):
        self.endpoint = endpoint
        self.enabled = bool(enabled and endpoint)

    def status(self):
        return {
            "enabled": self.enabled,
            "endpoint_configured": bool(self.endpoint),
            "mode": "local_explicit_approval",
        }

    def execute(self, action, arguments, human_approved=False):
        if not self.enabled:
            raise PermissionError("تكامل OpenClaw غير مفعل.")
        if not human_approved:
            raise PermissionError("يلزم موافقة بشرية صريحة.")
        parsed = urlsplit(self.endpoint or "")
        if (
            parsed.scheme != "http"
            or parsed.hostname not in {"127.0.0.1", "localhost", "::1"}
            or parsed.username
            or parsed.password
            or parsed.port not in {None, 80}
        ):
            raise ValueError("يُسمح لنقطة OpenClaw المحلية فقط.")
        if action != "read_screen":
            raise PermissionError("إجراء OpenClaw غير مسموح.")
        if arguments not in (None, {}):
            raise ValueError("قراءة الشاشة لا تقبل معاملات إضافية.")
        payload = json.dumps(
            {"action": action, "arguments": arguments},
            ensure_ascii=False,
        ).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint,
            data=payload,
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            method="POST",
        )
        opener = urllib.request.build_opener(_NoRedirectHandler)
        try:
            with opener.open(request, timeout=15) as response:
                data = response.read(20 * 1024 * 1024)
                if len(data) >= 20 * 1024 * 1024:
                    raise RuntimeError("استجابة OpenClaw تجاوزت الحد الأقصى.")
        except urllib.error.HTTPError as error:
            raise RuntimeError("رفض OpenClaw الطلب (HTTP {}).".format(error.code)) from error
        except urllib.error.URLError as error:
            raise RuntimeError("تعذر الاتصال بـ OpenClaw: {}".format(error.reason)) from error
        try:
            result = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise RuntimeError("أعاد OpenClaw استجابة JSON غير صالحة.") from error
        if not isinstance(result, dict):
            raise RuntimeError("استجابة OpenClaw غير متوقعة.")
        return result


class OCRAdapter:
    name = "ocr"
    VERSION = "1.0"

    def __init__(self, executable=None, enabled=False):
        self.executable = executable
        self.enabled = bool(enabled and executable)

    def status(self):
        return {
            "enabled": self.enabled,
            "executable_configured": bool(self.executable),
        }

    def extract(self, image_path, language="eng", human_approved=False, db=None):
        if not human_approved:
            raise PermissionError("يلزم موافقة بشرية لصورة الشاشة.")
        if not self.enabled:
            raise PermissionError("OCR غير مفعل أو مسار Tesseract غير مضبوط.")
        source = Path(image_path)
        if not source.is_file():
            raise ValueError("صورة OCR غير موجودة.")
        if source.suffix.lower() not in {".png", ".jpg", ".jpeg"}:
            raise ValueError("ملف OCR يجب أن يكون PNG أو JPG.")
        if source.stat().st_size > 50 * 1024 * 1024:
            raise ValueError("صورة OCR تتجاوز الحد الأقصى.")
        if language not in allowed_language():
            raise ValueError("لغة OCR غير صالحة.")
        from core.process_manager import ProcessManager

        text = ProcessManager(
            Path.cwd(),
            self.executable,
            db=db,
        ).run_tesseract(
            source,
            language,
        )
        return {
            "text": text[:200_000],
            "language": language,
            "verification_status": "hypothesis",
        }


def allowed_language():
    return {"eng", "ara", "eng+ara"}
