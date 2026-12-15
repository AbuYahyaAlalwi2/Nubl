import io
import re


MAX_TEXT_BYTES = 10 * 1024 * 1024
MAX_SCAN_LINES = 100_000
MAX_DETECTIONS = 500
PATTERNS = (
    ("credential_assignment", re.compile(
        r"(?i)\b(?:api[_-]?key|access[_-]?token|token|client[_-]?secret|"
        r"password|authorization|cookie)\b\s*['\"]?\s*[:=]\s*['\"]?[^\s'\"&,;}]{6,}"
    )),
    ("bearer_token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{8,}")),
    ("jwt_like", re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
    )),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("private_key_marker", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("api_key_prefix", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)


def detect_secret_patterns(text):
    if not isinstance(text, str):
        raise ValueError("نص التحليل مطلوب.")
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("النص يتجاوز الحد الأقصى للتحليل المحلي.")
    detections = set()
    for line_number, line in enumerate(io.StringIO(text), 1):
        if line_number > MAX_SCAN_LINES:
            raise ValueError("عدد أسطر الملف يتجاوز الحد الأقصى للتحليل.")
        for category, pattern in PATTERNS:
            if pattern.search(line):
                detections.add((category, line_number))
                if len(detections) > MAX_DETECTIONS:
                    raise ValueError("عدد أنماط الأسرار يتجاوز الحد الأقصى للتحليل.")
    return [
        {"category": category, "line_number": line_number}
        for category, line_number in sorted(detections)
    ]
