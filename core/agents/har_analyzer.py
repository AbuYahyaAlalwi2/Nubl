import re
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from core.analyzers.passive_config_auditor import PassiveConfigAuditor
from core.analyzers.secret_detector import detect_secret_patterns
from dataset_exporter import redact_text


MAX_HAR_ENTRIES = 5_000
MAX_HAR_OBSERVATIONS = 5_000


class LocalHarAnalyzer:
    VERSION = "1.0"

    def __init__(self, header_auditor=None):
        self.header_auditor = header_auditor or PassiveConfigAuditor()

    def analyze(self, document, raw_text=""):
        if not isinstance(document, dict):
            raise ValueError("بنية HAR يجب أن تكون JSON object.")
        log = document.get("log")
        if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
            raise ValueError("ملف HAR لا يحتوي على log.entries صالح.")
        entries = log["entries"]
        if len(entries) > MAX_HAR_ENTRIES:
            raise ValueError("ملف HAR يتجاوز حد عدد الطلبات.")

        observations = []
        secret_detections = detect_secret_patterns(raw_text) if raw_text else []
        endpoints = []
        for index, entry in enumerate(entries):
            if not isinstance(entry, dict):
                continue
            request = entry.get("request") or {}
            response = entry.get("response") or {}
            if not isinstance(request, dict) or not isinstance(response, dict):
                continue
            url = request.get("url")
            if not isinstance(url, str):
                continue
            safe_url, parameter_names = self._safe_url(url)
            method = request.get("method", "")
            method = (
                method.upper()
                if isinstance(method, str)
                and re.fullmatch(r"[A-Za-z]{1,12}", method)
                else "UNKNOWN"
            )
            status = response.get("status")
            status = status if isinstance(status, int) and 100 <= status <= 599 else None
            request_headers = request.get("headers", [])
            response_headers = response.get("headers", [])
            endpoint = {
                "entry_index": index,
                "url": safe_url,
                "method": method,
                "status_code": status,
                "query_parameter_names": parameter_names,
                "request_header_names": self._header_names(request_headers),
                "response_header_names": self._header_names(response_headers),
            }
            endpoints.append(endpoint)
            observations.append({
                "category": "har_endpoint",
                "title": "نقطة نهاية مرصودة في HAR",
                "description": "طريقة {}، الحالة {}، أسماء معاملات الاستعلام: {}."
                .format(
                    method,
                    status if status is not None else "غير متاحة",
                    ", ".join(parameter_names) or "لا توجد",
                ),
                "location": safe_url,
                "confidence": "low",
                "status": "candidate",
            })
            audit = self.header_auditor.audit(response_headers)
            for candidate in audit["candidates"]:
                observations.append({
                    **candidate,
                    "location": safe_url,
                    "entry_index": index,
                })
                if len(observations) > MAX_HAR_OBSERVATIONS:
                    raise ValueError("عدد نتائج تحليل HAR يتجاوز الحد الأقصى.")
            if len(observations) > MAX_HAR_OBSERVATIONS:
                raise ValueError("عدد نتائج تحليل HAR يتجاوز الحد الأقصى.")
            secret_text = self._secret_text(request_headers, response_headers)
            for detection in detect_secret_patterns(secret_text):
                observations.append({
                    "category": "possible_secret_in_har",
                    "title": "نمط سر محتمل في HAR",
                    "description": (
                        "كُشف نمط {} في بيانات الترويسات؛ القيمة الأصلية "
                        "لم تُعرض أو تُحفظ."
                    ).format(detection["category"]),
                    "location": safe_url,
                    "entry_index": index,
                    "confidence": "low",
                    "status": "candidate",
                })
                if len(observations) > MAX_HAR_OBSERVATIONS:
                    raise ValueError("عدد نتائج تحليل HAR يتجاوز الحد الأقصى.")

        for detection in secret_detections:
            observations.append({
                "category": "possible_secret_in_har",
                "title": "نمط سر محتمل في HAR",
                "description": (
                    "كُشف نمط {} قرب السطر {}؛ لم تُعرض القيمة."
                ).format(detection["category"], detection["line_number"]),
                "location": "",
                "confidence": "low",
                "status": "candidate",
            })
            if len(observations) > MAX_HAR_OBSERVATIONS:
                raise ValueError("عدد نتائج تحليل HAR يتجاوز الحد الأقصى.")
        return {
            "analyzer_version": self.VERSION,
            "endpoints": endpoints,
            "observations": observations,
            "network_requests_made": 0,
            "verification_status": "unverified_local_har",
        }

    @staticmethod
    def _safe_url(url):
        if len(url) > 8_192:
            return "[رابط يتجاوز الحد الأقصى]", []
        try:
            parsed = urlsplit(url)
        except ValueError:
            return "[رابط غير صالح]", []
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return "[رابط غير صالح]", []
        try:
            host = parsed.hostname.encode("idna").decode("ascii").lower()
            port = parsed.port
        except (UnicodeError, ValueError):
            return "[رابط غير صالح]", []
        if parsed.username or parsed.password:
            return "[رابط يحوي بيانات اعتماد]", []
        if ":" in host and not host.startswith("["):
            host = "[{}]".format(host)
        netloc = host
        if port is not None and port not in {80, 443}:
            netloc += ":{}".format(port)
        try:
            parameters = parse_qsl(
                parsed.query[:16_384],
                keep_blank_values=True,
                max_num_fields=100,
            )
        except ValueError:
            parameters = []
        names = sorted({
            name[:128]
            for name, _value in parameters
            if isinstance(name, str)
            and re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", name)
        })
        safe_query = "&".join("{}=".format(name) for name in names)
        path = redact_text(parsed.path)[:2048]
        safe_url = urlunsplit((
            parsed.scheme.lower(),
            netloc,
            path,
            safe_query,
            "",
        ))
        return safe_url, names

    @staticmethod
    def _header_names(headers):
        if not isinstance(headers, list):
            return []
        return sorted({
            item["name"].lower()
            for item in headers[:100]
            if isinstance(item, dict)
            and isinstance(item.get("name"), str)
            and re.fullmatch(r"[A-Za-z0-9-]{1,128}", item["name"])
        })

    @staticmethod
    def _secret_text(*header_groups):
        values = []
        for headers in header_groups:
            if not isinstance(headers, list):
                continue
            for item in headers:
                if isinstance(item, dict):
                    name = item.get("name")
                    value = item.get("value")
                    if isinstance(name, str) and isinstance(value, str):
                        values.append("{}: {}".format(name, value[:16_384]))
        return "\n".join(values)
