import hashlib
import re
from collections import defaultdict
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from core.analyzers.secret_detector import detect_secret_patterns
from dataset_exporter import redact_text


class StaticJavaScriptAnalyzer:
    VERSION = "1.1"
    MAX_SOURCE_BYTES = 2_000_000
    URL_PATTERN = re.compile(
        r"""(?:"|')((?:https?://|/)[^"'\\\s]{1,2048})(?:"|')""",
        re.IGNORECASE,
    )
    ROUTE_PATTERN = re.compile(
        r"""(?:"|')((?:/api/|/v\d+/)[A-Za-z0-9_./{}:-]{1,256})(?:"|')""",
        re.IGNORECASE,
    )

    def analyze_text(self, source, source_name="local JavaScript"):
        if not isinstance(source, str):
            raise ValueError("محتوى JavaScript يجب أن يكون نصاً.")
        source_bytes = source.encode("utf-8")
        if len(source_bytes) > self.MAX_SOURCE_BYTES:
            raise ValueError("ملف JavaScript يتجاوز الحد الأقصى للتحليل المحلي.")
        candidates = defaultdict(
            lambda: {
                "kinds": set(),
                "lines": set(),
                "parameter_names": set(),
            }
        )

        def record(value, kind, offset):
            safe_value = redact_text(value)
            entry = candidates[safe_value]
            entry["kinds"].add(kind)
            entry["lines"].add(source.count("\n", 0, offset) + 1)
            try:
                parameters = parse_qsl(
                    urlsplit(value).query[:16_384],
                    keep_blank_values=True,
                    max_num_fields=100,
                )
            except ValueError:
                parameters = []
            entry["parameter_names"].update(
                name[:128]
                for name, _value in parameters
                if re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,128}", name)
            )

        for match in self.URL_PATTERN.finditer(source):
            value = match.group(1)
            if value.startswith("/"):
                record(value, "route", match.start(1))
                continue
            parsed = urlsplit(value)
            if parsed.scheme in {"http", "https"} and parsed.hostname:
                record(value, "url", match.start(1))
        for match in self.ROUTE_PATTERN.finditer(source):
            record(match.group(1), "route", match.start(1))

        evidence = [
            {
                "candidate": candidate,
                "kinds": sorted(details["kinds"]),
                "line_numbers": sorted(details["lines"]),
                "parameter_names": sorted(details["parameter_names"]),
            }
            for candidate, details in sorted(candidates.items())
        ]
        endpoint_candidates = []
        for item in evidence:
            if not set(item["kinds"]).intersection({"url", "route"}):
                continue
            endpoint_candidates.append({
                "candidate": item["candidate"],
                "kinds": item["kinds"],
                "line_numbers": item["line_numbers"],
                "parameter_names": item["parameter_names"],
            })
        return {
            "source": Path(source_name).name,
            "source_sha256": hashlib.sha256(source_bytes).hexdigest(),
            "analyzer_version": self.VERSION,
            "urls": sorted(
                item["candidate"]
                for item in evidence
                if "url" in item["kinds"]
            ),
            "route_candidates": sorted(
                item["candidate"]
                for item in evidence
                if "route" in item["kinds"]
            ),
            "evidence": evidence,
            "endpoint_candidates": endpoint_candidates,
            "parameter_names": sorted({
                parameter
                for endpoint in endpoint_candidates
                for parameter in endpoint["parameter_names"]
            }),
            "front_end_routes": sorted(
                item["candidate"]
                for item in evidence
                if "route" in item["kinds"]
            ),
            "secret_pattern_candidates": detect_secret_patterns(source),
            "network_requests_made": 0,
            "verification_status": "unverified_static_candidates",
            "warning": "تحليل ساكن محلي؛ لا يثبت وجود ثغرة أو تصريح.",
        }

    def analyze_file(self, path):
        source_path = Path(path)
        if source_path.suffix.lower() not in {".js", ".mjs", ".cjs"}:
            raise ValueError("يسمح بملفات JS/MJS/CJS فقط.")
        if (
            not source_path.is_file()
            or source_path.stat().st_size > self.MAX_SOURCE_BYTES
        ):
            raise ValueError("ملف JavaScript غير موجود أو كبير جداً.")
        text = source_path.read_text(encoding="utf-8", errors="replace")
        return self.analyze_text(text, source_path.name)
