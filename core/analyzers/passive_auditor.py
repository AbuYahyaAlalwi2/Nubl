import re


class PassiveHeaderAuditor:
    VERSION = "1.0"
    MAX_HEADERS = 100

    def audit(self, headers):
        normalized = self._normalize_headers(headers)
        candidates = []

        allow_origin = normalized.get("access-control-allow-origin", [])
        allow_credentials = normalized.get(
            "access-control-allow-credentials", []
        )
        if any(value.strip() == "*" for value in allow_origin):
            candidates.append(self._candidate(
                "cors_wildcard_origin",
                "CORS يسمح بأصل عام",
                "ترويسة Access-Control-Allow-Origin تحتوي على *.",
                "medium",
            ))
        if (
            any(value.strip().lower() == "true" for value in allow_credentials)
            and any(value.strip() == "*" for value in allow_origin)
        ):
            candidates.append(self._candidate(
                "cors_wildcard_with_credentials",
                "إعداد CORS يحتاج مراجعة",
                "ترويسات CORS تجمع بين أصل عام وبيانات اعتماد؛ تحقق من السلوك الفعلي.",
                "medium",
            ))

        csp_values = normalized.get("content-security-policy", [])
        if not csp_values:
            candidates.append(self._candidate(
                "missing_csp",
                "ترويسة CSP غير موجودة",
                "لم تُحفظ ترويسة Content-Security-Policy لهذه الاستجابة.",
                "low",
            ))
        else:
            unsafe_directives = sorted({
                directive
                for value in csp_values
                for directive in ("'unsafe-inline'", "'unsafe-eval'")
                if directive in value.lower()
            })
            if unsafe_directives:
                candidates.append(self._candidate(
                    "csp_unsafe_directive",
                    "توجيه CSP يحتاج مراجعة",
                    "عُثر على توجيه ضعيف: {}.".format(
                        ", ".join(unsafe_directives)
                    ),
                    "low",
                ))

        for cookie in normalized.get("set-cookie", [])[:self.MAX_HEADERS]:
            flags = {
                part.strip().split("=", 1)[0].lower()
                for part in cookie.split(";")[1:]
            }
            missing = [
                flag for flag in ("secure", "httponly", "samesite")
                if flag not in flags
            ]
            if missing:
                candidates.append(self._candidate(
                    "cookie_flags_missing",
                    "خصائص Cookie تحتاج مراجعة",
                    "ترويسة Set-Cookie تفتقد: {}. لم تُحفظ قيمة Cookie."
                    .format(", ".join(missing)),
                    "low",
                ))

        return {
            "analyzer_version": self.VERSION,
            "network_requests_made": 0,
            "verification_status": "unverified_saved_headers",
            "candidates": candidates,
        }

    @staticmethod
    def normalize_headers(headers):
        if isinstance(headers, dict):
            items = list(headers.items())[:PassiveHeaderAuditor.MAX_HEADERS]
        elif isinstance(headers, list):
            items = (
                (item.get("name"), item.get("value"))
                for item in headers[:PassiveHeaderAuditor.MAX_HEADERS]
                if isinstance(item, dict)
            )
        else:
            raise ValueError("الترويسات يجب أن تكون object أو قائمة HAR.")

        normalized = {}
        for name, value in items:
            if not isinstance(name, str) or not isinstance(value, str):
                continue
            if not re.fullmatch(r"[A-Za-z0-9-]{1,128}", name):
                continue
            normalized.setdefault(name.lower(), []).append(value[:16_384])
        return normalized

    @staticmethod
    def _normalize_headers(headers):
        return PassiveHeaderAuditor.normalize_headers(headers)

    @staticmethod
    def _candidate(code, title, description, confidence):
        return {
            "category": code,
            "title": title,
            "description": description,
            "confidence": confidence,
            "status": "candidate",
            "verification_status": "needs_human_review",
        }
