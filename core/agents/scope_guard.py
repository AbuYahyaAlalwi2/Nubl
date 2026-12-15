import ipaddress
from urllib.parse import urlsplit

from dataset_exporter import redact_text
from recon_adapters import PolicyRangeAdapter


class PolicyScopeGuard:
    VERSION = "1.0"

    def prepare_program_context(self, program_id, db):
        if isinstance(program_id, bool) or not isinstance(program_id, int):
            raise ValueError("معرّف البرنامج غير صالح.")
        if not any(item["id"] == program_id for item in db.programs()):
            raise ValueError("البرنامج غير موجود.")
        assets = [
            item for item in db.assets()
            if item["program_id"] == program_id
        ]
        policies = db.policies(program_id)
        exclusions = []
        policy_too_large = False
        if policies:
            content = policies[0]["content"]
            if len(content.encode("utf-8")) <= 2_000_000:
                extracted = PolicyRangeAdapter().extract(content)
                exclusions = extracted.get("excluded", [])
            else:
                policy_too_large = True
        return {
            "program_id": program_id,
            "assets": assets,
            "exclusions": exclusions,
            "policy_too_large": policy_too_large,
        }

    def check_url(self, program_id, url, db, context=None):
        if context is None:
            context = self.prepare_program_context(program_id, db)
        elif context.get("program_id") != program_id:
            raise ValueError("سياق النطاق لا يطابق البرنامج.")
        if not isinstance(url, str) or len(url) > 4096:
            raise ValueError("الرابط غير صالح أو طويل جداً.")
        try:
            parsed = urlsplit(url.strip())
            host = self._normalize_host(parsed.hostname or "")
            port = parsed.port
        except ValueError as error:
            raise ValueError("الرابط أو المنفذ غير صالح.") from error
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not host
            or parsed.username
            or parsed.password
            or (port is not None and not 1 <= port <= 65535)
        ):
            raise ValueError("يقبل المدقق روابط HTTP/HTTPS صالحة فقط.")

        path = parsed.path or "/"
        matching_assets = [
            item for item in context["assets"]
            if self._asset_matches(item, host, path, port)
        ]

        exclusions = context["exclusions"]
        policy_too_large = context["policy_too_large"]
        excluded = any(
            self._candidate_matches(value, host, path, port)
            for value in exclusions
        )

        matching_statuses = {item["status"] for item in matching_assets}
        if excluded or "out_of_scope" in matching_statuses:
            status = "excluded"
            reason = "الأصل يطابق استثناءً أو سجلاً خارج النطاق."
        elif "review" in matching_statuses or policy_too_large:
            status = "review_required"
            reason = (
                "السياسة المحفوظة كبيرة للتحليل الآمن؛ يلزم فحص يدوي."
                if policy_too_large
                else "الأصل مسجل لكنه يحتاج مراجعة بشرية."
            )
        elif "in_scope" in matching_statuses:
            status = "recorded_in_scope"
            reason = "الأصل مطابق لسجل نطاق محلي؛ يلزم التحقق من التصريح."
        else:
            status = "not_listed"
            reason = "لم يُعثر على تطابق في سجل النطاق المحلي."

        return {
            "status": status,
            "reason": reason,
            "matched_assets": [
                {
                    "id": item["id"],
                    "kind": item["kind"],
                    "value": redact_text(item["value"]),
                    "status": item["status"],
                }
                for item in matching_assets[:50]
            ],
            "matched_assets_total": len(matching_assets),
            "policy_exclusion_match": excluded,
            "policy_analysis_limited": policy_too_large,
            "authorization_confirmed": False,
            "human_review_required": True,
            "network_requests_made": 0,
        }

    @classmethod
    def _asset_matches(cls, asset, host, path, port=None):
        value = asset["value"].strip()
        wildcard = value.startswith("*.")
        if wildcard:
            value = value[2:]
        try:
            parsed = urlsplit(value if "://" in value else "//" + value)
            asset_host = cls._normalize_host(parsed.hostname or "")
            asset_port = parsed.port
        except ValueError:
            return False
        if parsed.username or parsed.password:
            return False
        if not asset_host:
            return False
        if wildcard:
            host_match = host.endswith("." + asset_host)
        else:
            host_match = host == asset_host
        if not host_match:
            return False
        if asset_port is not None and asset_port != port:
            return False
        asset_path = parsed.path or "/"
        if asset_path.endswith("/*"):
            asset_path = asset_path[:-1]
        if asset_path in {"", "/"}:
            return True
        prefix = asset_path.rstrip("/")
        return path == prefix or path.startswith(prefix + "/")

    @classmethod
    def _candidate_matches(cls, value, host, path, port=None):
        if not isinstance(value, str):
            return False
        value = value.strip()
        if not value:
            return False
        return cls._asset_matches(
            {"value": value, "kind": "domain", "status": "out_of_scope"},
            host,
            path,
            port,
        )

    @staticmethod
    def _normalize_host(host):
        host = host.strip().rstrip(".").lower()
        if not host:
            return ""
        try:
            return ipaddress.ip_address(host).compressed
        except ValueError:
            try:
                return host.encode("idna").decode("ascii")
            except UnicodeError:
                return ""
