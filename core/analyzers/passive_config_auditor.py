import hashlib
import json

from core.analyzers.passive_auditor import PassiveHeaderAuditor


class PassiveConfigAuditor:
    VERSION = "1.0"

    def __init__(self, db=None):
        self.db = db
        self._auditor = PassiveHeaderAuditor()

    def audit(self, headers):
        result = self._auditor.audit(headers)
        if self.db is not None:
            normalized = self._auditor.normalize_headers(headers)
            serialized = json.dumps(
                normalized,
                ensure_ascii=False,
                sort_keys=True,
            ).encode("utf-8")
            source_hash = hashlib.sha256(serialized).hexdigest()
            self.db.record_audit(
                "analyze",
                "saved_http_headers",
                source_hash,
                json.dumps(
                    {
                        "source_sha256": source_hash,
                        "candidate_categories": sorted({
                            item["category"]
                            for item in result["candidates"]
                        }),
                        "network_requests_made": 0,
                    },
                    ensure_ascii=False,
                    sort_keys=True,
                ),
            )
        return result
