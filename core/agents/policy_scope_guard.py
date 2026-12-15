import sqlite3
from urllib.parse import urlsplit

from core.agents.audit_utils import audit_agent_operation
from core.agents.scope_guard import PolicyScopeGuard as UrlScopeGuard


class PolicyScopeGuardAgent:
    VERSION = "1.0"
    MAX_RECORDS = 5_000

    def __init__(self, scope_guard=None):
        self.scope_guard = scope_guard or UrlScopeGuard()

    def assess_program_imports(self, db, program_id):
        payload = {"program_id": program_id}
        try:
            context = self.scope_guard.prepare_program_context(program_id, db)
            records = db.scan_import_records(
                program_id=program_id,
                limit=self.MAX_RECORDS,
            )
            eligible = []
            isolated = []
            needs_review = []
            preview = []
            for record in records:
                assessment = self._assess_record(
                    record,
                    program_id,
                    db,
                    context,
                )
                item = {
                    key: record.get(key)
                    for key in (
                        "record_id",
                        "import_id",
                        "source_import_id",
                        "fingerprint",
                    )
                }
                item["scope_decision"] = assessment
                item["eligible_for_analysis"] = assessment["status"] == "recorded_in_scope"
                if len(preview) < 50:
                    preview.append({
                        "record_id": record.get("record_id"),
                        "fingerprint": record.get("fingerprint", ""),
                        "title": str(record.get("title", ""))[:200],
                        "category": str(record.get("category", ""))[:128],
                        "location": str(record.get("location", ""))[:512],
                        "status": assessment["status"],
                    })
                if assessment["status"] == "recorded_in_scope":
                    eligible.append(item)
                elif assessment["status"] == "excluded":
                    isolated.append(item)
                else:
                    needs_review.append(item)

            result = {
                "program_id": program_id,
                "eligible_records": eligible,
                "isolated_out_of_scope": isolated,
                "review_required": needs_review,
                "records_preview": preview,
                "counts": {
                    "eligible": len(eligible),
                    "isolated_out_of_scope": len(isolated),
                    "review_required": len(needs_review),
                    "total": len(records),
                },
                "authorization_confirmed": False,
                "network_requests_made": 0,
            }
            audit_hashes = audit_agent_operation(
                db,
                "policy_scope_guard",
                self.VERSION,
                "scope_filter",
                {
                    **payload,
                    "source_fingerprints": [
                        item.get("fingerprint", "")
                        for item in records
                    ],
                },
                {
                    "records": [
                        {
                            "fingerprint": item.get("fingerprint", ""),
                            "status": item["scope_decision"]["status"],
                        }
                        for item in eligible + isolated + needs_review
                    ],
                    "counts": result["counts"],
                },
            )
            result["audit_sha256"] = audit_hashes["output_sha256"]
            return result
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as error:
            audit_agent_operation(
                db,
                "policy_scope_guard",
                self.VERSION,
                "scope_filter",
                payload,
                {"error_type": type(error).__name__},
                status="failed",
            )
            raise

    def _assess_record(self, record, program_id, db, context):
        location = record.get("location", "")
        if not isinstance(location, str) or not location:
            return self._decision(
                "not_assessed",
                "لا يوجد رابط أو أصل يمكن مطابقته مع سجل النطاق.",
            )
        try:
            parsed = urlsplit(location)
        except ValueError:
            return self._decision(
                "review_required",
                "صيغة الموقع غير صالحة وتحتاج مراجعة.",
            )
        if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
            return self._decision(
                "not_assessed",
                "الموقع مسار محلي بلا أصل؛ لا يمكن إثبات مطابقته.",
            )
        try:
            return self.scope_guard.check_url(
                program_id,
                location,
                db,
                context=context,
            )
        except ValueError:
            return self._decision(
                "review_required",
                "تعذر التحقق من الموقع آلياً؛ يلزم فحص يدوي.",
            )

    @staticmethod
    def _decision(status, reason):
        return {
            "status": status,
            "reason": reason,
            "authorization_confirmed": False,
            "human_review_required": True,
            "network_requests_made": 0,
        }


ImportedPolicyScopeAgent = PolicyScopeGuardAgent
PolicyScopeGuard = PolicyScopeGuardAgent
