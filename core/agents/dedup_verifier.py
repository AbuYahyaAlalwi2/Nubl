import hashlib
import re
import sqlite3

from core.agents.audit_utils import audit_agent_operation
from core.agents.deduplicator import LocalDeduplicator
from core.agents.policy_scope_guard import ImportedPolicyScopeAgent
from dataset_exporter import redact_text


class PendingFindingVerifier:
    VERSION = "1.0"
    MAX_RECORDS = 5_000
    MAX_RESPONSE_BYTES = 1_000_000

    def __init__(self, deduplicator=None, scope_agent=None):
        self.deduplicator = deduplicator or LocalDeduplicator()
        self.scope_agent = scope_agent or ImportedPolicyScopeAgent()

    def quarantine_program_imports(self, db, program_id):
        payload = {"program_id": program_id}
        try:
            scope_result = self.scope_agent.assess_program_imports(db, program_id)
            scope_by_record = {}
            for record in (
                scope_result["eligible_records"]
                + scope_result["isolated_out_of_scope"]
                + scope_result["review_required"]
            ):
                scope_by_record[record["record_id"]] = record["scope_decision"]["status"]

            records = db.scan_import_records(
                program_id=program_id,
                limit=self.MAX_RECORDS,
            )
            existing = db.pending_findings(program_id=program_id, limit=5_000)
            seen = {
                item["fingerprint"]: "pending:{}".format(item["id"])
                for item in existing
            }
            inserted = []
            counts = {
                "pending": 0,
                "duplicate": 0,
                "generic_response": 0,
                "out_of_scope": 0,
                "unscoped": 0,
            }
            for record in records:
                fingerprint = self.deduplicator.fingerprint(record)
                scope_status = scope_by_record.get(
                    record["record_id"],
                    "not_assessed",
                )
                duplicate_of = seen.get(fingerprint)
                if record.get("duplicate") and not duplicate_of:
                    duplicate_of = "import:{}".format(record["source_import_id"])
                generic = self._identical_saved_responses(record)
                if scope_status == "excluded":
                    status = "out_of_scope"
                    reason = "عُزلت النتيجة لأنها تطابق استثناءً أو أصلاً خارج النطاق."
                elif scope_status != "recorded_in_scope":
                    status = "unscoped"
                    reason = "لم تثبت مطابقة الأصل لنطاق مسجل؛ تتطلب مراجعة ولا تدخل التحليل."
                elif duplicate_of:
                    status = "duplicate"
                    reason = "بصمة النتيجة تطابق سجلاً محجوراً أو مستورداً سابقاً."
                elif generic:
                    status = "generic_response"
                    reason = "استجابتَا الأساس والاختبار المحفوظتان متطابقتان."
                else:
                    status = "pending"
                    reason = (
                        "اشتباه محلي غير مؤكد؛ لا يُضاف إلى النتائج النهائية "
                        "ويحتاج مراجعة بشرية."
                    )

                score = self._confidence_score(record, scope_status, generic)
                confidence = "low" if score < 0.4 else "medium"
                evidence_hashes = self._evidence_hashes(record)
                pending_id = db.add_pending_finding(
                    program_id=program_id,
                    source_import_id=record["source_import_id"],
                    record=record,
                    fingerprint=fingerprint,
                    confidence_score=score,
                    confidence=confidence,
                    status=status,
                    reason=reason,
                    evidence_hashes=evidence_hashes,
                    related_item=duplicate_of or "",
                )
                inserted.append({
                    "id": pending_id,
                    "fingerprint": fingerprint,
                    "status": status,
                    "confidence_score": score,
                    "confidence": confidence,
                    "scope_status": scope_status,
                })
                counts[status] += 1
                seen.setdefault(fingerprint, "pending:{}".format(pending_id))

            result = {
                "program_id": program_id,
                "quarantined": inserted,
                "counts": counts,
                "final_findings_created": 0,
                "network_requests_made": 0,
            }
            hashes = audit_agent_operation(
                db,
                "dedup_verifier",
                self.VERSION,
                "deduplicate_and_quarantine",
                {
                    **payload,
                    "source_fingerprints": [
                        record.get("fingerprint", "")
                        for record in records
                    ],
                },
                result,
            )
            result["audit_sha256"] = hashes["output_sha256"]
            return result
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as error:
            audit_agent_operation(
                db,
                "dedup_verifier",
                self.VERSION,
                "deduplicate_and_quarantine",
                payload,
                {"error_type": type(error).__name__},
                status="failed",
            )
            raise

    def _identical_saved_responses(self, record):
        comparison = record.get("saved_response_comparison")
        if isinstance(comparison, dict):
            baseline_hash = comparison.get("baseline_sha256")
            probe_hash = comparison.get("probe_sha256")
            if (
                isinstance(baseline_hash, str)
                and re.fullmatch(r"[a-fA-F0-9]{64}", baseline_hash)
                and isinstance(probe_hash, str)
                and re.fullmatch(r"[a-fA-F0-9]{64}", probe_hash)
                and baseline_hash.lower() == probe_hash.lower()
            ):
                return True
        baseline = record.get("baseline_response")
        probe = record.get("probe_response")
        if not isinstance(baseline, str) or not isinstance(probe, str):
            return False
        if max(
            len(baseline.encode("utf-8")),
            len(probe.encode("utf-8")),
        ) > self.MAX_RESPONSE_BYTES:
            return False
        baseline_digest = hashlib.sha256(
            self._normalize_response(baseline).encode("utf-8")
        ).hexdigest()
        probe_digest = hashlib.sha256(
            self._normalize_response(probe).encode("utf-8")
        ).hexdigest()
        return baseline_digest == probe_digest

    @staticmethod
    def _normalize_response(value):
        normalized = re.sub(
            r"\s+",
            " ",
            redact_text(value),
        ).strip().casefold()
        return normalized[:PendingFindingVerifier.MAX_RESPONSE_BYTES]

    @staticmethod
    def _confidence_score(record, scope_status, generic_response):
        if scope_status != "recorded_in_scope" or generic_response:
            return 0.05
        score = 0.2
        comparison = record.get("saved_response_comparison")
        responses_differ = (
            isinstance(comparison, dict)
            and comparison.get("status") == "different"
            and isinstance(comparison.get("baseline_sha256"), str)
            and re.fullmatch(
                r"[a-fA-F0-9]{64}",
                comparison["baseline_sha256"],
            )
            and isinstance(comparison.get("probe_sha256"), str)
            and re.fullmatch(
                r"[a-fA-F0-9]{64}",
                comparison["probe_sha256"],
            )
            and comparison["baseline_sha256"].lower()
            != comparison["probe_sha256"].lower()
        )
        if responses_differ or (
            record.get("baseline_response") and record.get("probe_response")
        ):
            score += 0.2
        if record.get("evidence_sha256"):
            score += 0.1
        severity = str(record.get("severity", "")).casefold()
        if severity in {"medium", "high", "critical"}:
            score += 0.1
        return min(score, 0.69)

    @staticmethod
    def _evidence_hashes(record):
        values = record.get("evidence_hashes", [])
        if isinstance(values, str):
            values = [values]
        comparison = record.get("saved_response_comparison")
        if isinstance(comparison, dict):
            values = list(values) if isinstance(values, list) else []
            values.extend([
                comparison.get("baseline_sha256"),
                comparison.get("probe_sha256"),
            ])
        if not isinstance(values, list):
            return []
        return [
            item.lower()
            for item in values
            if isinstance(item, str)
            and re.fullmatch(r"[a-fA-F0-9]{64}", item)
        ][:20]


DedupVerifier = PendingFindingVerifier
