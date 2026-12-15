from itertools import combinations, islice
import sqlite3
from urllib.parse import urlsplit

from core.agents.audit_utils import audit_agent_operation
from core.agents.scope_guard import PolicyScopeGuard
from dataset_exporter import redact_text


class FindingChainReportAgent:
    VERSION = "1.0"
    MAX_FINDINGS = 1_000

    def __init__(self, scope_guard=None, model_enricher=None):
        self.scope_guard = scope_guard or PolicyScopeGuard()
        self.model_enricher = model_enricher

    def draft_program_chains(
        self,
        db,
        program_id,
        ai_enrichment=False,
        model_enricher=None,
    ):
        payload = {
            "program_id": program_id,
            "ai_enrichment_requested": ai_enrichment is True,
        }
        try:
            if not isinstance(ai_enrichment, bool):
                raise ValueError("خيار إثراء النموذج غير صالح.")
            program_ids = {item["id"] for item in db.programs()}
            if program_id not in program_ids:
                raise ValueError("البرنامج غير موجود.")
            evidence_by_id = {item["id"]: item for item in db.evidence()}
            scope_context = self.scope_guard.prepare_program_context(
                program_id,
                db,
            )
            candidates = [
                item
                for item in db.findings()
                if item["program_id"] == program_id
                and item["status"] in {"verified", "reported"}
                and item.get("severity") in {"low", "medium"}
            ][:self.MAX_FINDINGS]
            grouped = {}
            excluded_count = 0
            for finding in candidates:
                if not finding.get("scope_reference"):
                    excluded_count += 1
                    continue
                scope = self.scope_guard.check_url(
                    program_id,
                    finding["scope_reference"],
                    db,
                    context=scope_context,
                )
                if scope["status"] != "recorded_in_scope":
                    excluded_count += 1
                    continue
                host = self._host(finding["scope_reference"])
                if host:
                    grouped.setdefault(host, []).append(finding)

            chains = []
            for host, findings in sorted(grouped.items()):
                unique_findings = {
                    item["id"]: item for item in findings
                }
                findings = list(unique_findings.values())
                if len(findings) < 2:
                    continue
                # Constructing the pairs provides a deterministic, bounded
                # explanation of which reviewed observations may be related.
                pairs = [
                    [left["id"], right["id"]]
                    for left, right in islice(combinations(findings, 2), 50)
                ]
                evidence_hashes = sorted({
                    evidence_by_id[item["evidence_id"]]["sha256"]
                    for item in findings
                    if item.get("evidence_id") in evidence_by_id
                })
                chains.append({
                    "scope": host,
                    "finding_ids": [item["id"] for item in findings],
                    "finding_pairs": pairs,
                    "evidence_sha256": evidence_hashes,
                    "severity": "medium" if any(
                        item["severity"] == "medium" for item in findings
                    ) else "low",
                    "verification_status": (
                        "potential_chain_human_review_required"
                    ),
                    "description": (
                        "توجد ملاحظات موثقة متعددة على الأصل نفسه؛ "
                        "قد يكون لأثرها المشترك أهمية أكبر، لكن لم يُثبت "
                        "وجود استغلال أو علاقة سببية."
                    ),
                    "passive_verification_steps": [
                        "راجع نسخة السياسة المحفوظة وتطابق النطاق يدوياً.",
                        "قارن الأدلة والاستجابات المحفوظة محلياً فقط.",
                        "لا ترسل طلبات جديدة؛ اطلب مراجعة بشرية قبل اعتماد الأثر.",
                    ],
                    "findings": [
                        {
                            "id": item["id"],
                            "title": redact_text(item["title"]),
                            "description": redact_text(item["description"]),
                            "severity": item["severity"],
                            "status": item["status"],
                        }
                        for item in findings
                    ],
                })

            enrichment = self._enrich_chains(
                ai_enrichment,
                model_enricher or self.model_enricher,
                [
                    item
                    for item in candidates
                    if any(
                        item["id"] in chain["finding_ids"]
                        for chain in chains
                    )
                ],
                chains,
            )
            markdown = self._format_report(program_id, chains)
            result = {
                "program_id": program_id,
                "chains": chains,
                "chain_count": len(chains),
                "excluded_unscoped_findings": excluded_count,
                "markdown": markdown,
                "ai_assisted_notes": enrichment,
                "network_requests_made": enrichment.get(
                    "model_requests_attempted",
                    0,
                ),
                "target_network_requests_made": 0,
                "model_requests_attempted": enrichment.get(
                    "model_requests_attempted",
                    0,
                ),
            }
            hashes = audit_agent_operation(
                db,
                "chain_report_agent",
                self.VERSION,
                "chain_and_report",
                {
                    **payload,
                    "candidate_findings": [
                        {
                            "id": item["id"],
                            "title": item["title"],
                            "description": item["description"],
                            "severity": item.get("severity", "unknown"),
                            "scope_reference": item.get("scope_reference", ""),
                            "evidence_hash": item.get("evidence_hash", ""),
                        }
                        for item in candidates
                    ],
                },
                result,
                network_requests_made=result["network_requests_made"],
            )
            result["audit_sha256"] = hashes["output_sha256"]
            return result
        except (OSError, sqlite3.Error, ValueError, TypeError, KeyError) as error:
            audit_agent_operation(
                db,
                "chain_report_agent",
                self.VERSION,
                "chain_and_report",
                payload,
                {"error_type": type(error).__name__},
                status="failed",
            )
            raise

    @staticmethod
    def _enrich_chains(approved, model_enricher, candidates, chains):
        if not approved:
            return {
                "status": "not_requested",
                "model_requests_attempted": 0,
            }
        if model_enricher is None:
            return {
                "status": "unavailable",
                "reason": "لم يُهيأ مزود إثراء للنموذج.",
                "model_requests_attempted": 0,
            }

        category_counts = {}
        severity_counts = {}
        for finding in candidates:
            severity = finding.get("severity", "unknown")
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
            category = FindingChainReportAgent._finding_category(
                "{} {}".format(
                    finding.get("title", ""),
                    finding.get("description", ""),
                )
            )
            category_counts[category] = category_counts.get(category, 0) + 1
        payload = {
            "finding_count": len(candidates),
            "severity_counts": severity_counts,
            "category_counts": category_counts,
        }
        result = model_enricher("report_drafts", payload)
        if result.get("status") == "completed":
            result["summary"] = (
                "اقتراح AI للمراجعة فقط — لا يثبت علاقة سببية أو أثراً: "
                + result.get("summary", "")
            )
        return result

    @staticmethod
    def _finding_category(value):
        normalized = value.casefold()
        if any(term in normalized for term in ("auth", "login", "مصادقة", "دخول")):
            return "authentication"
        if any(term in normalized for term in ("idor", "access", "permission", "صلاحية")):
            return "access_control"
        if any(term in normalized for term in ("exposure", "leak", "تسريب", "كشف بيانات")):
            return "data_exposure"
        if any(term in normalized for term in ("header", "config", "ترويسة", "إعداد")):
            return "configuration"
        if any(term in normalized for term in ("api", "endpoint", "نقطة نهاية")):
            return "api"
        return "other"

    @staticmethod
    def _host(scope_reference):
        try:
            parsed = urlsplit(scope_reference)
            if parsed.scheme not in {"http", "https"} or not parsed.hostname:
                return ""
            return parsed.hostname.encode("idna").decode("ascii").lower().rstrip(".")
        except (UnicodeError, ValueError):
            return ""

    @staticmethod
    def _format_report(program_id, chains):
        lines = [
            "# مسودة سلاسل نتائج محلية",
            "",
            "البرنامج: {}".format(program_id),
            "",
            "> مرشحات تحليلية فقط؛ لا تثبت علاقة سببية أو استغلالاً. "
            "راجِع السياسة والنطاق والأدلة يدوياً.",
        ]
        if not chains:
            lines.extend(["", "لا توجد سلاسل مؤهلة من نتائج مؤكدة داخل النطاق."])
            return "\n".join(lines)
        for index, chain in enumerate(chains, 1):
            lines.extend([
                "",
                "## سلسلة مرشحة {} — {}".format(index, chain["scope"]),
                "",
                "- الأثر المحتمل: {}".format(chain["description"]),
                "- الشدة التقديرية: {}".format(chain["severity"]),
                "- النتائج: {}".format(", ".join(
                    "#{}".format(item["id"]) for item in chain["findings"]
                )),
                "- بصمات الأدلة: {}".format(
                    ", ".join(chain["evidence_sha256"]) or "لا توجد أدلة مرتبطة"
                ),
                "- التحقق السلبي:",
            ])
            lines.extend(
                "  - {}".format(step)
                for step in chain["passive_verification_steps"]
            )
        return "\n".join(lines)


ChainReportAgent = FindingChainReportAgent
