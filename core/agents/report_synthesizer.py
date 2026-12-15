from dataset_exporter import redact_text
from core.agents.audit_utils import audit_agent_operation
from core.agents.scope_guard import PolicyScopeGuard


class LocalReportSynthesizer:
    VERSION = "1.1"

    def draft_program_report(self, db, program_id):
        programs = {
            item["id"]: item for item in db.programs()
        }
        program = programs.get(program_id)
        if program is None:
            audit_agent_operation(
                db,
                "report_synthesizer",
                self.VERSION,
                "draft_report",
                {"program_id": program_id},
                {"error_type": "ValueError"},
                status="failed",
            )
            raise ValueError("البرنامج غير موجود.")
        candidates = [
            item for item in db.findings()
            if item["program_id"] == program_id
            and item["status"] in {"verified", "reported"}
        ]
        scope_guard = PolicyScopeGuard()
        scope_context = scope_guard.prepare_program_context(program_id, db)
        findings = []
        excluded_count = 0
        for finding in candidates:
            scope_reference = finding.get("scope_reference", "")
            if scope_reference:
                try:
                    scope_status = scope_guard.check_url(
                        program_id,
                        scope_reference,
                        db,
                        context=scope_context,
                    )["status"]
                except ValueError:
                    scope_status = "review_required"
                if scope_status != "recorded_in_scope":
                    excluded_count += 1
                    continue
            findings.append(finding)
        if not findings:
            result = {
                "markdown": (
                    "# مسودة تقرير — {}\n\n"
                    "لا توجد نتائج بحالة مراجعة بشرية (verified/reported) "
                    "ومطابقة للنطاق المسجل في قاعدة البيانات."
                ).format(redact_text(program["name"])),
                "included_findings": 0,
                "excluded_out_of_scope_or_unverified": excluded_count,
                "verification_status": "local_draft_human_review_required",
            }
            self._audit(db, program_id, candidates, result)
            return result

        lines = [
            "# مسودة تقرير أمني — {}".format(redact_text(program["name"])),
            "",
            "> مسودة محلية مبنية على الحالات المحفوظة؛ راجع الدليل والنطاق "
            "يدوياً قبل المشاركة.",
            "",
            "## النتائج المدرجة",
        ]
        evidence = {item["id"]: item for item in db.evidence()}
        for index, finding in enumerate(findings, 1):
            lines.extend([
                "",
                "### {}. {}".format(index, redact_text(finding["title"])),
                "",
                "- الحالة المسجلة: {}".format(finding["status"]),
                "- الثقة المسجلة: {}".format(finding["confidence"]),
                "- الوصف: {}".format(
                    redact_text(finding["description"]) or "لا يوجد وصف."
                ),
            ])
            evidence_id = finding.get("evidence_id")
            if evidence_id and evidence_id in evidence:
                item = evidence[evidence_id]
                lines.append(
                    "- الدليل المحلي: {} — SHA-256 `{}`".format(
                        redact_text(item["file_name"]), item["sha256"]
                    )
                )
            else:
                lines.append("- الدليل المحلي: غير مرتبط.")
        result = {
            "markdown": "\n".join(lines),
            "included_findings": len(findings),
            "excluded_out_of_scope_or_unverified": excluded_count,
            "verification_status": "local_draft_human_review_required",
        }
        self._audit(db, program_id, candidates, result)
        return result

    def _audit(self, db, program_id, findings, result=None):
        hashes = audit_agent_operation(
            db,
            "report_synthesizer",
            self.VERSION,
            "draft_report",
            {
                "program_id": program_id,
                "findings": [
                    {
                        "id": item["id"],
                        "evidence_hash": item.get("evidence_hash", ""),
                        "scope_reference": item.get("scope_reference", ""),
                    }
                    for item in findings
                ],
            },
            result or {},
        )
        if result is not None:
            result["audit_sha256"] = hashes["output_sha256"]
