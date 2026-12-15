import hashlib
import json
from datetime import UTC, datetime
from typing import Any


class LocalPlanComposer:
    """Builds an auditable plan for saved, local Nubl data only."""

    VERSION = "1.0"
    MAX_ASSETS = 5_000
    MAX_IMPORTS = 5_000
    MAX_ANALYSES = 1_000
    MAX_PENDING = 5_000

    def compose(self, db: Any, program_id: int) -> dict[str, Any]:
        if (
            isinstance(program_id, bool)
            or not isinstance(program_id, int)
            or program_id < 1
        ):
            raise ValueError("معرّف البرنامج غير صالح.")

        program = next(
            (row for row in db.programs() if row["id"] == program_id),
            None,
        )
        if program is None:
            raise ValueError("البرنامج غير موجود.")

        policies = db.policies(program_id)
        assets = [row for row in db.assets() if row["program_id"] == program_id][
            : self.MAX_ASSETS
        ]
        imports = db.scan_imports(program_id=program_id, limit=self.MAX_IMPORTS)
        analyses = db.analysis_artifacts(
            program_id,
            limit=self.MAX_ANALYSES,
        )
        pending = db.pending_findings(
            program_id=program_id,
            limit=self.MAX_PENDING,
        )

        scope = {
            "in_scope": self._asset_values(assets, "in_scope"),
            "excluded": self._asset_values(assets, "out_of_scope"),
            "ambiguous": self._asset_values(assets, "review"),
        }
        policy_hash = policies[0]["sha256"] if policies else ""
        actions = self._local_actions(
            bool(policies),
            len(imports),
            len(analyses),
            len(pending),
        )
        risk_notes = [
            "الشبكة معطّلة في هذه الخطة؛ لا تُرسل طلبات ولا تُشغّل أدوات خارجية."
        ]
        if not policies:
            risk_notes.append("لا توجد سياسة محفوظة؛ مراجعة السياسة غير متاحة.")
        if scope["excluded"]:
            risk_notes.append(
                "{} أصل خارج النطاق معزول عن مهام الخطة.".format(len(scope["excluded"]))
            )
        if scope["ambiguous"]:
            risk_notes.append(
                "{} أصل قيد المراجعة مستبعد من مهام الخطة.".format(
                    len(scope["ambiguous"])
                )
            )
        if not imports and not analyses and not pending:
            risk_notes.append("لا توجد بيانات مستوردة أو نتائج محلية للمراجعة.")

        input_summary = {
            "program_id": program_id,
            "policy_sha256": policy_hash,
            "scope_counts": {key: len(values) for key, values in scope.items()},
            "imports": len(imports),
            "analyses": len(analyses),
            "pending_findings": len(pending),
        }
        input_sha256 = self._sha256(input_summary)
        plan = {
            "schema_version": 1,
            "program_id": program_id,
            "program_name": program["name"],
            "generated_at": datetime.now(UTC)
            .isoformat(timespec="seconds")
            .replace("+00:00", "Z"),
            "policy_sha256": policy_hash,
            "scope": scope,
            "local_data": {
                "imports": len(imports),
                "analyses": len(analyses),
                "pending_findings": len(pending),
            },
            "actions": actions,
            "network_enabled": False,
            "risk_notes": risk_notes,
            "approve_action": "review_local_data",
            "input_sha256": input_sha256,
        }
        plan["plan_sha256"] = self._sha256(plan)
        db.record_audit(
            "compose",
            "local_review_plan",
            program_id,
            json.dumps(
                {
                    "version": self.VERSION,
                    "input_sha256": input_sha256,
                    "plan_sha256": plan["plan_sha256"],
                    "action_count": len(actions),
                    "network_enabled": False,
                },
                sort_keys=True,
                separators=(",", ":"),
            ),
        )
        return plan

    @staticmethod
    def _asset_values(assets: list[dict[str, Any]], status: str) -> list[str]:
        return sorted(
            {row["value"] for row in assets if row["status"] == status},
            key=str.casefold,
        )

    @staticmethod
    def _local_actions(
        has_policy: bool,
        import_count: int,
        analysis_count: int,
        pending_count: int,
    ) -> list[dict[str, str]]:
        actions = []
        if has_policy:
            actions.append(
                {
                    "tool": "analyze_saved_policy",
                    "reason": "قراءة نص السياسة المحفوظ في SQLite فقط؛ دون اتصال شبكي.",
                }
            )
        if import_count:
            actions.append(
                {
                    "tool": "assess_imported_scope",
                    "reason": "تقييم سجلات الاستيراد المحفوظة ومطابقتها محلياً.",
                }
            )
        if has_policy and analysis_count:
            actions.append(
                {
                    "tool": "analyze_policy_contradictions",
                    "reason": "مقارنة السياسة بالتحليلات المحلية المحفوظة فقط.",
                }
            )
        if pending_count:
            actions.append(
                {
                    "tool": "list_pending_findings",
                    "reason": "مراجعة النتائج المحجورة المحفوظة دون إعادة اختبارها.",
                }
            )
        return actions

    @staticmethod
    def _sha256(value: dict[str, Any]) -> str:
        encoded = json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()
