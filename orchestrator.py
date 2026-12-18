import json
import threading
from dataclasses import dataclass


PERMISSION_ORDER = {
    "passive": 0,
    "active_safe": 1,
    "intrusive": 2,
    "state_change": 3,
}


@dataclass(frozen=True)
class ScopeDecision:
    allowed: bool
    reason: str


class ScopeGuard:
    def validate_asset(self, program_id, asset, db):
        if not isinstance(asset, str) or not asset.strip():
            return ScopeDecision(False, "الأصل مطلوب.")
        if db.integration_scope_blocked(program_id, asset):
            return ScopeDecision(
                False,
                "أوقف التنفيذ لأن مصدر النطاق الخارجي تغيّر أو أصبح غير متاح؛ راجع التفويض يدوياً.",
            )
        for row in db.assets():
            if (
                row["program_id"] == program_id
                and row["value"].strip().lower() == asset.strip().lower()
            ):
                if row["status"] == "in_scope":
                    return ScopeDecision(True, "الأصل داخل النطاق المسجل.")
                if row["status"] == "out_of_scope":
                    return ScopeDecision(False, "الأصل خارج النطاق المسجل.")
                return ScopeDecision(False, "الأصل ما زال قيد المراجعة.")
        return ScopeDecision(False, "الأصل غير مسجل ضمن النطاق.")


class Orchestrator:
    def __init__(
        self,
        db,
        registry,
        stop_event=None,
        human_approval=None,
        active_runner=None,
        state_change_runner=None,
        openclaw_runner=None,
        hf_publisher=None,
    ):
        self.db = db
        self.registry = registry
        self.stop_event = stop_event or threading.Event()
        self.human_approval = human_approval
        self.active_runner = active_runner
        self.state_change_runner = state_change_runner
        self.openclaw_runner = openclaw_runner
        self.hf_publisher = hf_publisher
        self.scope = ScopeGuard()

    def stop(self):
        self.stop_event.set()

    def plan(self, conversation_id, task_type, description, provider="", model=""):
        if not isinstance(description, str) or not description.strip():
            raise ValueError("وصف المهمة مطلوب.")
        plan = {
            "task_type": task_type,
            "description": description[:1000],
            "steps": [
                "فهم الأمر",
                "عرض الخطة",
                "فحص السجل والنطاق",
                "طلب الموافقة عند الحاجة",
                "تنفيذ أدوات Python محددة",
                "حفظ النتائج والأدلة",
                "عرض تقرير مختصر",
            ],
            "permission_model": "passive_by_default",
        }
        return self.db.create_run(
            conversation_id,
            task_type,
            plan,
            provider,
            model,
        )

    def request_human_approval(self, run_id, action_type, scope_reference, reason):
        if self.human_approval is None:
            return False
        approved = bool(self.human_approval(action_type, scope_reference, reason))
        self.db.record_approval(
            run_id,
            action_type,
            scope_reference,
            approved,
            reason,
        )
        return approved

    def execute_passive(self, run_id, tool_name, arguments):
        definition = self.registry.get(tool_name)
        if definition is None:
            raise PermissionError("الأداة غير مسجلة.")
        if definition.permission_level != "passive":
            raise PermissionError("الأداة ليست سلبية؛ يلزم مسار موافقة منفصل.")
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")
        tool_call_id = self.db.add_tool_call(
            run_id,
            tool_name,
            arguments,
            definition.permission_level,
        )
        try:
            result = self.registry.execute(tool_name, arguments, self.stop_event)
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(tool_call_id, "completed", output=result)
        return result

    def execute_human_approved_local(
        self,
        run_id,
        tool_name,
        arguments,
        approved=False,
    ):
        definition = self.registry.get(tool_name)
        if (
            tool_name != "promote_pending_finding"
            or definition is None
            or definition.permission_level != "human_approved_local"
            or approved is not True
        ):
            raise PermissionError("تتطلب هذه العملية موافقة بشرية صريحة.")
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")
        tool_call_id = self.db.add_tool_call(
            run_id,
            tool_name,
            arguments,
            definition.permission_level,
        )
        try:
            result = self.registry.execute(
                tool_name,
                arguments,
                self.stop_event,
                human_approved=True,
            )
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(tool_call_id, "completed", output=result)
        return result

    def execute_with_scope(self, run_id, tool_name, arguments, program_id=None, asset=None):
        if tool_name not in {
            "list_saved_programs",
            "list_saved_assets",
            "list_saved_evidence",
            "list_saved_findings",
            "analyze_saved_policy",
            "check_saved_scope",
            "draft_local_report",
            "list_saved_scan_imports",
            "compare_saved_text_evidence",
            "assess_imported_scope",
            "analyze_policy_contradictions",
            "quarantine_imported_findings",
            "draft_finding_chains",
            "list_pending_findings",
        }:
            raise PermissionError("الأداة غير مدعومة في المنسق.")
        if asset is not None:
            decision = self.scope.validate_asset(program_id, asset, self.db)
            if not decision.allowed:
                raise PermissionError(decision.reason)
        return self.execute_passive(run_id, tool_name, arguments)

    def execute_active_safe(self, run_id, tool_name, arguments, scope_reference):
        from core.runner.active_checks import ACTIVE_CHECKS, quarantine_active_result

        if self.active_runner is None:
            raise PermissionError("طبقة الفحص النشط الآمن غير مهيأة.")
        if tool_name not in ACTIVE_CHECKS:
            raise PermissionError("الفحص النشط الآمن غير معروف.")
        if not isinstance(arguments, dict):
            raise ValueError("مدخلات الفحص النشط غير صالحة.")
        program_id = arguments.get("program_id")
        asset = arguments.get("asset")
        if (
            isinstance(program_id, bool)
            or not isinstance(program_id, int)
            or program_id < 1
        ):
            raise ValueError("معرّف البرنامج مطلوب للفحص النشط.")
        decision = self.scope.validate_asset(program_id, asset, self.db)
        if not decision.allowed:
            raise PermissionError(decision.reason)
        capability = self.active_runner.capability_for(program_id, asset)
        if capability is None:
            raise PermissionError(
                "لا يوجد تصريح موقّع صالح لهذا الأصل؛ أصدر تصريحاً أولاً."
            )
        approved = self.request_human_approval(
            run_id,
            "active_safe",
            scope_reference,
            "فحص نشط آمن غير تدخّلي بطلب واحد على أصل مسجل",
        )
        if not approved:
            self.db.update_run(run_id, "cancelled", "رفض المستخدم الموافقة.")
            raise PermissionError("لم تُمنح موافقة بشرية.")
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")
        tool_call_id = self.db.add_tool_call(
            run_id,
            tool_name,
            arguments,
            "active_safe",
        )
        try:
            result = self.active_runner.run(capability, tool_name)
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(tool_call_id, "completed", output=result)
        pending_ids = quarantine_active_result(self.db, program_id, result)
        result["pending_finding_ids"] = pending_ids
        self.db.record_audit(
            "active_safe_run",
            "run",
            run_id,
            json.dumps(
                {
                    "check": tool_name,
                    "asset": result.get("asset", ""),
                    "capability_id": result.get("capability_id", ""),
                    "technique_class": result.get("technique_class", "active-safe"),
                    "rate_limit": result.get("rate_limit", ""),
                    "requests_made": result.get("requests_made", 0),
                    "pending_finding_ids": pending_ids,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return result

    def execute_tier3(self, run_id, plan, step_id, arguments, scope_reference):
        return self._run_state_operation(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            "tier3",
            independent_approval=False,
        )

    def execute_state_change(self, run_id, plan, step_id, arguments, scope_reference):
        return self._run_state_operation(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            "state-changing",
            independent_approval=True,
        )

    def _run_state_operation(
        self,
        run_id,
        plan,
        step_id,
        arguments,
        scope_reference,
        technique_value,
        *,
        independent_approval,
    ):
        from core.runner.capability import TechniqueClass
        from core.runner.state_change import (
            STATE_OPERATIONS,
            quarantine_state_change_result,
        )

        if self.state_change_runner is None:
            raise PermissionError("طبقة Tier3/تغيير الحالة غير مهيأة.")
        if plan is None or not getattr(plan, "plan_id", ""):
            raise PermissionError("يلزم وجود خطة معتمدة لتنفيذ هذه العملية.")
        technique = TechniqueClass(technique_value)
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise ValueError("الخطوة غير موجودة في الخطة.")
        operation = STATE_OPERATIONS.get(step.tool)
        if operation is None:
            raise PermissionError("العملية المغيّرة للحالة غير معروفة.")
        if operation.technique_class is not technique:
            raise PermissionError("فئة التقنية لا تطابق العملية المطلوبة.")
        if not isinstance(arguments, dict):
            raise ValueError("مدخلات العملية غير صالحة.")
        program_id = arguments.get("program_id")
        asset = arguments.get("asset")
        if (
            isinstance(program_id, bool)
            or not isinstance(program_id, int)
            or program_id < 1
        ):
            raise ValueError("معرّف البرنامج مطلوب.")
        decision = self.scope.validate_asset(program_id, asset, self.db)
        if not decision.allowed:
            raise PermissionError(decision.reason)
        capability = self.state_change_runner.capability_for(
            program_id,
            asset,
            technique,
        )
        if capability is None:
            raise PermissionError(
                "لا يوجد تصريح موقّع صالح لهذه الفئة على هذا الأصل؛ أصدر تصريحاً أولاً."
            )
        human_approved = False
        if independent_approval:
            approved = self.request_human_approval(
                run_id,
                "state_change",
                scope_reference,
                "عملية مغيّرة للحالة قابلة للتراجع على أصل مُدرَج صراحةً فقط",
            )
            if not approved:
                self.db.update_run(run_id, "cancelled", "رفض المستخدم الموافقة المستقلة.")
                raise PermissionError("لم تُمنح موافقة بشرية مستقلة.")
            human_approved = True
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")
        tool_call_id = self.db.add_tool_call(
            run_id,
            step.tool,
            arguments,
            technique_value,
        )
        try:
            result = self.state_change_runner.run(
                plan,
                step_id,
                capability,
                human_approved=human_approved,
                arguments=arguments,
            )
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(tool_call_id, "completed", output=result)
        pending_ids = quarantine_state_change_result(self.db, program_id, result)
        result["pending_finding_ids"] = pending_ids
        self.db.record_audit(
            "state_change_run",
            "run",
            run_id,
            json.dumps(
                {
                    "operation": step.tool,
                    "asset": result.get("asset", ""),
                    "technique_class": result.get("technique_class", technique_value),
                    "capability_id": result.get("capability_id", ""),
                    "rate_limit": result.get("rate_limit", ""),
                    "requests_made": result.get("requests_made", 0),
                    "human_approved": human_approved,
                    "rollback_available": bool(
                        (result.get("rollback") or {}).get("available")
                    ),
                    "pending_finding_ids": pending_ids,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return result

    def rollback_state_change(self, run_id, plan, step_id, capability, arguments=None, result=None):
        if self.state_change_runner is None:
            raise PermissionError("طبقة Tier3/تغيير الحالة غير مهيأة.")
        outcome = self.state_change_runner.rollback(
            plan,
            step_id,
            capability,
            arguments=arguments,
            result=result,
        )
        self.db.record_audit(
            "state_change_rollback",
            "run",
            run_id,
            json.dumps(
                {
                    "step_id": step_id,
                    "outcome": outcome,
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return outcome

    # ------------------------------------------------------------- OpenClaw
    OPENCLAW_READ_TOOLS = frozenset(
        {"openclaw_read_page", "openclaw_crawl", "openclaw_click_target"}
    )
    OPENCLAW_ACTION_TOOL = "openclaw_external_action"

    def execute_openclaw_read(self, run_id, plan, step_id, arguments, scope_reference):
        return self._openclaw_run(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            mode="read",
        )

    def execute_openclaw_crawl(self, run_id, plan, step_id, arguments, scope_reference):
        return self._openclaw_run(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            mode="crawl",
        )

    def execute_openclaw_click(self, run_id, plan, step_id, arguments, scope_reference):
        return self._openclaw_run(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            mode="click",
        )

    def execute_openclaw_action(self, run_id, plan, step_id, arguments, scope_reference):
        return self._openclaw_run(
            run_id,
            plan,
            step_id,
            arguments,
            scope_reference,
            mode="action",
        )

    def _openclaw_run(
        self,
        run_id,
        plan,
        step_id,
        arguments,
        scope_reference,
        *,
        mode,
    ):
        if self.openclaw_runner is None:
            raise PermissionError("طبقة OpenClaw غير مهيأة.")
        if plan is None or not getattr(plan, "plan_id", ""):
            raise PermissionError("يلزم وجود خطة معتمدة لتنفيذ OpenClaw.")
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise ValueError("الخطوة غير موجودة في الخطة.")
        if mode == "action":
            if step.tool != self.OPENCLAW_ACTION_TOOL:
                raise PermissionError("الخطوة لا تطابق إجراء OpenClaw الخارجي.")
        elif step.tool not in self.OPENCLAW_READ_TOOLS:
            raise PermissionError("الخطوة لا تطابق قارئ OpenClaw.")
        if not isinstance(arguments, dict):
            raise ValueError("مدخلات OpenClaw غير صالحة.")
        program_id = arguments.get("program_id")
        asset = arguments.get("asset")
        if (
            isinstance(program_id, bool)
            or not isinstance(program_id, int)
            or program_id < 1
        ):
            raise ValueError("معرّف البرنامج مطلوب.")
        decision = self.scope.validate_asset(program_id, asset, self.db)
        if not decision.allowed:
            raise PermissionError(decision.reason)

        human_approved = False
        if mode == "action":
            approved = self.request_human_approval(
                run_id,
                "openclaw_external",
                scope_reference,
                "إجراء خارجي ذو أثر قابل للتغيير عبر OpenClaw على وجهة داخل النطاق",
            )
            if not approved:
                self.db.update_run(
                    run_id, "cancelled", "رفض المستخدم الموافقة المستقلة."
                )
                raise PermissionError("لم تُمنح موافقة بشرية مستقلة.")
            human_approved = True
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")

        tool_call_id = self.db.add_tool_call(
            run_id,
            step.tool,
            arguments,
            "openclaw",
        )
        try:
            if mode == "read":
                result = self.openclaw_runner.read(
                    plan,
                    step_id,
                    arguments["url"],
                    program_id=program_id,
                    save_evidence=bool(arguments.get("save_evidence", False)),
                )
            elif mode == "crawl":
                result = self.openclaw_runner.crawl(
                    plan,
                    step_id,
                    arguments["start_url"],
                    program_id=program_id,
                    max_pages=arguments.get("max_pages"),
                )
            elif mode == "click":
                result = self.openclaw_runner.click(
                    plan,
                    step_id,
                    arguments["url"],
                    arguments["target"],
                    program_id=program_id,
                    by=arguments.get("by") or "text",
                    save_evidence=bool(arguments.get("save_evidence", False)),
                )
            else:
                result = self.openclaw_runner.act(
                    plan,
                    step_id,
                    arguments["action"],
                    arguments["url"],
                    program_id=program_id,
                    fields=arguments.get("fields"),
                    human_approved=human_approved,
                )
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(
            tool_call_id,
            "completed",
            output=self._openclaw_summary(result),
        )
        self.db.record_audit(
            "openclaw_run",
            "run",
            run_id,
            json.dumps(
                {
                    "mode": mode,
                    "tool": step.tool,
                    "plan_id": plan.plan_id,
                    "step_id": step_id,
                    "program_id": program_id,
                    "asset": asset,
                    "human_approved": human_approved,
                    "requests_made": result.get("requests_made", 0),
                    "secret_findings": len(result.get("secret_findings", ())),
                    "evidence_id": result.get("evidence_id"),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return result

    @staticmethod
    def _openclaw_summary(result):
        if "action" in result:
            return {
                "action": result.get("action"),
                "url": result.get("url"),
                "fields_sent": result.get("fields_sent", []),
                "outcome": result.get("outcome", {}),
            }
        return {
            "url": result.get("url"),
            "title": result.get("title", ""),
            "clicked_target": result.get("clicked_target"),
            "allowed_links": len(result.get("allowed_links", ())),
            "blocked_links": len(result.get("blocked_links", ())),
            "pages_visited": result.get("pages_visited"),
            "halted": result.get("halted"),
            "secret_findings": len(result.get("secret_findings", ())),
        }

    # --------------------------------------------------- Hugging Face upload
    HF_PUBLISH_TOOL = "hf_publish_dataset"

    def execute_hf_publish(
        self,
        run_id,
        plan,
        step_id,
        arguments,
        scope_reference="",
        *,
        human_approved=False,
    ):
        if self.hf_publisher is None:
            raise PermissionError("مسار الرفع إلى Hugging Face غير مهيأ.")
        if plan is None or not getattr(plan, "plan_id", ""):
            raise PermissionError("يلزم وجود خطة معتمدة لنشر المجموعة.")
        step = next((item for item in plan.steps if item.id == step_id), None)
        if step is None:
            raise ValueError("الخطوة غير موجودة في الخطة.")
        if step.tool != self.HF_PUBLISH_TOOL:
            raise PermissionError("الخطوة لا تطابق نشر مجموعة البيانات.")
        if self.stop_event.is_set():
            self.db.update_run(run_id, "cancelled", "إيقاف المستخدم.")
            raise RuntimeError("أُلغيت المهمة.")
        tool_call_id = self.db.add_tool_call(
            run_id,
            step.tool,
            {"step_id": str(step_id)},
            "hf_publish",
        )
        try:
            result = self.hf_publisher.run(
                human_approved=human_approved,
                plan=plan,
            )
        except Exception as error:
            self.db.finish_tool_call(tool_call_id, "failed", error=str(error))
            self.db.update_run(run_id, "failed", str(error))
            raise
        self.db.finish_tool_call(
            tool_call_id,
            "completed",
            output={
                "status": result.get("status"),
                "repo_id": result.get("repo_id"),
                "private": result.get("private"),
                "revision": result.get("revision"),
                "record_count": result.get("record_count"),
            },
        )
        self.db.record_audit(
            "hf_publish_run",
            "run",
            run_id,
            json.dumps(
                {
                    "plan_id": plan.plan_id,
                    "step_id": step_id,
                    "repo_id": result.get("repo_id", ""),
                    "private": bool(result.get("private", False)),
                    "revision": result.get("revision", ""),
                    "dataset_sha256": result.get("dataset_sha256", ""),
                    "record_count": result.get("record_count", 0),
                    "human_approved": bool(human_approved),
                },
                ensure_ascii=False,
                sort_keys=True,
            ),
        )
        return result
