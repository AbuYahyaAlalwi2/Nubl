import copy
import sqlite3


class NLPOrchestrator:
    VERSION = "1.4"
    MAX_TOOL_CALLS = 4
    AI_ENRICHMENT_TOOLS = {
        "analyze_policy_contradictions",
        "draft_finding_chains",
    }
    HUMAN_APPROVED_LOCAL_TOOLS = {"promote_pending_finding"}
    OPENCLAW_READ_TOOLS = {
        "openclaw_read_page",
        "openclaw_crawl",
        "openclaw_click_target",
    }
    OPENCLAW_EXTERNAL_TOOLS = {"openclaw_external_action"}
    HF_PUBLISH_TOOLS = {"hf_publish_dataset"}
    ACTIVE_SAFE_TOOLS = {
        "check_security_headers",
        "check_tls_config",
        "check_dns_records",
    }

    @classmethod
    def _permission_allowed(cls, name, definition):
        if definition is None:
            return False
        if definition.permission_level == "passive":
            return True
        if (
            definition.permission_level == "human_approved_local"
            and name in cls.HUMAN_APPROVED_LOCAL_TOOLS
        ):
            return True
        if (
            definition.permission_level == "active_safe"
            and name in cls.ACTIVE_SAFE_TOOLS
        ):
            return True
        if (
            definition.permission_level == "openclaw_read"
            and name in cls.OPENCLAW_READ_TOOLS
        ):
            # القراءة والاستكشاف منخفض المخاطر يُسمحان تلقائياً، لكن التنفيذ
            # الفعلي يبقى مقيّداً بخطة معتمدة ونطاق مصرّح به عبر المنسّق.
            return True
        if (
            definition.permission_level == "openclaw_external"
            and name in cls.OPENCLAW_EXTERNAL_TOOLS
        ):
            # الإجراء الخارجي بحد ذاته مسجّل، لكنه يستوجب موافقة بشرية
            # مستقلة يفرضها المنسّق قبل أي تنفيذ.
            return True
        if (
            definition.permission_level == "hf_publish"
            and name in cls.HF_PUBLISH_TOOLS
        ):
            # النشر مسجّل، لكنه لا يُنفَّذ إلا عبر المنسّق بخطة معتمدة وبوابة
            # موافقة صالحة، ومستودع خاص فقط ما لم تُمنح موافقة مستقلة.
            return True
        return False

    @staticmethod
    def _plan_step_id(plan, tool_name):
        if plan is None:
            return None
        for step in getattr(plan, "steps", ()):
            if getattr(step, "tool", None) == tool_name:
                return step.id
        return None

    def prepare_tool_calls(self, tool_calls, registry):
        prepared = []
        rejected = []
        if tool_calls is None:
            tool_calls = []
        if not isinstance(tool_calls, list):
            return [], [{"error": "قائمة استدعاءات الأدوات غير صالحة."}]
        for call in tool_calls[:self.MAX_TOOL_CALLS]:
            if not isinstance(call, dict):
                rejected.append({"error": "استدعاء أداة غير صالح."})
                continue
            name = call.get("name")
            definition = registry.get(name)
            if definition is None:
                rejected.append({
                    "tool": name or "",
                    "error": "الأداة غير مسجلة.",
                })
                continue
            if not self._permission_allowed(name, definition):
                rejected.append({
                    "tool": name,
                    "error": "الأداة تتطلب مسار موافقة غير مدعوم.",
                })
                continue
            arguments = call.get("arguments") or {}
            try:
                registry.validate_input(name, arguments)
            except (TypeError, ValueError, PermissionError) as error:
                rejected.append({"tool": name, "error": str(error)})
                continue
            safe_arguments = copy.deepcopy(arguments)
            if name in self.AI_ENRICHMENT_TOOLS:
                # Model-generated arguments can never grant data-sharing consent.
                safe_arguments["ai_enrichment"] = False
            prepared.append({
                "name": name,
                "description": definition.description,
                "arguments": safe_arguments,
            })
        if len(tool_calls) > self.MAX_TOOL_CALLS:
            rejected.append({
                "error": "تم تجاهل استدعاءات تتجاوز الحد الأقصى للأدوات."
            })
        return prepared, rejected

    def execute_approved(
        self,
        run_id,
        tool_calls,
        orchestrator,
        approved,
        plan=None,
        step_id=None,
    ):
        if tool_calls and not approved:
            raise PermissionError("لم تُمنح موافقة بشرية على استدعاءات الأدوات.")
        results = []
        for call in tool_calls:
            definition = orchestrator.registry.get(call["name"])
            if not self._permission_allowed(call["name"], definition):
                raise PermissionError("الأداة غير مسموحة.")
            orchestrator.registry.validate_input(
                call["name"],
                call["arguments"],
            )
            try:
                if definition.permission_level == "human_approved_local":
                    result = orchestrator.execute_human_approved_local(
                        run_id,
                        call["name"],
                        call["arguments"],
                        approved=True,
                    )
                elif definition.permission_level == "active_safe":
                    result = orchestrator.execute_active_safe(
                        run_id,
                        call["name"],
                        call["arguments"],
                        str(call["arguments"].get("asset", "")),
                    )
                elif definition.permission_level == "openclaw_read":
                    resolved_step = step_id or self._plan_step_id(
                        plan, call["name"]
                    )
                    method = {
                        "openclaw_crawl": orchestrator.execute_openclaw_crawl,
                        "openclaw_click_target": orchestrator.execute_openclaw_click,
                    }.get(
                        call["name"], orchestrator.execute_openclaw_read
                    )
                    result = method(
                        run_id,
                        plan,
                        resolved_step,
                        call["arguments"],
                        str(call["arguments"].get("asset", "")),
                    )
                elif definition.permission_level == "openclaw_external":
                    resolved_step = step_id or self._plan_step_id(
                        plan, call["name"]
                    )
                    result = orchestrator.execute_openclaw_action(
                        run_id,
                        plan,
                        resolved_step,
                        call["arguments"],
                        str(call["arguments"].get("asset", "")),
                    )
                elif definition.permission_level == "hf_publish":
                    resolved_step = step_id or self._plan_step_id(
                        plan, call["name"]
                    )
                    result = orchestrator.execute_hf_publish(
                        run_id,
                        plan,
                        resolved_step,
                        call["arguments"],
                    )
                else:
                    result = orchestrator.execute_passive(
                        run_id,
                        call["name"],
                        call["arguments"],
                    )
            except (
                OSError,
                PermissionError,
                RuntimeError,
                sqlite3.Error,
                ValueError,
            ) as error:
                results.append({"tool": call["name"], "error": str(error)})
            else:
                results.append({"tool": call["name"], "result": result})
        return results
