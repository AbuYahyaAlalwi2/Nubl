import copy
from dataclasses import dataclass


@dataclass(frozen=True)
class ToolDefinition:
    name: str
    description: str
    input_schema: dict
    output_schema: dict
    permission_level: str
    max_requests: int = 20
    max_seconds: int = 30


class ToolRegistry:
    VERSION = "1.6"

    def __init__(self):
        self._tools = {}
        self._handlers = {}
        self.register(
            ToolDefinition(
                name="list_saved_programs",
                description="قراءة البرامج المحفوظة في قاعدة Nubl المحلية.",
                input_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                output_schema={
                    "type": "array",
                    "items": {"type": "object"},
                },
                permission_level="passive",
            ),
            self._list_saved_programs,
        )
        self.register(
            ToolDefinition(
                name="list_saved_assets",
                description="قراءة الأصول المسجلة وحالة النطاق التوثيقية.",
                input_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                output_schema={"type": "array", "items": {"type": "object"}},
                permission_level="passive",
            ),
            self._list_saved_assets,
        )
        self.register(
            ToolDefinition(
                name="list_saved_evidence",
                description="قراءة الأدلة وبصمات SHA-256 المحفوظة.",
                input_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                output_schema={"type": "array", "items": {"type": "object"}},
                permission_level="passive",
            ),
            self._list_saved_evidence,
        )
        self.register(
            ToolDefinition(
                name="list_saved_findings",
                description="قراءة النتائج اليدوية والحالة والثقة.",
                input_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                output_schema={"type": "array", "items": {"type": "object"}},
                permission_level="passive",
            ),
            self._list_saved_findings,
        )
        self.register(
            ToolDefinition(
                name="analyze_saved_policy",
                description="تحليل نسخة سياسة محفوظة محلياً واستخراج نطاقات مرشحة للمراجعة.",
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._analyze_saved_policy,
        )
        self.register(
            ToolDefinition(
                name="check_saved_scope",
                description=(
                    "قارن URL بسجل الأصول والسياسة المحفوظين محلياً؛ "
                    "النتيجة لا تثبت التصريح ولا تنفذ اتصالاً."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                        "url": {"type": "string", "maxLength": 4096},
                    },
                    "required": ["program_id", "url"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._check_saved_scope,
        )
        self.register(
            ToolDefinition(
                name="draft_local_report",
                description=(
                    "إنشاء مسودة محلية من النتائج التي سجلها المستخدم "
                    "بالحالة verified أو reported."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._draft_local_report,
        )
        self.register(
            ToolDefinition(
                name="list_saved_scan_imports",
                description=(
                    "عرض بيانات وصفية وبصمات الملفات المستوردة محلياً؛ "
                    "لا يقرأ الملف الخام ولا ينفذ محتواه."
                ),
                input_schema={
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                },
                output_schema={"type": "array", "items": {"type": "object"}},
                permission_level="passive",
            ),
            self._list_saved_scan_imports,
        )
        self.register(
            ToolDefinition(
                name="compare_saved_text_evidence",
                description=(
                    "مقارنة دليلَي TXT محفوظين محلياً دون اتصال، وإرجاع "
                    "فرق منقح غير مؤكد."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "baseline_evidence_id": {
                            "type": "integer",
                            "minimum": 1,
                        },
                        "probe_evidence_id": {
                            "type": "integer",
                            "minimum": 1,
                        },
                    },
                    "required": ["baseline_evidence_id", "probe_evidence_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._compare_saved_text_evidence,
        )
        self.register(
            ToolDefinition(
                name="assess_imported_scope",
                description=(
                    "يطابق الملاحظات المستوردة مع نطاق وسياسة SQLite، "
                    "ويعزل العناصر خارج النطاق أو غير المحسومة."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._assess_imported_scope,
        )
        self.register(
            ToolDefinition(
                name="analyze_policy_contradictions",
                description=(
                    "يقارن السياسة المحفوظة بالملاحظات المستوردة محلياً "
                    "ويعرض فرضيات قواعدية منخفضة الثقة فقط."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                        "ai_enrichment": {"type": "boolean"},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._analyze_policy_contradictions,
        )
        self.register(
            ToolDefinition(
                name="quarantine_imported_findings",
                description=(
                    "يفرز النتائج المستوردة ويضعها في حجر pending_findings؛ "
                    "لا ينشئ نتائج نهائية ولا يثبت ثغرة."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._quarantine_imported_findings,
        )
        self.register(
            ToolDefinition(
                name="draft_finding_chains",
                description=(
                    "يصوغ مسودة محلية لسلاسل محتملة من نتائج low/medium "
                    "المراجعة والمطابقة لنطاق موثق."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                        "ai_enrichment": {"type": "boolean"},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="passive",
            ),
            self._draft_finding_chains,
        )
        self.register(
            ToolDefinition(
                name="list_pending_findings",
                description=(
                    "يعرض النتائج الأولية المحجورة فقط؛ لا يعتمدها ضمن النتائج."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["program_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "array", "items": {"type": "object"}},
                permission_level="passive",
            ),
            self._list_pending_findings,
        )
        self.register(
            ToolDefinition(
                name="promote_pending_finding",
                description=(
                    "بعد موافقة المستخدم الصريحة، ينقل اشتباهاً بحالة pending "
                    "ومطابقاً لنطاق مسجل إلى findings كمرشح candidate غير مؤكد. "
                    "لا يثبت النتيجة ولا يسمح بترقية التكرارات أو الخارج عن النطاق."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "pending_id": {"type": "integer", "minimum": 1},
                    },
                    "required": ["pending_id"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="human_approved_local",
            ),
            self._promote_pending_finding,
        )
        active_safe_checks = (
            (
                "check_security_headers",
                (
                    "طلب GET واحد غير تدخّلي لرصد ترويسات الأمان على أصل داخل "
                    "النطاق؛ يتطلب تصريحاً موقّعاً وموافقة بشرية صريحة."
                ),
            ),
            (
                "check_tls_config",
                (
                    "مصافحة TLS موثوقة واحدة لرصد إعداد البروتوكول على أصل داخل "
                    "النطاق؛ يتطلب تصريحاً موقّعاً وموافقة بشرية صريحة."
                ),
            ),
            (
                "check_dns_records",
                (
                    "استعلام DNS محلي واحد لرصد العناوين العامة لأصل داخل النطاق؛ "
                    "يتطلب تصريحاً موقّعاً وموافقة بشرية صريحة."
                ),
            ),
        )
        for name, description in active_safe_checks:
            self.register(
                ToolDefinition(
                    name=name,
                    description=description,
                    input_schema={
                        "type": "object",
                        "properties": {
                            "program_id": {"type": "integer", "minimum": 1},
                            "asset": {"type": "string", "maxLength": 4096},
                        },
                        "required": ["program_id", "asset"],
                        "additionalProperties": False,
                    },
                    output_schema={"type": "object"},
                    permission_level="active_safe",
                    max_requests=1,
                    max_seconds=15,
                ),
                self._active_safe_requires_orchestrator,
            )
        tier3_operations = (
            (
                "probe_http_options",
                (
                    "فحص Tier3 للقراءة فقط: طلب OPTIONS واحد لرصد الطرق المعلنة على "
                    "أصل داخل النطاق؛ يتطلب تصريحاً موقّعاً بفئة tier3 وخطة معتمدة."
                ),
            ),
        )
        for name, description in tier3_operations:
            self.register(
                ToolDefinition(
                    name=name,
                    description=description,
                    input_schema={
                        "type": "object",
                        "properties": {
                            "program_id": {"type": "integer", "minimum": 1},
                            "asset": {"type": "string", "maxLength": 4096},
                        },
                        "required": ["program_id", "asset"],
                        "additionalProperties": False,
                    },
                    output_schema={"type": "object"},
                    permission_level="tier3",
                    max_requests=1,
                    max_seconds=15,
                ),
                self._state_change_requires_orchestrator,
            )
        state_changing_operations = (
            (
                "reversible_marker",
                (
                    "عملية مغيّرة للحالة قابلة للتراجع (إنشاء علامة ثم حذفها) على "
                    "هدف محلي أو مُدرَج صراحةً فقط؛ تتطلب تصريحاً بفئة state-changing "
                    "وخطة معتمدة وموافقة بشرية مستقلة ووسيلة تراجع."
                ),
            ),
        )
        for name, description in state_changing_operations:
            self.register(
                ToolDefinition(
                    name=name,
                    description=description,
                    input_schema={
                        "type": "object",
                        "properties": {
                            "program_id": {"type": "integer", "minimum": 1},
                            "asset": {"type": "string", "maxLength": 4096},
                            "port": {"type": "integer", "minimum": 1},
                            "path": {"type": "string", "maxLength": 512},
                        },
                        "required": ["program_id", "asset"],
                        "additionalProperties": False,
                    },
                    output_schema={"type": "object"},
                    permission_level="state_changing",
                    max_requests=2,
                    max_seconds=20,
                ),
                self._state_change_requires_orchestrator,
            )
        openclaw_read_operations = (
            (
                "openclaw_read_page",
                (
                    "قراءة صفحة واحدة عامة داخل النطاق عبر OpenClaw؛ التنقّل "
                    "والقراءة منخفضا المخاطر مسموحان تلقائياً داخل خطة معتمدة، "
                    "وتُنقّح الأسرار من النتائج."
                ),
            ),
            (
                "openclaw_crawl",
                (
                    "تنقّل تلقائي عبر روابط صفحة واحدة داخل النطاق مع إيقاف فوري "
                    "عند أي وجهة خارج النطاق؛ قراءة فقط بلا إدخال أو إرسال."
                ),
            ),
        )
        for name, description in openclaw_read_operations:
            self.register(
                ToolDefinition(
                    name=name,
                    description=description,
                    input_schema={
                        "type": "object",
                        "properties": {
                            "program_id": {"type": "integer", "minimum": 1},
                            "asset": {"type": "string", "maxLength": 4096},
                            "url": {"type": "string", "maxLength": 4096},
                            "start_url": {"type": "string", "maxLength": 4096},
                            "max_pages": {"type": "integer", "minimum": 1},
                            "save_evidence": {"type": "boolean"},
                        },
                        "required": ["program_id", "asset"],
                        "additionalProperties": False,
                    },
                    output_schema={"type": "object"},
                    permission_level="openclaw_read",
                    max_requests=25,
                    max_seconds=180,
                ),
                self._openclaw_requires_orchestrator,
            )
        self.register(
            ToolDefinition(
                name="openclaw_click_target",
                description=(
                    "ينقّر رابطاً داخل صفحة بعد استخراجه من DOM (بالنص أو بالرابط) "
                    "ويتنقّل إليه قراءةً داخل النطاق؛ لا يُدخل بيانات ولا يُرسل "
                    "نموذجاً، والإجراء الخارجي يبقى على مسار الموافقة المستقلّة."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                        "asset": {"type": "string", "maxLength": 4096},
                        "url": {"type": "string", "maxLength": 4096},
                        "target": {"type": "string", "maxLength": 2048},
                        "by": {"type": "string", "maxLength": 8},
                        "save_evidence": {"type": "boolean"},
                    },
                    "required": ["program_id", "asset", "url", "target"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="openclaw_read",
                max_requests=2,
                max_seconds=60,
            ),
            self._openclaw_requires_orchestrator,
        )
        self.register(
            ToolDefinition(
                name="openclaw_external_action",
                description=(
                    "إجراء OpenClaw ذو أثر خارجي (إرسال نموذج، إرسال بيانات، "
                    "تغيير إعدادات) على وجهة داخل النطاق؛ يتطلب خطة معتمدة "
                    "وموافقة بشرية مستقلة، ولا يقبل أي بيانات اعتماد أو أسرار."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "program_id": {"type": "integer", "minimum": 1},
                        "asset": {"type": "string", "maxLength": 4096},
                        "url": {"type": "string", "maxLength": 4096},
                        "action": {"type": "string", "maxLength": 64},
                        "fields": {"type": "object"},
                    },
                    "required": ["program_id", "asset", "url", "action"],
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="openclaw_external",
                max_requests=1,
                max_seconds=30,
            ),
            self._openclaw_requires_orchestrator,
        )

        self.register(
            ToolDefinition(
                name="hf_publish_dataset",
                description=(
                    "ينشر مجموعة نتائج منقّحة (10 مراحل) إلى مستودع Hugging Face "
                    "خاص فقط، بعد فحص تسريب صفري وحساب SHA-256؛ يتطلب خطة معتمدة "
                    "ولا يرفع أي دليل خام أو بيانات غير منقّحة، ولا يرفع إلى مستودع "
                    "عام دون موافقة بشرية مستقلة."
                ),
                input_schema={
                    "type": "object",
                    "properties": {
                        "repo_id": {"type": "string", "maxLength": 512},
                    },
                    "additionalProperties": False,
                },
                output_schema={"type": "object"},
                permission_level="hf_publish",
                max_requests=1,
                max_seconds=600,
            ),
            self._hf_requires_orchestrator,
        )

    def _hf_requires_orchestrator(self, _arguments):
        raise PermissionError(
            "نشر مجموعة البيانات يُنفّذ فقط عبر execute_hf_publish بخطة معتمدة "
            "وبوابة موافقة صالحة."
        )

    def _openclaw_requires_orchestrator(self, _arguments):
        raise PermissionError(
            "عمليات OpenClaw تُنفّذ فقط عبر execute_openclaw_read أو "
            "execute_openclaw_crawl أو execute_openclaw_action بخطة معتمدة."
        )

    def _active_safe_requires_orchestrator(self, _arguments):
        raise PermissionError(
            "الفحص النشط الآمن يُنفّذ فقط عبر execute_active_safe "
            "بتصريح موقّع وموافقة بشرية."
        )

    def _state_change_requires_orchestrator(self, _arguments):
        raise PermissionError(
            "عمليات Tier3/تغيير الحالة تُنفّذ فقط عبر execute_tier3 أو "
            "execute_state_change بخطة معتمدة وتصريح موقّع وموافقة مستقلة."
        )

    def register(self, definition, handler):
        if definition.name in self._tools:
            raise ValueError("الأداة مسجلة مسبقاً.")
        self._tools[definition.name] = definition
        self._handlers[definition.name] = handler

    @property
    def db(self):
        return getattr(self, "_db", None)

    def bind_database(self, db):
        self._db = db

    def configure_model_enrichment(self, enricher):
        if enricher is not None and not callable(enricher):
            raise TypeError("مزود إثراء النموذج يجب أن يكون قابلاً للاستدعاء.")
        self._model_enricher = enricher

    def definitions(self):
        return [copy.deepcopy(definition) for definition in self._tools.values()]

    def get(self, name):
        return self._tools.get(name)

    def validate_input(self, name, arguments):
        definition = self._tools.get(name)
        if definition is None:
            raise PermissionError("الأداة غير مسجلة.")
        if not isinstance(arguments, dict):
            raise ValueError("مدخلات الأداة يجب أن تكون object.")
        if set(arguments) - set(definition.input_schema.get("properties", {})):
            raise ValueError("تحتوي مدخلات الأداة حقلاً غير مسموح.")
        required = definition.input_schema.get("required", [])
        missing = [key for key in required if key not in arguments]
        if missing:
            raise ValueError("حقول مطلوبة مفقودة: {}".format(", ".join(missing)))
        for key, value in arguments.items():
            spec = definition.input_schema["properties"].get(key)
            if spec is None:
                continue
            if spec.get("type") == "integer" and (
                isinstance(value, bool) or not isinstance(value, int)
            ):
                raise ValueError("حقل عدد صحيح غير صالح.")
            if spec.get("type") == "boolean" and not isinstance(value, bool):
                raise ValueError("حقل منطقي غير صالح.")
            if spec.get("minimum") is not None and value < spec["minimum"]:
                raise ValueError("قيمة أقل من الحد المسموح.")
            if spec.get("type") == "string" and not isinstance(value, str):
                raise ValueError("حقل نصي غير صالح.")
            if (
                spec.get("maxLength") is not None
                and len(value) > spec["maxLength"]
            ):
                raise ValueError("حقل نصي يتجاوز الحد الأقصى.")
            if spec.get("const") is not None and value != spec["const"]:
                raise ValueError("تجاوز الموافقة البشرية غير مسموح.")
        return True

    def execute(
        self,
        name,
        arguments,
        stop_event=None,
        human_approved=False,
    ):
        self.validate_input(name, arguments)
        if stop_event is not None and stop_event.is_set():
            raise RuntimeError("أُلغيت المهمة.")
        definition = self._tools[name]
        if definition.permission_level == "human_approved_local":
            if name != "promote_pending_finding" or human_approved is not True:
                raise PermissionError("تتطلب هذه الأداة موافقة بشرية صريحة.")
        elif human_approved:
            raise PermissionError("لا يمكن تمرير موافقة إلى أداة غير مخصصة لذلك.")
        return self._handlers[name](arguments)

    def _list_saved_programs(self, _arguments):
        return self.db.programs()

    def _list_saved_assets(self, _arguments):
        return self.db.assets()

    def _list_saved_evidence(self, _arguments):
        return self.db.evidence()

    def _list_saved_findings(self, _arguments):
        return self.db.findings()

    def _analyze_saved_policy(self, arguments):
        from core.agents.planner import PolicyPlanner

        plan = PolicyPlanner(self.db).create_review_plan(arguments["program_id"])
        return {
            "policy_id": plan.policy_id,
            "source_url": plan.source_url,
            "steps": list(plan.steps),
            "candidate_scope": plan.candidates,
            "requires_human_review": plan.requires_human_review,
            "active_testing_enabled": plan.active_testing_enabled,
        }

    def _check_saved_scope(self, arguments):
        from core.agents.scope_guard import PolicyScopeGuard

        return PolicyScopeGuard().check_url(
            arguments["program_id"],
            arguments["url"],
            self.db,
        )

    def _draft_local_report(self, arguments):
        from core.agents.report_synthesizer import LocalReportSynthesizer

        return LocalReportSynthesizer().draft_program_report(
            self.db,
            arguments["program_id"],
        )

    def _list_saved_scan_imports(self, _arguments):
        return [
            {
                "id": item["id"],
                "program_id": item["program_id"],
                "program_name": item["program_name"],
                "source_filename": item["source_filename"],
                "source_format": item["source_format"],
                "source_sha256": item["source_sha256"],
                "records_count": item["records_count"],
                "imported_at": item["imported_at"],
            }
            for item in self.db.scan_imports()[:30]
        ]

    def _compare_saved_text_evidence(self, arguments):
        from pathlib import Path
        from core.agents.deduplicator import LocalDeduplicator

        evidence = {item["id"]: item for item in self.db.evidence()}
        selected = [
            evidence.get(arguments["baseline_evidence_id"]),
            evidence.get(arguments["probe_evidence_id"]),
        ]
        if any(item is None for item in selected):
            raise ValueError("أحد الدليلين غير موجود.")
        if selected[0]["program_id"] != selected[1]["program_id"]:
            raise ValueError("يجب أن ينتمي الدليلان إلى البرنامج نفسه.")
        texts = []
        for item in selected:
            path = Path(self.db.resolve_evidence_path(item["stored_path"]))
            if path.suffix.lower() != ".txt" or path.stat().st_size > 1_000_000:
                raise ValueError("تقبل المقارنة أدلة TXT محلية حتى 1 MiB فقط.")
            texts.append(path.read_text(encoding="utf-8"))
        return LocalDeduplicator().compare_saved_responses(texts[0], texts[1])

    def _assess_imported_scope(self, arguments):
        from core.agents.policy_scope_guard import PolicyScopeGuardAgent

        return PolicyScopeGuardAgent().assess_program_imports(
            self.db,
            arguments["program_id"],
        )

    def _analyze_policy_contradictions(self, arguments):
        from core.agents.contradiction_agent import PolicyContradictionAgent

        return PolicyContradictionAgent().analyze_program(
            self.db,
            arguments["program_id"],
            ai_enrichment=arguments.get("ai_enrichment", False),
            model_enricher=getattr(self, "_model_enricher", None),
        )

    def _quarantine_imported_findings(self, arguments):
        from core.agents.dedup_verifier import PendingFindingVerifier

        return PendingFindingVerifier().quarantine_program_imports(
            self.db,
            arguments["program_id"],
        )

    def _draft_finding_chains(self, arguments):
        from core.agents.chain_report_agent import FindingChainReportAgent

        return FindingChainReportAgent().draft_program_chains(
            self.db,
            arguments["program_id"],
            ai_enrichment=arguments.get("ai_enrichment", False),
            model_enricher=getattr(self, "_model_enricher", None),
        )

    def _list_pending_findings(self, arguments):
        return self.db.pending_findings(
            program_id=arguments["program_id"],
            limit=500,
        )

    def _promote_pending_finding(self, arguments):
        return self.db.promote_pending_finding(
            arguments["pending_id"],
            human_approved=True,
        )
