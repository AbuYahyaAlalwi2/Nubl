# PROJECT_STATUS.md

## المكونات المكتملة
- **الواجهة المكتبية (PySide6):** `main.py`, `workspace.py` (17 صفحة، محادثة أولاً، قائمة جانبية قابلة للطي، أوامر سريعة، صفحة «إعدادات الموافقات والسياسات»، صفحة «فحص نشط آمن»، اختبار OCR محلي عبر Tesseract بموافقة صريحة).
- **لوحة الويب المحلية والجسر الأمني:** `core/local_api_bridge.py`, `ui_web/index.html`, `ui_web/app.js`, `ui_web/app.css` (النطاق، النتائج، الاستيرادات والتحليلات المحفوظة، التحليل والتقارير، المحادثة المحلية مع بطاقة موافقة، الأنظمة المرتبطة، مركز المهام، ومركز الموافقات).
- **محرّك السياسات المستقل عن النموذج (م7):** `core/policy_engine.py` — مرجع التنفيذ النهائي: أوضاع أتمتة متغيّرة (`manual` / `semi_auto` / `auto_within_delegation`)، موافقة حسب مستوى الخطر، حدود الطلبات/الوقت/إعادة المحاولة، تجاوزات أدوات (`auto`/`approval`/`forbidden`)، وقائمة محظورة؛ السياسة تُخزَّن في `app_settings` بصيغة JSON مع سجل تدقيق لكل تغيير.
- **نواة الموافقات الموحّدة:** `core/runner/plan_approval.py` — ربط الموافقة بالخطة وإصدارها وبصمة محتواها (SHA-256)، وإبطالها عند أي تعديل، مع الحالات الثمانية (`StepState`) وبطاقة موافقة موحّدة لكل القدرات.
- **منسّق المهام:** `core/runner/coordinator.py` — تنفيذ الخطة خطوة بخطوة تحت سلطة `PolicyEngine`، وفرض الموافقة المستقلة على الخطوات الحسّاسة قبل التنفيذ.
- **وكيل المتصفح OpenClaw (م9):** `core/runner/openclaw.py` — تحليل DOM محلي بلا شبكة، بصمة بنيوية للصفحة، كشف تغيّر التصميم، قراءة/زحف/نقر (تنقّل قراءة فقط) داخل النطاق، وتنقية الأسرار من النتائج.
- **التعافي الذكي (م10):** إعادة محاولة تصاعدية مُقيّدة (`MAX_READ_RETRIES`, `BACKOFF_BASE_SECONDS`, `BACKOFF_MAX_SECONDS`) للحواجز العابرة مثل `429 rate_limited`، وتوقّف فوري بلا تجاوز عند الحواجز الصارمة (CAPTCHA/WAF/المصادقة).
- **النشر إلى Hugging Face (م4):** `core/hf_upload.py` — تنقية إلزامية متعدّدة المراحل وفحص تسريب صفري وحساب SHA-256، لمستودع خاص فقط، مع رفض رفع أي دليل خام أو بيانات غير منقّحة.
- **AI Orchestrator والتوجيه:** `orchestrator.py`, `core/nlp_orchestrator.py`, `core/model_router.py`, `tool_registry.py`, `core/agents/model_enrichment.py` (تمرير سياق المحادثة وإثراء النموذج الاختياري بموافقة منفصلة).
- **AI Providers وسقف التكلفة:** `ai_gateway.py`, `core/ai_gateway.py` (Claude, DeepSeek, Gemini, OpenAI, Ollama عبر Windows Credential Manager), `core/cost_guard.py` (تقدير التكلفة وفرض السقف اليومي).
- **Scope & Authorization Engine:** `recon_adapters.py`, `core/agents/scope_guard.py`, `core/agents/policy_scope_guard.py`, `core/runner/capability.py`, `core/runner/capability_store.py`.
- **الفحص النشط الآمن:** `core/runner/active_checks.py` (ترويسات/TLS/DNS مع تثبيت IP عام) و`Orchestrator.execute_active_safe` (نطاق + تصريح موقّع + موافقة بشرية) وصفحة سطح المكتب المخصّصة، مع تسجيل `check_security_headers`/`check_tls_config`/`check_dns_records` بصلاحية `active_safe` في `tool_registry.py` وتمريرها عبر `core/nlp_orchestrator.py` من مسار المحادثة.
- **Recon, Importers & Analyzers:** `page_reader.py`, `core/importers/scan_importer.py`, `core/analyzers/` (`js_har_analyzer.py`, `passive_auditor.py`, `passive_config_auditor.py`, `secret_detector.py`).
- **وكلاء التحليل المحليون:** `core/agents/` (`planner.py`, `contradiction_agent.py`, `deduplicator.py`, `dedup_verifier.py`, `chain_report_agent.py`, `report_synthesizer.py`, `verifier.py`, `har_analyzer.py`, `js_analyzer.py`).
- **الأدلة، قاعدة البيانات، والتصدير:** `storage.py` (SQLite Schema v12 + Audit SHA-256 + Backup/Restore ZIP + حماية append-only للأدلة)، `core/runner/evidence_store.py`, `core/runner/plan_composer.py`, `dataset_exporter.py`.
- **البنية القابلة للتوسّع:** `tool_registry.py` (تسجيل أدوات جديدة مع مخططات JSON ومستويات صلاحية دون تعديل النواة) و`core/runner/plan_composer.py`؛ التوسّع مُوثّق في قسم «التوسّع» في `README.md`.
- **العزل والتحكم المحلي المقيد:** `core/sandbox_guard.py`, `core/process_manager.py`, `computer_adapters.py`, `core/adapters/openclaw_adapter.py`.
- **الإعداد والتوثيق والترخيص:** `config.yaml` (مرجعي)، `setup.bat`, `LICENSE`, `README.md`, `USAGE.md`, `ROADMAP.md`, `CHANGELOG.md`, `Nubl.spec` (يبني من `main.py` ويضمّن `ui_web`).

## الاختبارات
- اختبارات الوحدات والتكامل (`python -m unittest discover -s tests`): **348 passed**، منها 14 اختبار تكامل للقسم الحادي عشر في `tests/test_stage11_integration.py`، و53 في `tests/test_openclaw.py`، واختبارات انحدار في `tests/test_active_safe_layer.py` تغطي التنفيذ الحقيقي لفحوصات الترويسات (TLS) وDNS، وأن فحص DNS المحلي لا يستهلك محدّد معدل الهدف.
- اختبارات انحدار مرحلة التثبيت (v1.2.2): إيقاف OpenClaw أثناء الانتظار التصاعدي، تنقية المسارات/عناوين IPv4/الهاتف في الحقول المُرحَّلة، منع إعادة رفع البصمة نفسها، وحماية الأدلة من التعديل والحذف.

## الفجوات المعروفة (مُرصودة ولم تُعالَج في هذه المرحلة)
- **لا نقطة تفتيش WAL صريحة عند الإغلاق:** يعتمد التطبيق على `PRAGMA journal_mode = WAL` ودورة إغلاق الاتصال؛ لا يوجد `wal_checkpoint(TRUNCATE)` صريح عند الخروج، ما يبقي ملفَي `-wal`/`-shm` بعد الإغلاق. النسخ الاحتياطي يستخدم `Connection.backup` (آمن مع WAL)، لكن التنظيف غير مضمون عند الإنهاء المفاجئ.
- **عزل IPv6 في التنقية غير مكتمل:** أنماط `PRIVATE_PATTERNS` تغطي IPv4 فقط، ولا تُنقّي عناوين IPv6؛ أي عنوان IPv6 في النص الحر قد يبقى غير محجوب.
- **عمل متزامن محتمل على خيط الواجهة في بعض الصفحات:** بعض عمليات القراءة/الفحص قد تُنفَّذ على خيط الواجهة في مسارات معيّنة، ما قد يُجمّد الواجهة أثناء العمليات الطويلة.
- **لم تُختبر حزمة Windows النهائية (`dist\Nubl.exe`) في هذه المرحلة**؛ البناء متاح عبر `ابنِ_نسخة_Windows.bat` لكن لم يُنفَّذ التحقق اليدوي من الملف التنفيذي.

## القيود المقصودة (غير مفعّلة بالسياسة الأمنية)
- الفحص التدخّلي أو المُغيّر للحالة (`tier3` / `state-changing`) لا يُنفَّذ إلا عبر خطة معتمدة وتصريح موقّع وموافقة بشرية مستقلة ووسيلة تراجع؛ لا يوجد تنفيذ تلقائي.
- الرفع إلى Hugging Face متاح لمستودع خاص فقط بعد تنقية إلزامية وفحص تسريب صفري وبخطة معتمدة (أداة مفوَّضة مسبقاً في السياسة الافتراضية)؛ الرفع إلى مستودع عام يتطلب موافقة بشرية مستقلة، ولا يُرفع أي دليل خام.
- OpenClaw يعمل كوكيل متصفح: القراءة والزحف والنقر داخل النطاق (قراءة فقط) ضمن خطة معتمدة مع تنقية الأسرار؛ الإجراءات ذات الأثر الخارجي (إرسال نموذج/تغيير إعدادات) تتطلب خطة معتمدة وموافقة بشرية مستقلة ولا تقبل بيانات اعتماد. يتوقف فوراً عند CAPTCHA/WAF/المصادقة.
