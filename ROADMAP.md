# ROADMAP.md

## خطة التنفيذ وحالة المراحل

### مرحلة 1: إعداد البيئة والتوثيق — ✅ مكتمل
1. **ملف التكوين (`config.yaml`)**: موجود ويوضح الإعدادات الافتراضية المحلية.
2. **ملف الإعداد (`setup.bat`)**: ينشئ `.venv` ويثبّت الاعتماديات (`requirements.txt` وPlaywright Chromium) ويتحقق من تهيئة قاعدة البيانات.
3. **وثائق الاستخدام**: `README.md` و`USAGE.md` و`LICENSE` (MIT).

### مرحلة 2: واجهة المستخدم المكتبية والويب المحلي — ✅ مكتمل
4. **واجهة PySide6 (`main.py`, `workspace.py`)**: 17 صفحة تبدأ بالمحادثة مع قائمة جانبية قابلة للطي وأزرار أوامر سريعة.
5. **لوحة الويب المحلية (`ui_web/`, `core/local_api_bridge.py`)**: عرض النطاق، النتائج المحجورة، التحليل والتقارير، المحادثة المحلية مع بطاقة الموافقة، الأنظمة المرتبطة (`reNgine`/`DefectDojo` في تخزين المتصفح)، مركز المهام، ومركز الموافقات.

### مرحلة 3: AI Orchestrator والتوجيه — ✅ مكتمل
6. `orchestrator.py` و`core/nlp_orchestrator.py` و`core/model_router.py` و`tool_registry.py` مع تمرير سياق المحادثة وإثراء النموذج الاختياري بموافقة منفصلة.

### مرحلة 4: Scope & Authorization Engine — ✅ مكتمل
7. `recon_adapters.py` و`core/agents/scope_guard.py` و`core/agents/policy_scope_guard.py` و`core/runner/capability.py` (توقيع HMAC-SHA256 ومحدد معدل الطلبات).

### مرحلة 5: Recon & Intelligence — ✅ مكتمل
8. `page_reader.py` (قراءة عامة عبر بروكسي يثبت IP العام)، `core/analyzers/` (`js_har_analyzer.py`, `passive_auditor.py`, `passive_config_auditor.py`, `secret_detector.py`)، و`core/importers/scan_importer.py`.

### مرحلة 6: Vulnerability Research Engine — ✅ مكتمل
9. وكلاء التحليل الساكن في `core/agents/`: `planner.py`, `contradiction_agent.py`, `deduplicator.py`, `dedup_verifier.py`, `chain_report_agent.py`, `report_synthesizer.py`, `verifier.py`, `model_enrichment.py`.

### مرحلة 7: AI Providers — ✅ مكتمل
10. `ai_gateway.py` و`core/ai_gateway.py` لدعم `Claude`, `DeepSeek`, `Gemini`, `OpenAI`, `Ollama` مع Windows Credential Manager.

### مرحلة 8: Evidence, Findings & Dataset Exporter — ✅ مكتمل
11. `storage.py` (مخطط SQLite v12 مع حماية append-only للأدلة، وسلسلة تدقيق SHA-256، ونسخ احتياطي/استعادة ZIP)، `core/runner/evidence_store.py`، و`dataset_exporter.py` (تصدير JSONL محلي مع Dataset Card).

### مرحلة 9: Computer Control & Sandboxing — ✅ مكتمل (مقيّد أمنياً)
12. `computer_adapters.py`, `core/adapters/openclaw_adapter.py`, `core/process_manager.py`, `core/sandbox_guard.py` (OCR محلي عبر Tesseract من الواجهة بموافقة بشرية، وعزل اختياري عبر Sandboxie-Plus).

### مرحلة 10: Governance & Active-Safe Layer — ✅ مكتمل
13. **التصاريح الموقّعة (`core/runner/capability_store.py`)**: إصدار وحفظ تصاريح HMAC-SHA256 في جدول `capability_grants` (مخطط v9، append-only)، ومفتاح التوقيع في Windows Credential Manager مع بديل ملفي محلي.
14. **الفحص النشط الآمن (`core/runner/active_checks.py`)**: فحوصات غير تدخّلية (ترويسات أمان HTTP، إعداد TLS، سجلات DNS) مع تثبيت عنوان IP العام لمنع SSRF، وتحويل النتائج إلى `pending_findings` للمراجعة البشرية.
15. **تفعيل `Orchestrator.execute_active_safe`** بعد التحقق من النطاق والتصريح الموقّع وبطاقة الموافقة البشرية، مع تسجيل أدوات الفحص النشط الآمن في `tool_registry.py` بصلاحية `active_safe` وتمريرها عبر `core/nlp_orchestrator.py` من مسار المحادثة.
16. **سقف التكلفة اليومي لـ AI (`core/cost_guard.py`)**: تقدير التكلفة من رموز الإدخال/الإخراج وفرض الحد قبل كل استدعاء.
17. **صفحة سطح المكتب «فحص نشط آمن»** (`workspace.py`): إصدار التصريح وتشغيل الفحص الآمن ببطاقة موافقة.

### مرحلة 11: الاختبارات والتسليم — ✅ مكتمل
18. حزمة اختبارات الوحدات والتكامل في `tests/` ومختبر المحاكاة `tests/fixtures_lab/` وسكربت البناء `ابنِ_نسخة_Windows.bat` (`Nubl.spec` يبني من `main.py` ويضمّن `ui_web`).

## القسم الحادي عشر: الأتمتة المتقدمة والبنية القابلة للتوسّع — ✅ مكتمل
19. **البنية القابلة للتوسّع:** تسجيل أدوات جديدة في `tool_registry.py` بمخططات JSON ومستويات صلاحية، دون تعديل النواة؛ والتوسّع مُوثّق في قسم «التوسّع» في `README.md`.
20. **نظام الموافقات الذكي:** `core/runner/plan_approval.py` (خطة + إصدار + بصمة SHA-256 + إبطال عند التعديل + `StepState` الثمانية) و`core/runner/coordinator.py` (تنفيذ خطوة بخطوة مع فرض الموافقة المستقلة على الخطوات الحسّاسة).
21. **صفحة إعدادات الموافقات المركزية:** `PolicyPage` في `workspace.py` (وضع الأتمتة المتغيّر، الموافقة حسب الخطر، الحدود، تجاوزات الأدوات، سجل التغييرات).
22. **محرّك السياسات المستقل عن النموذج (م7):** `core/policy_engine.py` — قرار قابل للتدقيق لكل عملية بسلطة نهائية مستقلة عن قرار النموذج اللغوي.
23. **وكيل المتصفح OpenClaw (م9):** `core/runner/openclaw.py` — تحليل DOM محلي بلا شبكة، بصمة بنيوية، كشف تغيّر التصميم، قراءة/زحف/نقر داخل النطاق، وتنقية الأسرار.
24. **نظام التعافي الذكي (م10):** إعادة محاولة تصاعدية مُقيّدة للحواجز العابرة، وتوقّف فوري عند الحواجز الصارمة (CAPTCHA/WAF/المصادقة).
25. **النشر إلى Hugging Face (م4):** `core/hf_upload.py` — تنقية إلزامية وفحص تسريب صفري لمستودع خاص فقط.
26. **التكامل والاختبارات:** `tests/test_stage11_integration.py` (14 اختباراً) يغطي التكامل مع بقية النظام؛ الحزمة الكاملة **339** اختباراً ناجحاً.
27. **التسليم:** بناء `dist\Nubl.exe` عبر `ابنِ_نسخة_Windows.bat`، وتحديث الوثائق (`ROADMAP.md`, `PROJECT_STATUS.md`, `CHANGELOG.md`, `USAGE.md`, `README.md`).

## القيود المقصودة في هذا الإصدار
- الفحص النشط الآمن متاح فقط لأصول **داخل النطاق** وبعد إصدار تصريح موقّع وموافقة بشرية صريحة؛ الفحص التدخّلي أو المغيّر للحالة (`tier3` / `state-changing`) لا يُنفَّذ إلا عبر خطة معتمدة وموافقة بشرية مستقلة ووسيلة تراجع.
- الرفع إلى Hugging Face متاح لمستودع **خاص فقط** بعد تنقية إلزامية وفحص تسريب صفري وبخطة معتمدة؛ الرفع إلى مستودع عام يتطلب موافقة بشرية مستقلة.
- OpenClaw يقرأ ويزحف وينقر (قراءة فقط) داخل النطاق ضمن خطة معتمدة؛ الإجراءات ذات الأثر الخارجي تتطلب موافقة بشرية مستقلة، ويتوقف فوراً عند CAPTCHA/WAF/المصادقة.
