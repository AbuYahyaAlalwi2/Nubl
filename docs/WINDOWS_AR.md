# بناء Nubl على Windows

هذه الوثيقة تضيف مسار بناء واختبار لحزمة Nubl على Windows وفق خطة المشروع. الهدف هو إنتاج ملف تنفيذي محمول مبدئياً باستخدام **Python 3.11** و**PyInstaller**، مع إبقاء SQLite محلية وعدم نشر GitHub Release تلقائياً.

## ما يفعله المسار

يعرّف [`windows.yml`](../.github/workflows/windows.yml) مهمة GitHub Actions على `windows-latest` تقوم بالخطوات التالية:

1. تثبيت Python 3.11.
2. تثبيت المشروع بصيغة editable مع إضافات الاختبار، ثم تثبيت PyInstaller مؤقتاً في بيئة المهمة.
3. التأكد من أن نقطة دخول الحزمة قابلة للاستيراد: `nubl.__main__:main`.
4. تشغيل `pytest`.
5. بناء `dist/Nubl.exe` باستخدام [`scripts/build_windows.ps1`](../scripts/build_windows.ps1).
6. رفع الملف التنفيذي كـ Actions artifact باسم `Nubl-Windows-Python311` فقط.

لا توجد في هذا المسار صلاحيات كتابة للمحتوى (`contents: read`) ولا أي أسرار أو مفاتيح API، ولا توجد خطوة `release` أو نشر GitHub Release.

## البناء المحلي على Windows

افتح PowerShell من جذر المستودع مع Python 3.11 متاحاً باسم `python`، ثم شغّل:

```powershell
.\scripts\build_windows.ps1 -Python python
```

يمكن تغيير مكان الناتج:

```powershell
.\scripts\build_windows.ps1 -Python python -OutputDir .\dist
```

السكربت ينشئ virtual environment مؤقتاً في `%TEMP%`، ويثبت داخله PyInstaller واعتماديات المشروع، ثم يحذف البيئة والملفات الوسيطة عند الانتهاء. ملف `Nubl.exe` الناتج يبقى في مجلد الإخراج المحدد. لتشغيل الاختبارات منفصلاً:

```powershell
python -m pip install -e ".[test]"
python -m pytest -q
```

## قرارات الحزمة

- نقطة الدخول هي ملف الحزمة `src/nubl/__main__.py`، مع `--paths src`، وليست نسخة منطق تشغيل مكررة في ملف مستقل. هذا يحافظ على المسار المعلن في `pyproject.toml`: `nubl = "nubl.__main__:main"`.
- يجمع PyInstaller مكونات `PySide6` عبر `--collect-all PySide6`، ويصرّح بالاستيرادين `nubl.__main__` و`nubl.ui.main_window` لتفادي إسقاط واجهة Qt أو نقطة الدخول من الحزمة.
- التطبيق يستخدم SQLite من مكتبة Python القياسية. عند فتح قاعدة بيانات فعلية يفعّل الكود `foreign_keys` و`journal_mode=WAL`، ويضع البيانات افتراضياً في `%LOCALAPPDATA%\Nubl` عبر `nubl.__main__.default_data_dir()`.
- لا تُضمّن قاعدة بيانات أو أدلة أو إعدادات مستخدم داخل الملف التنفيذي. يظل مسار البيانات منفصلاً ويمكن تحديده عند التشغيل من خلال `--data-dir` عند استخدام نقطة التشغيل البرمجية المناسبة.

## ما تم التحقق منه هنا

تمت مراجعة إعدادات الحزمة ونقطة الدخول ومسار SQLite، وإنشاء ملفات البناء الثلاثة، ويمكن على Linux تشغيل اختبار الاستيراد والاختبارات الموجودة. بناء ملف `.exe` نفسه يتطلب بيئة Windows لأن PyInstaller لا ينتج ملف Windows قابلاً للتشغيل من Linux في هذا المسار.

لذلك لا ينبغي اعتبار أي تشغيل Linux دليلاً على تشغيل Windows فعلي. الدليل الفعلي المتوقع لتوافق Windows هو نجاح مهمة GitHub Actions على runner بنظام Windows أو تشغيل السكربت على جهاز Windows 10/11، ثم فحص `dist\Nubl.exe` وتشغيله دون Terminal.

## حدود هذه الإضافة

هذه الإضافة لا تغيّر ملفات التطبيق أو الاختبارات الحالية، ولا تختبر اتصالاً شبكياً أو أدوات Recon، ولا تنشئ Release. كما أن `--windowed` يمنع نافذة Terminal عند تشغيل التطبيق؛ أخطاء بدء التشغيل أثناء التشخيص يمكن التحقيق فيها ببناء تطويري مخصص، وليس عبر تغيير هذا المسار الإنتاجي المبدئي.
