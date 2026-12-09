# بناء Nubl على Windows

هذه الوثيقة تضيف مسار بناء واختبار لحزمة Nubl على Windows وفق خطة المشروع. الهدف هو إنتاج ملف تنفيذي محمول مبدئياً باستخدام **Python 3.11** و**PyInstaller**، مع إبقاء SQLite محلية وعدم نشر GitHub Release تلقائياً. Nubl حالياً نواة تأسيسية وPR مسودة غير جاهزة للفحص النشط، وليس منتجاً كاملاً.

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
- النسخة الحالية من الواجهة SQLite فقط، وتتضمن لوحة موارد تجريبية. `full_backup.py` تجريبي وغير موصول بالواجهة؛ النسخ الكامل ليس استعادة ولا تشفيراً ولا مصادقة، ويتطلب إيقاف الكتابة أثناء التنفيذ. لا تدعم وحدتا `full_backup.py` و`evidence_consistency.py` سلامة ضد الكتابة المتزامنة.
- في فرع GitHub `nubl-foundation-integration` رفع commit `8edd3c2` الوحدات `full_backup.py` و`evidence_consistency.py` و`system_resources.py`. اجتازت اختبارات النسخ والاتساق والموارد مجموعة Windows CI للـcommit `19bb646`؛ البناء وفحص الإقلاع قيد التنفيذ.

## ما تم التحقق منه

نجح Windows CI run **#8** للـcommit القديم `00ea944` في بناء واختبار إقلاع EXE، وتحقق فيه أن `Qt event loop and MainWindow initialized`. رُفع artifact باسم `Nubl-Windows-Python311`. سجل التشغيل:

https://github.com/AbuYahyaAlalwi2/Nubl/actions/runs/48192491659

فشل Windows CI run **#11** للـcommit `b6a95bf` بسبب `ctypes.wintypes.ULONGLONG`. أُصلحت المشكلة في commit `8edd3c2`. اجتاز Windows CI run **#13** للـcommit `19bb646` مجموعة اختبارات الوحدات: 149 اختباراً مع تحذير ZIP متوقع؛ البناء واختبار الإقلاع قيد التنفيذ. [سجل التشغيل](https://github.com/AbuYahyaAlalwi2/Nubl/actions/runs/48194562754). لا تدّعي هذه النتائج نجاح البناء الجاري أو Windows 10 أو اكتمال المشروع. يمكن تشغيل الاختبارات محلياً بالأمر:

```powershell
python -m pytest -q
```

هذا الدليل محدود: لا يثبت نقل الحزمة، ولا اختباراً على جهاز Windows 10 فعلياً، ولا التشغيل دون Terminal بعد النقل. لا ينبغي اعتبار نتيجة Linux دليلاً على تشغيل Windows فعلي خارج نتيجة CI القديمة المذكورة.

## حدود هذه الإضافة

مسار البناء لا يختبر اتصالاً شبكياً أو أدوات Recon، ولا ينشئ Release. كما أن `--windowed` يمنع نافذة Terminal عند تشغيل التطبيق؛ أخطاء بدء التشغيل أثناء التشخيص يمكن التحقيق فيها ببناء تطويري مخصص، وليس عبر تغيير هذا المسار الإنتاجي المبدئي.
