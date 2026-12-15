@echo off
setlocal
cd /d "%~dp0"

echo =========================================
echo   إعداد بيئة نُبل (Nubl Setup)
echo =========================================

if not exist ".venv\Scripts\python.exe" (
    echo [1/4] إنشاء البيئة الافتراضية .venv...
    where py >nul 2>&1
    if %errorlevel%==0 (
        py -3 -m venv .venv
    ) else (
        python -m venv .venv
    )
    if errorlevel 1 (
        echo تعذر إنشاء البيئة الافتراضية. تأكد من تثبيت Python 3.10+.
        exit /b 1
    )
) else (
    echo [1/4] البيئة الافتراضية .venv موجودة مسبقاً.
)

echo [2/4] تحديث pip وتثبيت الاعتماديات...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo فشل تثبيت الحزم من requirements.txt.
    exit /b 1
)

echo [3/4] تثبيت متصفح Playwright Chromium لقارئ السياسات...
".venv\Scripts\python.exe" -m playwright install chromium

echo [4/4] التحقق من تهيئة قاعدة البيانات ومخزن الأدلة...
".venv\Scripts\python.exe" -c "from storage import Database; from core.runner.evidence_store import EvidenceStore; db = Database(); EvidenceStore(db); print('DB OK:', db.path)"
if errorlevel 1 (
    echo فشل التحقق من قاعدة البيانات.
    exit /b 1
)

echo.
echo اكتمل إعداد نُبل بنجاح! يمكنك التشغيل عبر ابدأ_نبل.bat
exit /b 0
