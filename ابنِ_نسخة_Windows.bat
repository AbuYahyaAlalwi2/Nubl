@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo بيئة Python الافتراضية غير موجودة.
    exit /b 1
)
if not exist "assets\openasm-ui-release\index.html" (
    echo واجهة OpenASM المدمجة غير موجودة. ابنِ console وانسخ ناتج dist إلى assets\openasm-ui-release أولاً.
    exit /b 1
)
".venv\Scripts\python.exe" -m PyInstaller Nubl.spec --noconfirm --distpath dist\Nubl-desktop --workpath build\Nubl-desktop
if errorlevel 1 exit /b %errorlevel%
if not exist "dist\Nubl-desktop\Nubl.exe" (
    echo لم يُنشأ الملف التنفيذي المتوقع.
    exit /b 1
)
echo اكتمل البناء: dist\Nubl-desktop\Nubl.exe
exit /b 0
