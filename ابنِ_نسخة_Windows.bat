@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo بيئة Python الافتراضية غير موجودة.
    exit /b 1
)
".venv\Scripts\python.exe" -m pip install -r requirements.txt
".venv\Scripts\python.exe" -m PyInstaller Nubl.spec --noconfirm --clean --distpath dist --workpath build
exit /b %errorlevel%
