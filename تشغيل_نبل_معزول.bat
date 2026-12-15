@echo off
setlocal
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
    echo لم يتم العثور على بيئة .venv.
    echo نفذ خطوات التثبيت الواردة في README.md اولا.
    pause
    exit /b 1
)
".venv\Scripts\python.exe" "main.py"
exit /b %errorlevel%
