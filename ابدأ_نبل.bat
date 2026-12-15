@echo off
setlocal
cd /d "%~dp0"
if exist ".venv\Scripts\python.exe" (
    ".venv\Scripts\python.exe" "main.py"
) else (
    echo لم يتم العثور على بيئة .venv.
    echo نفذ تثبيت البيئة اولا باستخدام README.md.
    pause
)
