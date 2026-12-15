@echo off
setlocal

set "NUBL_DIR=%~dp0"
set "OPENASM_DIR=C:\Users\DELL\Downloads\open-asm-audit"

where docker.exe >nul 2>&1
if errorlevel 1 (
    echo Docker غير متاح في PATH.
    exit /b 1
)

set "DOCKER_DESKTOP=C:\Program Files\Docker\Docker\Docker Desktop.exe"
if exist "%DOCKER_DESKTOP%" (
    tasklist /FI "IMAGENAME eq Docker Desktop.exe" 2>nul | find /I "Docker Desktop.exe" >nul
    if errorlevel 1 start "" "%DOCKER_DESKTOP%"
)

set /a tries=0
:waitdocker
docker info >nul 2>&1
if not errorlevel 1 goto dockready
set /a tries+=1
if %tries% geq 60 goto dockerfailed
timeout /t 2 /nobreak >nul
goto waitdocker

:dockready
if exist "%OPENASM_DIR%\docker-compose.yml" (
    cd /d "%OPENASM_DIR%"
    docker compose up -d
    if errorlevel 1 exit /b 1
)

cd /d "%NUBL_DIR%"
start "" "%NUBL_DIR%dist\Nubl.exe"
exit /b 0

:dockerfailed
echo تعذر تشغيل Docker Engine أو Docker Desktop.
exit /b 1
