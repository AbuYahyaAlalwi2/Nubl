@echo off
setlocal

set "NUBL_DIR=%~dp0"
set "OPENASM_DIR=C:\Users\DELL\Downloads\open-asm-audit"
set "LOG_DIR=%LOCALAPPDATA%\Nubl"
set "LOG_FILE=%LOG_DIR%\launcher.log"
if not exist "%LOG_DIR%" mkdir "%LOG_DIR%" >nul 2>&1
echo [%DATE% %TIME%] Starting Nubl launcher.>"%LOG_FILE%"

where docker.exe >nul 2>&1
if errorlevel 1 (
    echo Docker CLI was not found in PATH.>>"%LOG_FILE%"
    exit /b 1
)

set "DOCKER_DESKTOP=C:\Program Files\Docker\Docker\Docker Desktop.exe"
if not exist "%DOCKER_DESKTOP%" set "DOCKER_DESKTOP=%LOCALAPPDATA%\Programs\DockerDesktop\Docker Desktop.exe"
if exist "%DOCKER_DESKTOP%" (
    tasklist /FI "IMAGENAME eq Docker Desktop.exe" 2>nul | find /I "Docker Desktop.exe" >nul
    if errorlevel 1 (
        echo Starting Docker Desktop: "%DOCKER_DESKTOP%">>"%LOG_FILE%"
        start "" "%DOCKER_DESKTOP%"
    )
) else (
    echo Docker Desktop executable was not found.>>"%LOG_FILE%"
)

set /a tries=0
:waitdocker
docker info >nul 2>&1
if not errorlevel 1 goto dockready
set /a tries+=1
if %tries% geq 180 (
    echo Docker Engine did not become ready within 6 minutes.>>"%LOG_FILE%"
    docker info >>"%LOG_FILE%" 2>&1
    exit /b 1
)
timeout /t 2 /nobreak >nul
goto waitdocker

:dockready
if exist "%OPENASM_DIR%\docker-compose.yml" (
    cd /d "%OPENASM_DIR%"
    echo Starting OpenASM services from "%OPENASM_DIR%".>>"%LOG_FILE%"
    docker compose up -d >>"%LOG_FILE%" 2>&1
    if errorlevel 1 (
        echo Docker Compose failed with exit code %ERRORLEVEL%.>>"%LOG_FILE%"
        exit /b 1
    )
) else (
    echo OpenASM compose file was not found: "%OPENASM_DIR%\docker-compose.yml">>"%LOG_FILE%"
    exit /b 1
)

cd /d "%NUBL_DIR%"
if not exist "%NUBL_DIR%dist\Nubl.exe" (
    echo Nubl executable was not found: "%NUBL_DIR%dist\Nubl.exe">>"%LOG_FILE%"
    exit /b 1
)
echo Launching Nubl.exe.>>"%LOG_FILE%"
start "" "%NUBL_DIR%dist\Nubl.exe"
timeout /t 3 /nobreak >nul
tasklist /FI "IMAGENAME eq Nubl.exe" 2>nul | find /I "Nubl.exe" >nul
if errorlevel 1 (
    echo Nubl.exe did not remain running after launch.>>"%LOG_FILE%"
    exit /b 1
)
echo Nubl started successfully.>>"%LOG_FILE%"
exit /b 0
