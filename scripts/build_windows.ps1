[CmdletBinding()]
param(
    [string]$Python = "python",
    [string]$OutputDir = (Join-Path (Split-Path -Parent $PSScriptRoot) "dist")
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$Root = Split-Path -Parent $PSScriptRoot
$TempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("nubl-build-" + [guid]::NewGuid().ToString("N"))
$Venv = Join-Path $TempRoot "venv"
$BuildDir = Join-Path $TempRoot "build"
$SpecDir = Join-Path $TempRoot "spec"

function Invoke-Python {
    param([Parameter(Mandatory = $true)][string[]]$Arguments)
    & $Python @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "Python command failed with exit code ${LASTEXITCODE}: $Python $($Arguments -join ' ')"
    }
}

try {
    $Version = (& $Python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')").Trim()
    if ($LASTEXITCODE -ne 0 -or $Version -ne "3.11") {
        throw "Python 3.11 is required; detected '$Version' from '$Python'"
    }

    New-Item -ItemType Directory -Force -Path $TempRoot | Out-Null

    # Install build dependencies only in an ephemeral virtual environment.
    Invoke-Python @("-m", "venv", $Venv)
    $VenvPython = Join-Path $Venv "Scripts\python.exe"
    & $VenvPython -m pip install --upgrade pip
    if ($LASTEXITCODE -ne 0) { throw "pip upgrade failed" }
    & $VenvPython -m pip install -e "${Root}[test]" pyinstaller
    if ($LASTEXITCODE -ne 0) { throw "Project/PyInstaller installation failed" }

    New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue (Join-Path $OutputDir "Nubl.exe")

    # The script is the package module itself; --paths makes the src layout importable.
    & $VenvPython -m PyInstaller `
        --noconfirm `
        --clean `
        --windowed `
        --onefile `
        --name Nubl `
        --paths (Join-Path $Root "src") `
        --distpath $OutputDir `
        --workpath $BuildDir `
        --specpath $SpecDir `
        --collect-all PySide6 `
        --hidden-import nubl.__main__ `
        --hidden-import nubl.ui.main_window `
        (Join-Path $Root "src\nubl\__main__.py")
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed" }

    $Executable = Join-Path $OutputDir "Nubl.exe"
    if (-not (Test-Path $Executable)) { throw "Expected executable was not created: $Executable" }
    Write-Host "Built $Executable"
}
finally {
    if (Test-Path $TempRoot) {
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $TempRoot
    }
}
