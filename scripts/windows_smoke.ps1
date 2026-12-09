[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Executable,
    [int]$TimeoutSeconds = 90
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

$SmokeRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("nubl-smoke-" + [guid]::NewGuid().ToString("N"))
$DataDir = Join-Path $SmokeRoot "data"
$Marker = Join-Path $SmokeRoot "event-loop-ready.txt"
$process = $null

try {
    New-Item -ItemType Directory -Force -Path $SmokeRoot, $DataDir | Out-Null
    $resolvedExecutable = (Resolve-Path $Executable).Path
    $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
    $startInfo.FileName = $resolvedExecutable
    $startInfo.WorkingDirectory = $SmokeRoot
    $startInfo.UseShellExecute = $false
    $startInfo.Environment["NUBL_SMOKE_READY_FILE"] = $Marker
    $startInfo.Environment["NUBL_SMOKE_TIMEOUT_MS"] = "5000"
    $startInfo.ArgumentList.Add("--data-dir")
    $startInfo.ArgumentList.Add($DataDir)
    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $startInfo
    if (-not $process.Start()) {
        throw "Could not start packaged executable: $resolvedExecutable"
    }

    if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
        & taskkill.exe /PID $process.Id /T /F | Out-Null
        throw "Packaged smoke test timed out after $TimeoutSeconds seconds"
    }
    if ($process.ExitCode -ne 0) {
        throw "Packaged smoke test exited with code $($process.ExitCode)"
    }
    if (-not (Test-Path -LiteralPath $Marker)) {
        throw "Packaged smoke test exited without an event-loop marker"
    }
    $markerText = Get-Content -LiteralPath $Marker -Raw
    if ($markerText -notmatch "event-loop-ready") {
        throw "Packaged smoke test wrote an invalid marker"
    }
    Write-Host "Packaged Windows smoke test passed: Qt event loop and MainWindow initialized."
}
finally {
    if ($null -ne $process) {
        if (-not $process.HasExited) {
            & taskkill.exe /PID $process.Id /T /F | Out-Null
        }
        $process.Dispose()
    }
    if (Test-Path -LiteralPath $SmokeRoot) {
        Remove-Item -LiteralPath $SmokeRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
