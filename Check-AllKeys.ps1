
# MyAI Manager - Check and Clean Invalid API Keys
# Only HTTP 401 keys are removed.
# Existing all.env is the only keys file.

$ErrorActionPreference = "Stop"
$File = "$HOME\Downloads\all.env"

if (!(Test-Path -LiteralPath $File)) {
    Write-Host "all.env not found" -ForegroundColor Red
    exit 1
}

$Lines = [IO.File]::ReadAllLines($File)
$Kept = New-Object 'System.Collections.Generic.List[string]'
$Removed = @()
$Tested = 0

foreach ($Line in $Lines) {

    if ($Line -notmatch '^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$') {
        $Kept.Add($Line)
        continue
    }

    $Name = $Matches[1]
    $Key = $Matches[2].Trim()
    $Key = $Key -replace '\s+#.*$', ''
    $Key = $Key.Trim().Trim('"').Trim("'")

    if (!$Key) {
        $Kept.Add($Line)
        continue
    }

    $Provider = $null
    $Url = $null
    $Headers = @{}

    if ($Name -match '^GROQ_API_KEY(?:_\d+)?$') {
        $Provider = "Groq"
        $Url = "https://api.groq.com/openai/v1/models"
        $Headers = @{ Authorization = "Bearer $Key" }
    }
    elseif ($Name -match '^(GOOGLE_API_KEY|GEMINI_API_KEY)(?:_\d+)?$') {
        $Provider = "Gemini"
        $Url = "https://generativelanguage.googleapis.com/v1beta/models?pageSize=1"
        $Headers = @{ "x-goog-api-key" = $Key }
    }
    elseif ($Name -match '^DEEPSEEK_API_KEY(?:_\d+)?$') {
        $Provider = "DeepSeek"
        $Url = "https://api.deepseek.com/models"
        $Headers = @{ Authorization = "Bearer $Key" }
    }
    elseif ($Name -match '^OPENROUTER_API_KEY(?:_\d+)?$') {
        $Provider = "OpenRouter"
        $Url = "https://openrouter.ai/api/v1/key"
        $Headers = @{ Authorization = "Bearer $Key" }
    }
    elseif ($Name -match '^NVIDIA_API_KEY(?:_\d+)?$') {
        $Provider = "NVIDIA"
        $Url = "https://integrate.api.nvidia.com/v1/models"
        $Headers = @{ Authorization = "Bearer $Key" }
    }
    elseif ($Name -match '^UNRESTRICTEDAI_API_KEY(?:_\d+)?$') {
        $Provider = "Unrestricted AI"
        $Url = "https://api.unrestrictedaiapi.com/v1/models"
        $Headers = @{ Authorization = "Bearer $Key" }
    }

    # Preserve keys belonging to providers not configured here.
    if (!$Provider) {
        $Kept.Add($Line)
        continue
    }

    $Tested++
    Write-Host "`nTesting $Name [$Provider]..." -ForegroundColor Cyan

    $Code = "NETWORK"

    try {
        $Response = Invoke-WebRequest `
            -Uri $Url `
            -Headers $Headers `
            -Method GET `
            -TimeoutSec 20 `
            -UseBasicParsing `
            -ErrorAction Stop

        $Code = [int]$Response.StatusCode
    }
    catch {
        if ($_.Exception.Response) {
            try {
                $Code = [int]$_.Exception.Response.StatusCode
            }
            catch {
                $Code = "ERROR"
            }
        }
    }

    if ($Code -eq 401) {
        Write-Host "INVALID KEY - REMOVED" -ForegroundColor Red
        $Removed += $Name
    }
    else {
        $Kept.Add($Line)

        if ($Code -is [int] -and $Code -ge 200 -and $Code -lt 300) {
            Write-Host "WORKING - KEPT" -ForegroundColor Green
        }
        elseif ($Code -eq 429) {
            Write-Host "RATE LIMIT - KEPT" -ForegroundColor Yellow
        }
        elseif ($Code -eq 402) {
            Write-Host "BILLING REQUIRED - KEPT" -ForegroundColor Yellow
        }
        else {
            Write-Host "HTTP $Code - KEPT FOR REVIEW" -ForegroundColor Yellow
        }
    }

    $Key = $null
    $Headers = $null

    Start-Sleep -Milliseconds 500
}

if ($Removed.Count -gt 0) {
    [IO.File]::WriteAllLines(
        $File,
        [string[]]$Kept.ToArray(),
        [System.Text.UTF8Encoding]::new($false)
    )
}

Write-Host "`n========== CLEANUP SUMMARY ==========" -ForegroundColor Cyan
Write-Host "Tested: $Tested"
Write-Host "Removed invalid keys: $($Removed.Count)" -ForegroundColor Red
Write-Host "Preserved keys: $($Kept.Count)" -ForegroundColor Green

if ($Removed.Count -gt 0) {
    Write-Host "`nRemoved variable names:" -ForegroundColor Red
    $Removed | ForEach-Object { Write-Host $_ }
}

Write-Host "`nall.env cleanup completed." -ForegroundColor Green
