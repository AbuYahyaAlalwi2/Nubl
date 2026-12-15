param(
    [Parameter(Mandatory = $true)]
    [string]$GitHubUsername,
    [string]$RepositoryName = "nubl"
)

Set-Location $PSScriptRoot

if (-not (Test-Path ".git")) {
    git init
}

git add -A
$hasChanges = git diff --cached --quiet
if ($LASTEXITCODE -ne 0) {
    git commit -m "Initial Nubl project snapshot"
}

$remoteUrl = "https://github.com/$GitHubUsername/$RepositoryName.git"
$existing = git remote get-url origin 2>$null
if ($LASTEXITCODE -ne 0) {
    git remote add origin $remoteUrl
} else {
    git remote set-url origin $remoteUrl
}

git branch -M main
git push -u origin main
