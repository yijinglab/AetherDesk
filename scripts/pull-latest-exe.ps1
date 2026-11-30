# scripts/pull-latest-exe.ps1
# 从 GitHub Actions 公开或已授权构建产物拉取最新 Windows x64 可执行文件
param(
    [string]$Repo = "yijinglab/AetherDesk",
    [string]$Branch = "main"
)

$ErrorActionPreference = "Stop"
$OutDir = Join-Path $PSScriptRoot "..\dist-local"

if (Get-Command gh -ErrorAction SilentlyContinue) {
    Write-Host "[AetherDesk] Querying latest successful cloud build on '$Branch' via gh CLI..." -ForegroundColor Cyan
    $RunId = gh run list --repo $Repo --workflow "build-windows.yml" --branch $Branch --status success --limit 1 --json databaseId --jq ".[0].databaseId"
    if (-not $RunId) {
        Write-Error "No completed successful build found on branch '$Branch'."
    }
    if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
    New-Item -ItemType Directory -Path $OutDir | Out-Null
    gh run download $RunId --repo $Repo --name "aetherdesk-win-x64" --dir $OutDir
    Write-Host "[AetherDesk] Binaries downloaded to $OutDir" -ForegroundColor Green
    Get-ChildItem $OutDir | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}}
} else {
    Write-Host "[AetherDesk] Querying latest GitHub Release / Actions status via REST API..." -ForegroundColor Cyan
    $ApiUrl = "https://api.github.com/repos/$Repo/actions/runs?branch=$Branch&status=success&per_page=1"
    $Resp = Invoke-RestMethod -Uri $ApiUrl -Headers @{ "User-Agent" = "AetherDesk-PullScript" }
    if ($Resp.workflow_runs.Count -eq 0) {
        Write-Warning "No completed workflow runs found yet. Visit https://github.com/$Repo/actions"
        exit 1
    }
    $LatestRun = $Resp.workflow_runs[0]
    Write-Host "Latest green build: Run #$($LatestRun.run_number) ($($LatestRun.html_url))" -ForegroundColor Green
    Write-Host "Install GitHub CLI ('winget install GitHub.cli') for one-command artifact download, or download directly from the link above." -ForegroundColor Yellow
}
