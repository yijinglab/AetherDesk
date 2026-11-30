# scripts/pull-latest-exe.ps1
# 一键从 GitHub m1-latest 滚动预发布版拉取最新云端编译的 Windows x64 可执行文件（无需安装 gh CLI）
param(
    [string]$Repo = "yijinglab/AetherDesk",
    [string]$Tag = "m1-latest"
)

$ErrorActionPreference = "Stop"
$OutDir = Join-Path $PSScriptRoot "..\dist-local"

Write-Host "[AetherDesk] Fetching rolling M1 prebuilt Windows x64 binaries from $Repo ($Tag)..." -ForegroundColor Cyan
$Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers @{ "User-Agent" = "AetherDesk-PullScript" }

if (-not $Rel.assets -or $Rel.assets.Count -eq 0) {
    Write-Error "No assets found in release tag '$Tag'."
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

foreach ($asset in $Rel.assets) {
    $dest = Join-Path $OutDir $asset.name
    Write-Host "  -> Downloading $($asset.name) ($([math]::Round($asset.size / 1MB, 2)) MB)..." -ForegroundColor Yellow
    curl.exe -sL $asset.browser_download_url -o $dest
}

Write-Host "[AetherDesk] All Windows x64 executables ready in: $OutDir" -ForegroundColor Green
Get-ChildItem $OutDir | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}}
