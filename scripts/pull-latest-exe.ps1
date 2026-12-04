# scripts/pull-latest-exe.ps1
# 一键从 GitHub 最新正式版 Release（或指定 Tag / m1-latest 滚动预发布版）拉取云端编译可执行文件
param(
    [string]$Repo = "yijinglab/AetherDesk",
    [string]$Tag = ""
)

$ErrorActionPreference = "Stop"
$Headers = @{ "User-Agent" = "AetherDesk-PullScript" }
$OutDir = Join-Path $PSScriptRoot "..\dist-local"

if ([string]::IsNullOrWhiteSpace($Tag)) {
    Write-Host "[AetherDesk] Querying latest versioned release from $Repo..." -ForegroundColor Cyan
    try {
        $Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/latest" -Headers $Headers
    } catch {
        Write-Host "[AetherDesk] No formal release found yet; falling back to rolling 'm1-latest'..." -ForegroundColor Yellow
        $Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/m1-latest" -Headers $Headers
    }
} else {
    Write-Host "[AetherDesk] Fetching release '$Tag' from $Repo..." -ForegroundColor Cyan
    $Rel = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repo/releases/tags/$Tag" -Headers $Headers
}

if (-not $Rel.assets -or $Rel.assets.Count -eq 0) {
    Write-Error "No assets found in release '$($Rel.tag_name)'."
}

if (-not (Test-Path $OutDir)) {
    New-Item -ItemType Directory -Path $OutDir | Out-Null
}

Write-Host "[AetherDesk] Release: $($Rel.tag_name) ($($Rel.name))" -ForegroundColor Cyan
foreach ($asset in $Rel.assets) {
    $dest = Join-Path $OutDir $asset.name
    Write-Host "  -> Downloading $($asset.name) ($([math]::Round($asset.size / 1MB, 2)) MB)..." -ForegroundColor Yellow
    curl.exe -sL $asset.browser_download_url -o $dest
}

Write-Host "[AetherDesk] All executables from '$($Rel.tag_name)' ready in: $OutDir" -ForegroundColor Green
Get-ChildItem $OutDir | Select-Object Name, @{Name="SizeMB";Expression={[math]::Round($_.Length / 1MB, 2)}}
