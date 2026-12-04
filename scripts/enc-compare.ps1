# Compares encoder presets on scrolling terminal text (the case that turns into blocks).
# Local experiment only: it encodes a synthetic clip and reports SSIM / PSNR / bitrate / speed.
param(
    [string]$Ffmpeg = 'D:\Program Files\ffmpeg\bin\ffmpeg.exe',
    [string]$Size = '1574x884',
    [int]$Fps = 24,
    [int]$Seconds = 8,
    [int]$ScrollPxPerSec = 717,
    [string]$Only = '',
    [string[]]$Rates = @('2M', '4M')
)
$dir = Join-Path $env:TEMP 'enc-test'
New-Item -ItemType Directory -Force $dir | Out-Null
Set-Location $dir
Remove-Item (Join-Path $dir 'stdout.txt'), (Join-Path $dir '*.log') -Force -ErrorAction SilentlyContinue
Copy-Item 'D:\AetherDesk\crates\aether-media\src\abr.rs' (Join-Path $dir 'text.txt') -Force

# ffmpeg writes its normal progress to stderr; run it as a plain process and keep the log.
function Invoke-Ff([string]$ArgLine, [string]$LogName) {
    $log = Join-Path $dir $LogName
    $p = Start-Process -FilePath $Ffmpeg -ArgumentList $ArgLine -NoNewWindow -Wait -PassThru `
        -RedirectStandardError $log -RedirectStandardOutput (Join-Path $dir 'stdout.txt')
    [pscustomobject]@{ Code = $p.ExitCode; Log = (Get-Content $log -Raw -ErrorAction SilentlyContinue) }
}

$src = Join-Path $dir 'src.mkv'
Remove-Item $src -ErrorAction SilentlyContinue
$vf = "drawtext=fontfile='C\:/Windows/Fonts/consola.ttf':textfile=text.txt:expansion=none:fontcolor=0xf2f2f2:fontsize=14:line_spacing=1:x=12:y=h-t*$ScrollPxPerSec"
$null = Invoke-Ff "-y -hide_banner -f lavfi -i `"color=c=0x0c0c0c:s=${Size}:r=${Fps}:d=${Seconds}`" -vf `"$vf`" -c:v ffv1 `"$src`"" 'gen.log'
if (-not (Test-Path $src)) { throw 'source clip was not created' }

function Test-Variant([string]$Name, [string]$EncArgs) {
    $out = Join-Path $dir ('out_' + ($Name -replace '[^A-Za-z0-9]', '_') + '.mp4')
    Remove-Item $out -ErrorAction SilentlyContinue
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $enc = Invoke-Ff "-y -hide_banner -i `"$src`" $EncArgs -an `"$out`"" 'enc.log'
    $sw.Stop()
    if (-not (Test-Path $out) -or (Get-Item $out).Length -eq 0) {
        $why = ($enc.Log -split "`n" | Where-Object { $_ -match 'rror|nvalid|nknown|ailed' } | Select-Object -Last 1)
        return [pscustomobject]@{ Variant = $Name; Kbps = 'FAILED'; SSIM = ''; PSNR = ''; EncFps = ''; Note = $why }
    }
    $kbps = [math]::Round((Get-Item $out).Length * 8 / 1000 / $Seconds)
    $fmt = 'format=yuv420p'
    $qs = Invoke-Ff "-hide_banner -i `"$out`" -i `"$src`" -lavfi `"[0:v]$fmt[a];[1:v]$fmt[b];[a][b]ssim`" -f null -" 'qs.log'
    $qp = Invoke-Ff "-hide_banner -i `"$out`" -i `"$src`" -lavfi `"[0:v]$fmt[a];[1:v]$fmt[b];[a][b]psnr`" -f null -" 'qp.log'
    $ssim = if ($qs.Log -match 'All:([0-9.]+)') { $Matches[1] } else { '?' }
    $psnr = if ($qp.Log -match 'average:([0-9.]+)') { $Matches[1] } else { '?' }
    [pscustomobject]@{
        Variant = $Name; Kbps = $kbps; SSIM = $ssim; PSNR = $psnr
        EncFps = [math]::Round($Fps * $Seconds / $sw.Elapsed.TotalSeconds); Note = ''
    }
}

$g = '-bf 0 -g 9999 -pix_fmt nv12'
$rows = @()
foreach ($br in $Rates) {
    $kb = if ($br -match '^([0-9]+)M$') { [int]$Matches[1] * 1000 } elseif ($br -match '^([0-9]+)k$') { [int]$Matches[1] } else { 2000 }
    $max = "$([int]($kb * 1.5))k"
    $variants = [ordered]@{
        "amf speed vbr_lat $br"    = "-c:v h264_amf -usage lowlatency -quality speed -rc vbr_latency -b:v $br -maxrate $max $g"
        "amf balanced vbr_lat $br" = "-c:v h264_amf -usage lowlatency -quality balanced -rc vbr_latency -b:v $br -maxrate $max $g"
        "amf quality vbr_lat $br"  = "-c:v h264_amf -usage lowlatency -quality quality -rc vbr_latency -b:v $br -maxrate $max $g"
        "amf quality cbr $br"      = "-c:v h264_amf -usage lowlatency -quality quality -rc cbr -b:v $br $g"
        "x264 veryfast zl $br"     = "-c:v libx264 -preset veryfast -tune zerolatency -b:v $br -maxrate $max -bufsize $br -pix_fmt yuv420p -g 9999"
    }
    foreach ($k in $variants.Keys) {
        if ($Only -and $k -notmatch $Only) { continue }
        $rows += Test-Variant $k $variants[$k]
    }
}
$rows | Format-Table Variant, Kbps, SSIM, PSNR, EncFps, Note -AutoSize | Out-String -Width 220

