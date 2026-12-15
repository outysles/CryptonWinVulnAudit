# Crypton WinVulnAudit C-mark logosundan app.ico + logo.png üretir.
# Kullanım: powershell -ExecutionPolicy Bypass -File assets\make-icon.ps1
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'
$icoOut = Join-Path $PSScriptRoot 'app.ico'
$pngOut = Join-Path $PSScriptRoot 'logo.png'
$appAssets = Join-Path (Split-Path $PSScriptRoot -Parent) 'WinVulnAudit\Assets'
$sizes = 16, 24, 32, 48, 64, 128, 256

function Pts($arr) { $arr | ForEach-Object { New-Object System.Drawing.PointF $_[0], $_[1] } }

function New-Frame([int]$size, [switch]$AsBitmap) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.ScaleTransform($size / 256.0, $size / 256.0)

    $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#1C1D1F'))
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = 28; $d = $r * 2
    $path.AddArc(0, 0, $d, $d, 180, 90); $path.AddArc(256 - $d, 0, $d, $d, 270, 90)
    $path.AddArc(256 - $d, 256 - $d, $d, $d, 0, 90); $path.AddArc(0, 256 - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $g.FillPath($bg, $path)

    $border = New-Object System.Drawing.Pen ([System.Drawing.ColorTranslator]::FromHtml('#3A3D42')), 4
    $g.DrawRectangle($border, 14, 14, 228, 228)
    $border.Dispose()

    # Crypton C harf işareti (PathFinder / PrivEscCheck ile aynı silüet)
    $cyan = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#3DDCFF'))
    $cPts = Pts @(
        @(188,76), @(156,48), @(100,48), @(56,92), @(56,164), @(100,208), @(156,208), @(188,180),
        @(162,160), @(146,176), @(112,176), @(88,152), @(88,104), @(112,80), @(146,80), @(162,96)
    )
    $g.FillPolygon($cyan, [System.Drawing.PointF[]]$cPts)
    $cyan.Dispose()
    $bg.Dispose()
    $g.Dispose()

    if ($AsBitmap) { return $bmp }

    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return ,$ms.ToArray()
}

$frames = foreach ($sz in $sizes) { ,(New-Frame $sz) }
$fs = [System.IO.File]::Create($icoOut)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $data = $frames[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32)
    $bw.Write([UInt32]$data.Length); $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($data in $frames) { $bw.Write([byte[]]$data) }
$bw.Close()

$logoBmp = New-Frame 256 -AsBitmap
$logoBmp.Save($pngOut, [System.Drawing.Imaging.ImageFormat]::Png)
$logoBmp.Dispose()

New-Item -ItemType Directory -Force -Path $appAssets | Out-Null
Copy-Item -Force $icoOut (Join-Path $appAssets 'app.ico')
Copy-Item -Force $pngOut (Join-Path $appAssets 'logo.png')

Write-Host "Oluşturuldu: $icoOut"
Write-Host "Oluşturuldu: $pngOut"
Write-Host "Kopyalandı: $appAssets\app.ico, logo.png"
