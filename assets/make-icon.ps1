# Crypton WinVulnAudit: yeşil C + beyaz kalkan/onay simgesi
Add-Type -AssemblyName System.Drawing
$ErrorActionPreference = 'Stop'
$icoOut = Join-Path $PSScriptRoot 'app.ico'
$pngOut = Join-Path $PSScriptRoot 'logo.png'
$appAssets = Join-Path (Split-Path $PSScriptRoot -Parent) 'WinVulnAudit\Assets'
$sizes = 16, 24, 32, 48, 64, 128, 256
function Pts($arr) { $arr | ForEach-Object { New-Object System.Drawing.PointF ($_[0]), ($_[1]) } }
function New-Frame([int]$size, [switch]$AsBitmap) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $g.Clear([System.Drawing.Color]::Transparent)
    $g.ScaleTransform($size / 256.0, $size / 256.0)
    $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#1C1D1F'))
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = 28; $d = $r * 2
    $path.AddArc(0, 0, $d, $d, 180, 90); $path.AddArc(256 - $d, 0, $d, $d, 270, 90)
    $path.AddArc(256 - $d, 256 - $d, $d, $d, 0, 90); $path.AddArc(0, 256 - $d, $d, $d, 90, 90)
    $path.CloseFigure(); $g.FillPath($bg, $path)
    $border = New-Object System.Drawing.Pen ([System.Drawing.ColorTranslator]::FromHtml('#3A3D42')), 4
    $g.DrawRectangle($border, 14, 14, 228, 228); $border.Dispose()
    $green = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#A6FF00'))
    $cPts = Pts @(@(188,76),@(156,48),@(100,48),@(56,92),@(56,164),@(100,208),@(156,208),@(188,180),@(162,160),@(146,176),@(112,176),@(88,152),@(88,104),@(112,80),@(146,80),@(162,96))
    $g.FillPolygon($green, [System.Drawing.PointF[]]$cPts); $green.Dispose()

    # White angular shield centered in C bowl
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
    $shield = New-Object System.Drawing.Drawing2D.GraphicsPath
    $shield.AddLines((Pts @(@(126,100),@(152,111),@(152,134))))
    $shield.AddBezier(152,134, 152,148, 140,155, 126,160)
    $shield.AddBezier(126,160, 112,155, 100,148, 100,134)
    $shield.AddLine(100,134, 100,111)
    $shield.CloseFigure()
    $g.FillPath($white, $shield)

    # Check cutout in Accents green so it reads against white shield
    $cut = New-Object System.Drawing.SolidBrush ([System.Drawing.ColorTranslator]::FromHtml('#A6FF00'))
    $pen = New-Object System.Drawing.Pen $cut, 5.5
    $pen.StartCap = 'Round'; $pen.EndCap = 'Round'; $pen.LineJoin = 'Round'
    $g.DrawLines($pen, (Pts @(@(112,130),@(122,140),@(141,116))))
    $pen.Dispose(); $cut.Dispose()
    $shield.Dispose(); $white.Dispose(); $bg.Dispose(); $g.Dispose()
    if ($AsBitmap) { return $bmp }
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    return ,$ms.ToArray()
}
$frames = foreach ($sz in $sizes) { ,(New-Frame $sz) }
$fs = [System.IO.File]::Create($icoOut); $bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([UInt16]0); $bw.Write([UInt16]1); $bw.Write([UInt16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $data = $frames[$i]; $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([UInt16]1); $bw.Write([UInt16]32); $bw.Write([UInt32]$data.Length); $bw.Write([UInt32]$offset)
    $offset += $data.Length
}
foreach ($data in $frames) { $bw.Write([byte[]]$data) }; $bw.Close()
$logoBmp = New-Frame 256 -AsBitmap
$logoBmp.Save($pngOut, [System.Drawing.Imaging.ImageFormat]::Png); $logoBmp.Dispose()
New-Item -ItemType Directory -Force -Path $appAssets | Out-Null
Copy-Item -Force $icoOut (Join-Path $appAssets 'app.ico'); Copy-Item -Force $pngOut (Join-Path $appAssets 'logo.png')
Write-Host "Olusturuldu: $icoOut / $pngOut"