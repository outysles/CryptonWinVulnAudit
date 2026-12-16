# Crypton WinVulnAudit: yeşil C + iki ton böcek (yeşil çerçeve, beyaz dolgu)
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
    $round = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = 28; $d = $r * 2
    $round.AddArc(0, 0, $d, $d, 180, 90); $round.AddArc(256 - $d, 0, $d, $d, 270, 90)
    $round.AddArc(256 - $d, 256 - $d, $d, $d, 0, 90); $round.AddArc(0, 256 - $d, $d, $d, 90, 90)
    $round.CloseFigure(); $g.FillPath($bg, $round)
    $border = New-Object System.Drawing.Pen ([System.Drawing.ColorTranslator]::FromHtml('#3A3D42')), 4
    $g.DrawRectangle($border, 14, 14, 228, 228); $border.Dispose()

    $lime = [System.Drawing.ColorTranslator]::FromHtml('#A6FF00')
    $green = New-Object System.Drawing.SolidBrush $lime
    $cPts = Pts @(@(188,76),@(156,48),@(100,48),@(56,92),@(56,164),@(100,208),@(156,208),@(188,180),@(162,160),@(146,176),@(112,176),@(88,152),@(88,104),@(112,80),@(146,80),@(162,96))
    $g.FillPolygon($green, [System.Drawing.PointF[]]$cPts)

    # --- Bug centered in C bowl (~126,128) ---
    $cx = 128.0; $cy = 126.0
    $g.TranslateTransform($cx, $cy)
    $g.ScaleTransform(1.12, 1.12)
    $g.TranslateTransform(-$cx, -$cy)
    $white = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::White)
    $gPen = New-Object System.Drawing.Pen $lime, 4.0
    $gPen.StartCap = 'Round'; $gPen.EndCap = 'Round'; $gPen.LineJoin = 'Round'
    $thin = New-Object System.Drawing.Pen $lime, 3.0
    $thin.StartCap = 'Round'; $thin.EndCap = 'Round'

    # Abdomen (lower hex-ish oval)
    $abdomen = New-Object System.Drawing.Drawing2D.GraphicsPath
    $abdomen.AddPolygon((Pts @(
        @(($cx-14), ($cy+2)), @(($cx+14), ($cy+2)),
        @(($cx+16), ($cy+14)), @(($cx+8), ($cy+26)),
        @(($cx-8), ($cy+26)), @(($cx-16), ($cy+14))
    )))
    $g.FillPath($white, $abdomen)
    $g.DrawPath($gPen, $abdomen)

    # Thorax (upper hex)
    $thorax = New-Object System.Drawing.Drawing2D.GraphicsPath
    $thorax.AddPolygon((Pts @(
        @(($cx-12), ($cy-4)), @(($cx+12), ($cy-4)),
        @(($cx+13), ($cy-16)), @(($cx), ($cy-24)),
        @(($cx-13), ($cy-16))
    )))
    $g.FillPath($white, $thorax)
    $g.DrawPath($gPen, $thorax)

    # Head
    $g.FillEllipse($white, [float]($cx-7), [float]($cy-34), 14, 12)
    $g.DrawEllipse($gPen, [float]($cx-7), [float]($cy-34), 14, 12)

    # Antennae
    $g.DrawLines($thin, (Pts @(@(($cx-3),($cy-32)), @(($cx-12),($cy-42)), @(($cx-16),($cy-40)))))
    $g.DrawLines($thin, (Pts @(@(($cx+3),($cy-32)), @(($cx+12),($cy-42)), @(($cx+16),($cy-40)))))

    # Legs (3 pairs)
    $g.DrawLine($thin, [float]($cx-14), [float]($cy+4),  [float]($cx-24), [float]($cy-2))
    $g.DrawLine($thin, [float]($cx+14), [float]($cy+4),  [float]($cx+24), [float]($cy-2))
    $g.DrawLine($thin, [float]($cx-15), [float]($cy+12), [float]($cx-26), [float]($cy+12))
    $g.DrawLine($thin, [float]($cx+15), [float]($cy+12), [float]($cx+26), [float]($cy+12))
    $g.DrawLine($thin, [float]($cx-14), [float]($cy+20), [float]($cx-24), [float]($cy+28))
    $g.DrawLine($thin, [float]($cx+14), [float]($cy+20), [float]($cx+24), [float]($cy+28))

    # Center seam on abdomen (green)
    $g.DrawLine($thin, [float]$cx, [float]($cy+4), [float]$cx, [float]($cy+24))

    $abdomen.Dispose(); $thorax.Dispose()
    $gPen.Dispose(); $thin.Dispose(); $white.Dispose(); $green.Dispose(); $bg.Dispose(); $g.Dispose()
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