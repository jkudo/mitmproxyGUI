# Generates src/MitmproxyGui/Assets/app.ico (multi-size, PNG-compressed entries).
# usage: pwsh tools/make_icon.ps1
Add-Type -AssemblyName System.Drawing

$out = Join-Path $PSScriptRoot "..\src\MitmproxyGui\Assets\app.ico"
New-Item -ItemType Directory -Force (Split-Path $out) | Out-Null

function New-IconPng([int]$size) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.Clear([System.Drawing.Color]::Transparent)

    $s = [single]$size
    $pad = $s * 0.04
    $r = $s * 0.22
    $rect = New-Object System.Drawing.RectangleF $pad, $pad, ($s - 2 * $pad), ($s - 2 * $pad)
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $d = $r * 2
    $path.AddArc($rect.X, $rect.Y, $d, $d, 180, 90)
    $path.AddArc($rect.Right - $d, $rect.Y, $d, $d, 270, 90)
    $path.AddArc($rect.Right - $d, $rect.Bottom - $d, $d, $d, 0, 90)
    $path.AddArc($rect.X, $rect.Bottom - $d, $d, $d, 90, 90)
    $path.CloseFigure()
    $c1 = [System.Drawing.Color]::FromArgb(255, 32, 96, 200)
    $c2 = [System.Drawing.Color]::FromArgb(255, 18, 52, 120)
    $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, $c1, $c2, 90.0
    $g.FillPath($brush, $path)

    # two opposite arrows = traffic passing through the proxy
    $penW = [Math]::Max(1.5, $s * 0.085)
    $white = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), $penW
    $white.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
    $white.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
    $white.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
    $amber = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 255, 196, 60)), $penW
    $amber.StartCap = $white.StartCap; $amber.EndCap = $white.EndCap; $amber.LineJoin = $white.LineJoin

    $l = $s * 0.24; $rt = $s * 0.76; $h = $s * 0.11
    $y1 = $s * 0.37
    $g.DrawLine($white, $l, $y1, $rt, $y1)
    $g.DrawLines($white, [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF ($rt - $h), ($y1 - $h)),
        (New-Object System.Drawing.PointF $rt, $y1),
        (New-Object System.Drawing.PointF ($rt - $h), ($y1 + $h))))
    $y2 = $s * 0.63
    $g.DrawLine($amber, $l, $y2, $rt, $y2)
    $g.DrawLines($amber, [System.Drawing.PointF[]]@(
        (New-Object System.Drawing.PointF ($l + $h), ($y2 - $h)),
        (New-Object System.Drawing.PointF $l, $y2),
        (New-Object System.Drawing.PointF ($l + $h), ($y2 + $h))))

    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream
    $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    return , $ms.ToArray()
}

$sizes = 16, 20, 24, 32, 40, 48, 64, 256
$images = foreach ($sz in $sizes) { , (New-IconPng $sz) }

$fs = [System.IO.File]::Create($out)
$bw = New-Object System.IO.BinaryWriter $fs
$bw.Write([uint16]0); $bw.Write([uint16]1); $bw.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $sz = $sizes[$i]; $data = $images[$i]
    $dim = if ($sz -ge 256) { 0 } else { $sz }
    $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
    $bw.Write([uint16]1); $bw.Write([uint16]32)
    $bw.Write([uint32]$data.Length); $bw.Write([uint32]$offset)
    $offset += $data.Length
}
foreach ($data in $images) { $bw.Write($data) }
$bw.Dispose()
Write-Output "wrote $out"
