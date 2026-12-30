# Singport mark, drawn with the care of a product icon:
# - a smooth squircle with a soft top-to-bottom lime gradient,
# - an S-curved bolt (cubic curves, needle tips) with a dark green gradient,
#   a faint highlight on its lit edge and a soft contact shadow,
# - optical centring and a size that leaves a calm margin.
param(
  [Parameter(Mandatory=$true)][string]$OutDir,
  [int]$Base = 2048,
  [int[]]$Sizes = @(512, 256, 128, 64, 32, 16)
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
[void][System.IO.Directory]::CreateDirectory($OutDir)

function Hex([string]$value) { [System.Drawing.ColorTranslator]::FromHtml($value) }

# The bolt in a 24 x 24 unit box: an S-curved lightning with needle tips.
$segments = @(
  @{ kind = 'M'; p = @(11, 21) },
  @{ kind = 'L'; p = @(10, 21) },
  @{ kind = 'L'; p = @(11, 14) },
  @{ kind = 'L'; p = @(7.5, 14) },
  @{ kind = 'C'; a = @(6.92, 14); b = @(6.93, 13.68); p = @(7.12, 13.34) },
  @{ kind = 'C'; a = @(7.31, 13.00); b = @(7.17, 13.26); p = @(7.19, 13.22) },
  @{ kind = 'C'; a = @(8.48, 10.94); b = @(10.42, 7.54); p = @(13, 3) },
  @{ kind = 'L'; p = @(14, 3) },
  @{ kind = 'L'; p = @(13, 10) },
  @{ kind = 'L'; p = @(16.5, 10) },
  @{ kind = 'C'; a = @(16.99, 10); b = @(17.06, 10.33); p = @(16.97, 10.51) },
  @{ kind = 'L'; p = @(16.90, 10.66) },
  @{ kind = 'C'; a = @(12.96, 17.55); b = @(11, 21); p = @(11, 21) }
)
$bboxX = 6.92, 17.06; $bboxY = 3, 21

function BoltPath([double]$unit, [double]$dx, [double]$dy) {
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  function P([double[]]$v) { New-Object System.Drawing.PointF ([float](($v[0] * $unit) + $dx)), ([float](($v[1] * $unit) + $dy)) }
  foreach ($s in $segments) {
    switch ($s.kind) {
      'M' { $script:last = P $s.p }
      'L' { $path.AddLine($script:last, (P $s.p)); $script:last = P $s.p }
      'C' { $path.AddBezier($script:last, (P $s.a), (P $s.b), (P $s.p)); $script:last = P $s.p }
    }
  }
  $path.CloseFigure()
  return $path
}

function SquirclePath([double]$size) {
  # Superellipse-like corner: cubic approximation with a 46% handle, radius 24%.
  $path = New-Object System.Drawing.Drawing2D.GraphicsPath
  $r = $size * 0.235; $k = 0.5522847498 * $r
  $s = $size
  $path.AddLine($r, 0, ($s - $r), 0)
  $path.AddBezier(($s - $r), 0, ($s - $r + $k), 0, $s, ($r - $k), $s, $r)
  $path.AddLine($s, $r, $s, ($s - $r))
  $path.AddBezier($s, ($s - $r), $s, ($s - $r + $k), ($s - $r + $k), $s, ($s - $r), $s)
  $path.AddLine(($s - $r), $s, $r, $s)
  $path.AddBezier($r, $s, ($r - $k), $s, 0, ($s - $r + $k), 0, ($s - $r))
  $path.AddLine(0, ($s - $r), 0, $r)
  $path.AddBezier(0, $r, 0, ($r - $k), ($r - $k), 0, $r, 0)
  $path.CloseFigure()
  return $path
}

function New-Mark([int]$size) {
  $bitmap = New-Object System.Drawing.Bitmap $size, $size
  $g = [System.Drawing.Graphics]::FromImage($bitmap)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic

  # Canvas.
  $canvas = SquirclePath $size
  $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.Rectangle 0, 0, $size, $size), (Hex '#e4fcb6'), (Hex '#c9ee8a'), 90.0
  $blend = New-Object System.Drawing.Drawing2D.ColorBlend 3
  $blend.Positions = [single[]](0, 0.55, 1)
  $blend.Colors = [System.Drawing.Color[]]((Hex '#e9fdc0'), (Hex '#d9f6a9'), (Hex '#c4ec84'))
  $bg.InterpolationColors = $blend
  $g.FillPath($bg, $canvas)

  # A soft light from the top edge, as if the tile were glass.
  $sheen = New-Object System.Drawing.Drawing2D.GraphicsPath
  $sheen.AddEllipse(-$size * 0.25, -$size * 0.62, $size * 1.5, $size * 1.05)
  $sheenBrush = New-Object System.Drawing.Drawing2D.PathGradientBrush $sheen
  $sheenBrush.CenterColor = [System.Drawing.Color]::FromArgb(70, 255, 255, 255)
  $sheenBrush.SurroundColors = [System.Drawing.Color[]]([System.Drawing.Color]::FromArgb(0, 255, 255, 255))
  $g.SetClip($canvas)
  $g.FillPath($sheenBrush, $sheen)
  $g.ResetClip()

  # Bolt geometry: 56% of the tile tall, centred on the bolt's own bounding box.
  $unit = ($size * 0.56) / ($bboxY[1] - $bboxY[0])
  $dx = ($size / 2.0) - ((($bboxX[0] + $bboxX[1]) / 2.0) * $unit)
  $dy = ($size / 2.0) - ((($bboxY[0] + $bboxY[1]) / 2.0) * $unit)
  $bolt = BoltPath $unit $dx $dy

  # Contact shadow: a few widening, fading copies stand in for a blur.
  $g.SetClip($canvas)
  for ($i = 6; $i -ge 1; $i--) {
    $shadow = BoltPath $unit ($dx + $size * 0.004 * $i) ($dy + $size * 0.012 * $i)
    $alpha = [int](5 + (6 - $i) * 3)
    $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb($alpha, 0x1c, 0x3a, 0x1c))
    $g.FillPath($brush, $shadow)
    $brush.Dispose()
  }
  $g.ResetClip()

  # Bolt body: darker at the bottom, a touch lighter at the top.
  $top = [float]($bboxY[0] * $unit + $dy); $bottom = [float]($bboxY[1] * $unit + $dy)
  $rect = New-Object System.Drawing.RectangleF 0, $top, $size, ($bottom - $top)
  $body = New-Object System.Drawing.Drawing2D.LinearGradientBrush $rect, (Hex '#27503f'), (Hex '#10241d'), 90.0
  $bodyBlend = New-Object System.Drawing.Drawing2D.ColorBlend 3
  $bodyBlend.Positions = [single[]](0, 0.5, 1)
  $bodyBlend.Colors = [System.Drawing.Color[]]((Hex '#2c5847'), (Hex '#193a2f'), (Hex '#10261f'))
  $body.InterpolationColors = $bodyBlend
  $g.FillPath($body, $bolt)

  # Lit edge: a hairline down the left side of the bolt, fading out downwards.
  $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(70, 255, 255, 255)), ([float]($size * 0.004))
  $pen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
  $g.DrawPath($pen, $bolt)

  $g.Dispose()
  return $bitmap
}

function Resize($source, [int]$size, [string]$file) {
  $bitmap = New-Object System.Drawing.Bitmap $size, $size
  $g = [System.Drawing.Graphics]::FromImage($bitmap)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $g.DrawImage($source, (New-Object System.Drawing.Rectangle 0, 0, $size, $size))
  $g.Dispose()
  $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
  $bitmap.Dispose()
}

$master = New-Mark $Base
foreach ($size in $Sizes) {
  $bitmap = if ($size -eq $Base) { $master } else { $null }
  if ($bitmap) {
    $bitmap.Save((Join-Path $OutDir "icon-$size.png"), [System.Drawing.Imaging.ImageFormat]::Png)
  } else {
    Resize $master $size (Join-Path $OutDir "icon-$size.png")
  }
}
# A contact sheet: every size side by side on a neutral background.
$sheet = New-Object System.Drawing.Bitmap 1200, 620
$g = [System.Drawing.Graphics]::FromImage($sheet)
$g.Clear([System.Drawing.Color]::FromArgb(255, 23, 32, 28))
$g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
$x = 40
foreach ($size in 512, 256, 128, 64, 32, 16) {
  $image = [System.Drawing.Image]::FromFile((Join-Path $OutDir "icon-$size.png"))
  $g.DrawImage($image, $x, (560 - $size), $size, $size)
  $x += $size + 40
  $image.Dispose()
}
$g.Dispose()
$sheet.Save((Join-Path $OutDir 'sheet.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$sheet.Dispose(); $master.Dispose()
"rendered into $OutDir"
