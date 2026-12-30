# Build the committed icon set of apps/desktop/icons from one 2048 px master:
# the loose PNGs, the macOS iconset (artwork at 82% of the canvas, as
# scripts/build-macos-icon.sh does), and the padded sizes an .icns needs.
param(
  [Parameter(Mandatory=$true)][string]$Master,
  [Parameter(Mandatory=$true)][string]$Stage
)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
[void][System.IO.Directory]::CreateDirectory((Join-Path $Stage 'icon.iconset'))
$source = [System.Drawing.Image]::FromFile($Master)

function Draw([int]$canvas, [int]$artwork, [string]$file) {
  $bitmap = New-Object System.Drawing.Bitmap $canvas, $canvas
  $g = [System.Drawing.Graphics]::FromImage($bitmap)
  $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
  $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
  $offset = [int](($canvas - $artwork) / 2)
  $g.DrawImage($source, (New-Object System.Drawing.Rectangle $offset, $offset, $artwork, $artwork))
  $g.Dispose()
  $bitmap.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
  $bitmap.Dispose()
}

# Filled sizes: what Windows and the window itself show.
Draw 512 512 (Join-Path $Stage 'icon-512.png')
Draw 512 512 (Join-Path $Stage 'icon.png')
Draw 256 256 (Join-Path $Stage '128x128@2x.png')
Draw 128 128 (Join-Path $Stage '128x128.png')
Draw 32 32 (Join-Path $Stage '32x32.png')
foreach ($size in 16, 24, 32, 48, 64, 128, 256, 1024) { Draw $size $size (Join-Path $Stage "full-$size.png") }

# macOS sizes: the mark sits at 82% of the canvas.
$iconset = Join-Path $Stage 'icon.iconset'
foreach ($size in 16, 32, 128, 256, 512) {
  foreach ($density in 1, 2) {
    $canvas = $size * $density
    $artwork = (($canvas * 82) + 50) / 100
    $suffix = ''
    if ($density -eq 2) { $suffix = '@2x' }
    Draw $canvas ([int][math]::Floor($artwork)) (Join-Path $iconset "icon_${size}x${size}${suffix}.png")
  }
}
Copy-Item (Join-Path $iconset 'icon_32x32@2x.png') (Join-Path $iconset 'icon_64x64.png') -Force
$source.Dispose()
"staged in $Stage"
