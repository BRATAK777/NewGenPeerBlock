# ANCIEN LOGO, remplace le 04/12/2026 par les images de docs\logo (voir tools\LogoTool).
# Ne plus lancer ce script : il ecraserait le nouveau logo dans src\NewGenPeerBlock.App\Assets.
#
# Genere l'icone "tesseract" (hypercube 4D, 8-cellules) de NewGenPeerBlock.
#
# Le tesseract a 16 sommets (+-1, +-1, +-1, +-1) et 32 aretes : deux sommets sont
# relies quand ils different d'une seule coordonnee. On le projette en perspective
# de la 4D vers la 3D (les sommets w=+1 grossissent : cube exterieur, w=-1 : cube
# interieur), puis on le tourne en 3D et on le projette a plat.
#
# Usage : powershell -ExecutionPolicy Bypass -File tools\GenerateIcon.ps1
# Produit dans src\NewGenPeerBlock.App\Assets :
#   tesseract.ico        bleu : protection activee (exe, fenetre, barre des taches)
#   tesseract-off.ico    rouge : protection desactivee
#   tesseract.png        256 px bleu pour l'en-tete de la fenetre
#   tesseract-off.png    256 px rouge

Add-Type -AssemblyName System.Drawing

$assets = Join-Path $PSScriptRoot '..\src\NewGenPeerBlock.App\Assets'
New-Item -ItemType Directory -Force $assets | Out-Null

# ---------- Geometrie ----------
function Get-TesseractPoints {
    $d = 3.0                      # distance de la "camera" 4D
    $ay = 35 * [Math]::PI / 180   # rotation 3D autour de Y
    $ax = -24 * [Math]::PI / 180  # puis autour de X (on voit le dessus)
    $points = @()
    for ($i = 0; $i -lt 16; $i++) {
        $x = if ($i -band 1) { 1 } else { -1 }
        $y = if ($i -band 2) { 1 } else { -1 }
        $z = if ($i -band 4) { 1 } else { -1 }
        $w = if ($i -band 8) { 1 } else { -1 }
        $k = $d / ($d - $w)                 # perspective 4D -> 3D
        $X = $x * $k; $Y = $y * $k; $Z = $z * $k
        $X2 = $X * [Math]::Cos($ay) + $Z * [Math]::Sin($ay)      # rotation Y
        $Z2 = -$X * [Math]::Sin($ay) + $Z * [Math]::Cos($ay)
        $Y3 = $Y * [Math]::Cos($ax) - $Z2 * [Math]::Sin($ax)     # rotation X
        $points += , @($X2, -$Y3)
    }
    return , $points
}

function Get-TesseractEdges {
    $edges = @()
    for ($i = 0; $i -lt 16; $i++) {
        foreach ($bit in 1, 2, 4, 8) {
            $j = $i -bxor $bit
            if ($j -gt $i) {
                $kind = if ($bit -eq 8) { 'link' } elseif ($i -band 8) { 'outer' } else { 'inner' }
                $edges += , @($i, $j, $kind)
            }
        }
    }
    return , $edges
}

$points = Get-TesseractPoints
$edges = Get-TesseractEdges

$palettes = @{
    # Une seule teinte par etat : tout bleu quand la protection est activee, tout rouge sinon.
    on  = @{ outer = @(79, 195, 247); inner = @(56, 139, 253); link = @(40, 110, 230); border = @(42, 58, 85) }
    off = @{ outer = @(255, 99, 99); inner = @(232, 64, 64); link = @(190, 40, 40); border = @(110, 40, 40) }
}

# ---------- Dessin ----------
function New-TesseractBitmap([int]$size, $palette) {
    $bmp = New-Object System.Drawing.Bitmap $size, $size, ([System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $g.Clear([System.Drawing.Color]::Transparent)

    # Fond : carre arrondi sombre
    $r = [Math]::Max(2, $size * 0.22)
    $s = $size - 1
    $path = New-Object System.Drawing.Drawing2D.GraphicsPath
    $path.AddArc(0, 0, $r, $r, 180, 90)
    $path.AddArc($s - $r, 0, $r, $r, 270, 90)
    $path.AddArc($s - $r, $s - $r, $r, $r, 0, 90)
    $path.AddArc(0, $s - $r, $r, $r, 90, 90)
    $path.CloseFigure()
    $bg = New-Object System.Drawing.Drawing2D.LinearGradientBrush (New-Object System.Drawing.Point 0, 0), (New-Object System.Drawing.Point $size, $size), ([System.Drawing.Color]::FromArgb(255, 22, 36, 60)), ([System.Drawing.Color]::FromArgb(255, 9, 14, 24))
    $g.FillPath($bg, $path)
    if ($size -ge 32) {
        $c = $palette.border
        $g.DrawPath((New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, $c[0], $c[1], $c[2])), ([Math]::Max(1, $size / 128))), $path)
    }

    # Mise a l'echelle des points dans la zone utile
    $pad = $size * 0.15
    $xs = $points | ForEach-Object { $_[0] }; $ys = $points | ForEach-Object { $_[1] }
    $minX = ($xs | Measure-Object -Minimum).Minimum; $maxX = ($xs | Measure-Object -Maximum).Maximum
    $minY = ($ys | Measure-Object -Minimum).Minimum; $maxY = ($ys | Measure-Object -Maximum).Maximum
    $scale = ($size - 2 * $pad) / [Math]::Max($maxX - $minX, $maxY - $minY)
    $offX = ($size - ($maxX - $minX) * $scale) / 2 - $minX * $scale
    $offY = ($size - ($maxY - $minY) * $scale) / 2 - $minY * $scale
    $p2 = $points | ForEach-Object { , (New-Object System.Drawing.PointF ([float]($_[0] * $scale + $offX)), ([float]($_[1] * $scale + $offY))) }

    $width = [Math]::Max(1.0, $size * 0.026)
    $order = 'inner', 'link', 'outer'   # le cube exterieur par-dessus
    foreach ($glow in $true, $false) {
        if ($glow -and $size -lt 48) { continue }
        foreach ($kind in $order) {
            $c = $palette[$kind]
            $alpha = if ($glow) { 55 } elseif ($kind -eq 'link') { 210 } else { 255 }
            $w = if ($glow) { $width * 3 } else { $width }
            $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb($alpha, $c[0], $c[1], $c[2])), ([float]$w)
            $pen.StartCap = 'Round'; $pen.EndCap = 'Round'
            foreach ($e in $edges) {
                if ($e[2] -eq $kind) { $g.DrawLine($pen, $p2[$e[0]], $p2[$e[1]]) }
            }
        }
    }

    # Sommets (seulement en grand, invisibles en 16 px)
    if ($size -ge 48) {
        $dot = $width * 1.6
        for ($i = 0; $i -lt 16; $i++) {
            $c = if ($i -band 8) { $palette.outer } else { $palette.inner }
            $brush = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, [Math]::Min(255, $c[0] + 50), [Math]::Min(255, $c[1] + 50), [Math]::Min(255, $c[2] + 30)))
            $g.FillEllipse($brush, $p2[$i].X - $dot / 2, $p2[$i].Y - $dot / 2, $dot, $dot)
        }
    }
    $g.Dispose()
    return $bmp
}

# ---------- Ecriture du .ico (images DIB 32 bits, lisibles partout) ----------
function Get-DibBytes([System.Drawing.Bitmap]$bmp) {
    $w = $bmp.Width; $h = $bmp.Height
    $rect = New-Object System.Drawing.Rectangle 0, 0, $w, $h
    $data = $bmp.LockBits($rect, 'ReadOnly', [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
    $pixels = New-Object byte[] ($data.Stride * $h)
    [System.Runtime.InteropServices.Marshal]::Copy($data.Scan0, $pixels, 0, $pixels.Length)
    $bmp.UnlockBits($data)

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter $ms
    $bw.Write([int]40); $bw.Write([int]$w); $bw.Write([int]($h * 2))   # hauteur x2 : image + masque
    $bw.Write([int16]1); $bw.Write([int16]32); $bw.Write([int]0)
    $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0); $bw.Write([int]0)
    for ($y = $h - 1; $y -ge 0; $y--) { $bw.Write($pixels, $y * $data.Stride, $w * 4) }   # lignes de bas en haut
    $maskRow = [int]([Math]::Ceiling($w / 32.0) * 4)
    $bw.Write((New-Object byte[] ($maskRow * $h)))                                         # masque AND vide (l'alpha suffit)
    $bw.Flush()
    return , $ms.ToArray()
}

function Save-Ico([string]$path, $palette) {
    $sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
    $images = foreach ($s in $sizes) {
        $bmp = New-TesseractBitmap $s $palette
        if ($s -eq 256) {
            $ms = New-Object System.IO.MemoryStream
            $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png)   # 256 px en PNG (format standard des .ico)
            , $ms.ToArray()
        } else {
            , (Get-DibBytes $bmp)
        }
        $bmp.Dispose()
    }

    $fs = [System.IO.File]::Create($path)
    $bw = New-Object System.IO.BinaryWriter $fs
    $bw.Write([int16]0); $bw.Write([int16]1); $bw.Write([int16]$sizes.Count)
    $offset = 6 + 16 * $sizes.Count
    for ($i = 0; $i -lt $sizes.Count; $i++) {
        $s = $sizes[$i]; $dim = if ($s -ge 256) { 0 } else { $s }
        $bw.Write([byte]$dim); $bw.Write([byte]$dim); $bw.Write([byte]0); $bw.Write([byte]0)
        $bw.Write([int16]1); $bw.Write([int16]32)
        $bw.Write([int]$images[$i].Length); $bw.Write([int]$offset)
        $offset += $images[$i].Length
    }
    foreach ($img in $images) { $bw.Write($img) }
    $bw.Close()
}

Save-Ico (Join-Path $assets 'tesseract.ico') $palettes.on
Save-Ico (Join-Path $assets 'tesseract-off.ico') $palettes.off
foreach ($state in @(@('tesseract.png', $palettes.on), @('tesseract-off.png', $palettes.off))) {
    $png = New-TesseractBitmap 256 $state[1]
    $png.Save((Join-Path $assets $state[0]), [System.Drawing.Imaging.ImageFormat]::Png)
    $png.Dispose()
}
Get-ChildItem $assets | Select-Object Name, Length
