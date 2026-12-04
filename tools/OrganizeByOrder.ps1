# Range une série de listes iBlocklist téléchargées les unes après les autres
# (organisations, FAI, pays…) : le fichier n°1 créé après -Since reçoit le nom n°1, etc.
# Les téléchargements doivent avoir été lancés dans l'ordre de -Names, à quelques secondes d'intervalle.
#
# Chaque fichier "identifiant.gz" devient "Nom [identifiant].p2p.gz", est rangé dans
# Téléchargements\iBlocklist\<Dossier> et copié dans lists\<Dossier> (le dossier = la catégorie dans l'appli).
#
# Usage : powershell -ExecutionPolicy Bypass -File tools\OrganizeByOrder.ps1 -Names noms.txt -Folder "Organisations" -Since "2026-12-03T18:24"
param(
    [Parameter(Mandatory)] [string]$Names,
    [Parameter(Mandatory)] [string]$Folder,
    [Parameter(Mandatory)] [datetime]$Since,
    # Nom des fichiers : identifiant de 20 lettres, ou code pays de 2 lettres pour la catégorie "country"
    [string]$Pattern = '^(?<id>[a-z]{20})( \(\d+\))?\.(gz|zip)$',
    [string]$Downloads = (Join-Path $env:USERPROFILE 'Downloads')
)

$utf8 = New-Object System.Text.UTF8Encoding($false)
$order = [IO.File]::ReadAllLines((Resolve-Path $Names), $utf8) | Where-Object { $_.Trim() }
$files = Get-ChildItem $Downloads -File |
    Where-Object { $_.CreationTime -ge $Since -and $_.Extension -in '.gz', '.zip' -and $_.Name -match $Pattern } |
    Sort-Object CreationTime

if ($files.Count -ne $order.Count) {
    Write-Error "$($files.Count) fichiers trouvés pour $($order.Count) noms : rien n'est déplacé (téléchargements incomplets ?)."
    exit 1
}

$target = Join-Path (Join-Path $Downloads 'iBlocklist') $Folder
$lists = Join-Path (Join-Path $PSScriptRoot '..\lists') $Folder
New-Item -ItemType Directory -Force $target, $lists | Out-Null
$invalid = [IO.Path]::GetInvalidFileNameChars()

for ($i = 0; $i -lt $order.Count; $i++) {
    $file = $files[$i]
    $head = [byte[]]::new(2)
    $fs = [IO.File]::OpenRead($file.FullName); [void]$fs.Read($head, 0, 2); $fs.Close()
    $ok = ($head[0] -eq 0x1F -and $head[1] -eq 0x8B) -or ($head[0] -eq 0x50 -and $head[1] -eq 0x4B)
    if (-not $ok) { Write-Warning "$($order[$i]) : $($file.Name) n'est pas une archive, ignoré"; continue }

    $id = ([regex]::Match($file.Name, $Pattern)).Groups['id'].Value
    $name = -join ($order[$i].ToCharArray() | ForEach-Object { if ($invalid -contains $_) { '-' } else { $_ } })
    $ext = if ($head[0] -eq 0x50) { '.p2p.zip' } else { '.p2p.gz' }
    $newName = "$name [$id]$ext"
    $dest = Join-Path $target $newName
    Move-Item -LiteralPath $file.FullName -Destination $dest -Force
    Copy-Item -LiteralPath $dest -Destination (Join-Path $lists $newName) -Force
    [pscustomobject]@{ Liste = $order[$i]; Fichier = $id; Taille = $file.Length; Cree = $file.CreationTime.ToString('HH:mm:ss') }
}
