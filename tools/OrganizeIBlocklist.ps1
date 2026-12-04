# Renomme les listes telechargees sur iBlocklist (nommees par identifiant, ex. ydxerpxkpcfqjaybcssw.gz)
# en "Nom (Auteur) [identifiant].p2p.gz", les range dans Telechargements\iBlocklist
# et les copie dans le dossier lists\ du projet (listes integrees au logiciel).
#
# Usage : powershell -ExecutionPolicy Bypass -File tools\OrganizeIBlocklist.ps1 [-Since "2026-12-03T18:00"]
param(
    [string]$Downloads = (Join-Path $env:USERPROFILE 'Downloads'),
    [datetime]$Since = [datetime]::MinValue
)

$catalog = [ordered]@{
    srzondksmjuwsvmgdbhi = 'Anti-Infringement (I-Blocklist)'
    lakuncfhfhgiqghqxjzi = 'Government (I-Blocklist)'
    nrylrfwkqpcnqfszvunb = 'P2P Allow (I-Blocklist)'
    rynxmrknfjysesjtjlxy = 'Spammers (I-Blocklist)'
    dufcxgnbjsdwmwctgfuj = 'Pedophiles (I-Blocklist)'
    chykyvyiwrfszbqynhnd = 'US Government Blacklist (Squidblacklist)'
    tkyphgqwfqmawathcozn = 'Prime (Squidblacklist)'
    ffxgwdvcgelinvypvhuz = 'Malicious (Squidblacklist)'
    gzuamdjmitutrcvsmuwv = 'Piracy Related (Squidblacklist)'
    nndhjdnpxvydcupzaann = 'Pornography (Squidblacklist)'
    fruzekpkpzlmzozmuuhx = 'Ads and Trackers (Squidblacklist)'
    xafnpguypyaewkmuugbd = 'Proxies (Squidblacklist)'
    ydxerpxkpcfqjaybcssw = 'level1 (Bluetack)'
    gyisgnzbhppbvsphucsw = 'level2 (Bluetack)'
    uwnukjqktoggdknzrhgh = 'level3 (Bluetack)'
    imlmncgrkbnacgcwfjvh = 'edu (Bluetack)'
    plkehquoahljmyxjixpu = 'rangetest (Bluetack)'
    gihxqmhyunbxhbmgqrla = 'bogon (Bluetack)'
    dgxtneitpuvgqqcpfulq = 'ads (Bluetack)'
    llvtlsjyoyiczbkjsxpf = 'spyware (Bluetack)'
    xoebmbyexwuiogmbyprb = 'proxy (Bluetack)'
    cwworuawihqvocglcoss = 'badpeers (Bluetack)'
    xshktygkujudfnjfioro = 'Microsoft (Bluetack)'
    mcvxsnihddgutbjfbghy = 'spider (Bluetack)'
    usrcshglbiilevmyfhse = 'hijacked (Bluetack)'
    xpbqleszmajjesnzddhv = 'dshield (Bluetack)'
    ficutxiwawokxlcyoeye = 'forumspam (Bluetack)'
    ghlzqtqxnzctvvajwwag = 'webexploit (Bluetack)'
    bcoepfyewziejvcqyhqo = 'iana-reserved (Bluetack)'
    cslpybexmxyuacbyuvib = 'iana-private (Bluetack)'
    pwqnlynprfgtjbgqoizj = 'iana-multicast (Bluetack)'
    jhaoawihmfxgnvmaqffp = 'fornonlancomputers (Bluetack)'
    mtxmiireqmjzazcsoiem = 'exclusions (Bluetack)'
    zbdlwrqkabxbcppvrnos = 'DROP (Spamhaus)'
    npkuuhuxcsllnhoamkvm = 'CINS Army (CINSscore)'
    pbqcylkejciyhmwttify = 'malc0de (malc0de)'
    zhogegszwduurnvsyhdf = 'adservers (Yoyo)'
    lujdnbasfaaixitgmxpp = 'bogon (cidr-report)'
    czvaehmjpsnwwttrdoyl = 'cruzit web attacks (CruzIT)'
    # Listes de domaines (File Format : hosts)
    qlprgwgdkojunfdlzsiv = 'HOSTS (Bluetack)'
    cgbdjfsybgpgyjpqhsnd = 'malware domain list (MalwareDomainList)'
}
$hostsLists = 'qlprgwgdkojunfdlzsiv', 'cgbdjfsybgpgyjpqhsnd'

$target = Join-Path $Downloads 'iBlocklist'
$lists = Join-Path $PSScriptRoot '..\lists'
New-Item -ItemType Directory -Force $target, $lists | Out-Null

$report = foreach ($id in $catalog.Keys) {
    # Le plus recent si Chrome a cree des doublons "id (1).gz"
    $file = Get-ChildItem $Downloads -File -Filter "$id*" |
        Where-Object { $_.LastWriteTime -ge $Since -and $_.Extension -in '.gz', '.zip' } |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if (-not $file) { [pscustomobject]@{ Liste = $catalog[$id]; Etat = 'MANQUANT'; Taille = 0 }; continue }

    # Verifie que c'est bien une archive (gzip = 1F 8B, zip = PK) et pas une page d'erreur HTML
    $head = [byte[]]::new(2)
    $fs = [IO.File]::OpenRead($file.FullName); [void]$fs.Read($head, 0, 2); $fs.Close()
    $ok = ($head[0] -eq 0x1F -and $head[1] -eq 0x8B) -or ($head[0] -eq 0x50 -and $head[1] -eq 0x4B)
    if (-not $ok) { [pscustomobject]@{ Liste = $catalog[$id]; Etat = 'PAS UNE ARCHIVE'; Taille = $file.Length }; continue }

    $format = if ($id -in $hostsLists) { '.hosts' } else { '.p2p' }
    $ext = if ($head[0] -eq 0x50) { "$format.zip" } else { "$format.gz" }
    $newName = "$($catalog[$id]) [$id]$ext"
    $dest = Join-Path $target $newName
    # -LiteralPath : sinon PowerShell lit les crochets [id] comme un motif de recherche
    Move-Item -LiteralPath $file.FullName -Destination $dest -Force
    Copy-Item -LiteralPath $dest -Destination (Join-Path $lists $newName) -Force
    [pscustomobject]@{ Liste = $catalog[$id]; Etat = 'OK'; Taille = $file.Length }
}
$report | Format-Table -AutoSize | Out-String -Width 200
"OK : $(@($report | Where-Object Etat -eq 'OK').Count) / $($catalog.Count)"
