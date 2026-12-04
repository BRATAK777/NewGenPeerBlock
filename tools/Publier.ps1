# Fabrique la version à distribuer, comme la CI GitHub :
#   1. publish\NewGenPeerBlock.exe : un seul fichier, .NET inclus (rien à installer à côté) ;
#   2. installer\Output\NewGenPeerBlock-<version>-installation.exe, si Inno Setup 6 est installé.
#
# Utilisation, depuis la racine du projet :
#   powershell -ExecutionPolicy Bypass -File tools\Publier.ps1
#
# Contrairement à la CI, la publication locale embarque tes dossiers lists\ et cache-initial\ s'ils sont remplis.

$ErrorActionPreference = 'Stop'
$racine = Split-Path -Parent $PSScriptRoot
Set-Location $racine

$projet = 'src\NewGenPeerBlock.App\NewGenPeerBlock.App.csproj'
$version = ([xml](Get-Content $projet)).Project.PropertyGroup.Version | Where-Object { $_ } | Select-Object -First 1
Write-Host "NewGenPeerBlock $version"

Write-Host '1/2 Publication…'
dotnet publish $projet -c Release -r win-x64 --self-contained true `
    -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true -p:EnableCompressionInSingleFile=true `
    -o publish
if ($LASTEXITCODE) { exit $LASTEXITCODE }

$iscc = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
if (-not (Test-Path $iscc)) {
    Write-Host "2/2 Inno Setup 6 introuvable : l'installateur n'est pas fabriqué (publish\NewGenPeerBlock.exe suffit pour essayer)."
    exit 0
}
Write-Host '2/2 Installateur…'
& $iscc "/DAppVersion=$version" "/DPublishDir=$racine\publish" 'installer\NewGenPeerBlock.iss'
if ($LASTEXITCODE) { exit $LASTEXITCODE }
Write-Host "Terminé : installer\Output\NewGenPeerBlock-$version-installation.exe"
