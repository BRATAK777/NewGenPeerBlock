; Installateur de NewGenPeerBlock (Inno Setup 6, https://jrsoftware.org/isinfo.php).
;
; Compilé par la CI GitHub (.github/workflows/build.yml), ou à la main :
;   powershell -File tools\Publier.ps1
; Entrée : le dossier de « dotnet publish » (un seul NewGenPeerBlock.exe, .NET inclus).
; Sortie : installer\Output\NewGenPeerBlock-<version>-installation.exe
;
; La désinstallation lance d'abord « NewGenPeerBlock.exe --desinstaller » : règles du pare-feu, DNS de Windows,
; fichier hosts, journal du pare-feu et tâche planifiée sont remis comme avant. Rien ne reste dans Windows.

#ifndef AppVersion
  #define AppVersion "0.1.0"
#endif
#ifndef PublishDir
  #define PublishDir "..\publish"
#endif

[Setup]
AppId={{8E0B6C47-3F0E-4B8E-9D4B-6C1F2A7D9E31}
AppName=NewGenPeerBlock
AppVersion={#AppVersion}
AppVerName=NewGenPeerBlock {#AppVersion}
AppPublisher=NewGenPeerBlock (projet BTS SIO SLAM)
DefaultDirName={autopf}\NewGenPeerBlock
DefaultGroupName=NewGenPeerBlock
DisableProgramGroupPage=yes
; Le pare-feu et le DNS de Windows ne se modifient qu'en administrateur : autant installer pour toute la machine.
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=Output
OutputBaseFilename=NewGenPeerBlock-{#AppVersion}-installation
SetupIconFile=..\src\NewGenPeerBlock.App\Assets\tesseract.ico
UninstallDisplayIcon={app}\NewGenPeerBlock.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; Même nom que le verrou de l'appli (App.xaml.cs) : l'installateur demande de la quitter avant de remplacer ses fichiers.
AppMutex=Local\NewGenPeerBlock

[Languages]
Name: "fr"; MessagesFile: "compiler:Languages\French.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "{#PublishDir}\NewGenPeerBlock.exe"; DestDir: "{app}"; Flags: ignoreversion
; Listes livrées et cache initial : présents seulement si le dossier publié les contient (pas dans la CI).
Source: "{#PublishDir}\lists\*"; DestDir: "{app}\lists"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#PublishDir}\cache-initial\*"; DestDir: "{app}\cache-initial"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\NewGenPeerBlock"; Filename: "{app}\NewGenPeerBlock.exe"
Name: "{autodesktop}\NewGenPeerBlock"; Filename: "{app}\NewGenPeerBlock.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\NewGenPeerBlock.exe"; Description: "{cm:LaunchProgram,NewGenPeerBlock}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Avant d'effacer les fichiers : tout ce que l'appli avait posé dans Windows est retiré.
Filename: "{app}\NewGenPeerBlock.exe"; Parameters: "--desinstaller"; Flags: runhidden waituntilterminated; RunOnceId: "NettoyageWindows"
