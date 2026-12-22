#ifndef AppVersion
  #define AppVersion "1.8.0"
#endif

#ifndef SourceExe
  #define SourceExe "..\dist\NetZeroMail.exe"
#endif

; NetZero Mail per-user Windows installer.
; User mail and settings are stored separately and are intentionally preserved.

[Setup]
AppId={{B8C7A21D-7F23-4B8A-9F10-6C70F0A8D8C2}
AppName=NetZero Mail
AppVersion={#AppVersion}
AppVerName=NetZero Mail {#AppVersion}
AppPublisher=thdev-afk
DefaultDirName={localappdata}\Programs\NetZero Mail
DefaultGroupName=NetZero Mail
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64
ArchitecturesInstallIn64BitMode=x64
OutputDir=..\release_output
OutputBaseFilename=NetZeroMail-Setup
UninstallDisplayIcon={app}\NetZeroMail.exe
UninstallDisplayName=NetZero Mail
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
UsePreviousAppDir=yes
DisableDirPage=no
DisableReadyMemo=no

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\NetZero Mail"; Filename: "{app}\NetZeroMail.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\NetZero Mail"; Filename: "{app}\NetZeroMail.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\NetZeroMail.exe"; Description: "Launch NetZero Mail"; Flags: postinstall nowait skipifsilent

; Do not add an UninstallDelete entry for %APPDATA% or the user's mail store.
