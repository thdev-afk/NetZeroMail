#ifndef AppVersion
  #define AppVersion "1.8.0"
#endif

#ifndef SourceExe
  #define SourceExe "..\dist\NetZeroMail.exe"
#endif

; NetZero Mail per-user Windows installer.
; The application mutex prevents upgrades/uninstalls while NetZero Mail is open.
; Mail data and settings remain in %APPDATA%\NetZeroMail and are never installed here.

[Setup]
AppId={{B8C7A21D-7F23-4B8A-9F10-6C70F0A8D8C2}
AppName=NetZero Mail
AppVersion={#AppVersion}
AppVerName=NetZero Mail {#AppVersion}
AppPublisher=thdev-afk
AppPublisherURL=https://github.com/thdev-afk/NetZeroMail
AppSupportURL=https://github.com/thdev-afk/NetZeroMail/issues
AppUpdatesURL=https://github.com/thdev-afk/NetZeroMail/releases
UninstallDisplayName=NetZero Mail
UninstallDisplayVersion={#AppVersion}
UninstallDisplayIcon={app}\NetZeroMail.exe
DefaultDirName={localappdata}\Programs\NetZero Mail
DefaultGroupName=NetZero Mail
DisableProgramGroupPage=yes
AllowNoIcons=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
AppMutex=Local\NetZeroMail_1_6_Instance
SetupMutex=Local\NetZeroMail_Setup_Installer
CloseApplications=yes
CloseApplicationsFilter=NetZeroMail.exe
RestartApplications=no
OutputDir=..\release_output
OutputBaseFilename=NetZeroMail-Setup
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes
UsePreviousAppDir=yes
DisableDirPage=no
DisableReadyMemo=no
Uninstallable=yes
VersionInfoCompany=thdev-afk
VersionInfoDescription=NetZero Mail Windows Installer
VersionInfoProductName=NetZero Mail
VersionInfoProductVersion={#AppVersion}
VersionInfoTextVersion={#AppVersion}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional shortcuts:"; Flags: unchecked

[Files]
Source: "{#SourceExe}"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\NetZero Mail"; Filename: "{app}\NetZeroMail.exe"; WorkingDir: "{app}"
Name: "{autoprograms}\Uninstall NetZero Mail"; Filename: "{uninstallexe}"
Name: "{autodesktop}\NetZero Mail"; Filename: "{app}\NetZeroMail.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\NetZeroMail.exe"; Description: "Launch NetZero Mail"; Flags: postinstall nowait skipifsilent

[Code]
var
  DataSafetyPage: TOutputMsgWizardPage;

procedure InitializeWizard;
begin
  DataSafetyPage := CreateOutputMsgPage(
    wpWelcome,
    'Your existing mail and settings are safe',
    'This installer updates the NetZero Mail program only.',
    'Your mailbox, contacts, account settings, saved credentials, LAN pairing key, and update history stay in your separate Windows application-data folder.' + #13#10 + #13#10 +
    'The installer does not move or delete that data when installing, upgrading, or uninstalling NetZero Mail.' + #13#10 + #13#10 +
    'Close NetZero Mail before continuing. Setup will detect an open app and ask you to close it rather than force-closing it.'
  );
end;

; No [UninstallDelete] section: never remove the user's application-data directory.
