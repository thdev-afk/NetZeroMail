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

[Registry]
; Keep one canonical install location so old shortcuts and updater restarts can
; always find the currently installed EXE.
Root: HKCU; Subkey: "Software\NetZeroMail"; ValueType: string; ValueName: "InstallDir"; ValueData: "{app}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\NetZeroMail"; ValueType: string; ValueName: "ExecutablePath"; ValueData: "{app}\NetZeroMail.exe"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\NetZeroMail"; ValueType: string; ValueName: "InstalledVersion"; ValueData: "{#AppVersion}"; Flags: uninsdeletevalue
Root: HKCU; Subkey: "Software\NetZeroMail"; ValueType: string; ValueName: "UninstallerPath"; ValueData: "{uninstallexe}"; Flags: uninsdeletevalue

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

function GetUninstallerExecutable(const UninstallCommand: string): string;
var
  Value: string;
  QuotePosition: Integer;
begin
  Value := Trim(UninstallCommand);
  Result := '';
  if Value = '' then
    Exit;

  if Copy(Value, 1, 1) = '"' then
  begin
    Delete(Value, 1, 1);
    QuotePosition := Pos('"', Value);
    if QuotePosition > 0 then
      Result := Copy(Value, 1, QuotePosition - 1);
  end
  else
  begin
    QuotePosition := Pos(' ', Value);
    if QuotePosition > 0 then
      Result := Copy(Value, 1, QuotePosition - 1)
    else
      Result := Value;
  end;
end;

procedure CleanupLegacyEntries;
var
  Names: TArrayOfString;
  I: Integer;
  KeyName: string;
  DisplayName: string;
  Publisher: string;
  UninstallCommand: string;
  UninstallerExe: string;
  CurrentUninstaller: string;
  CurrentDirectory: string;
  ExitCode: Integer;
begin
  CurrentDirectory := AddBackslash(ExpandConstant('{app}'));
  CurrentUninstaller := ExpandConstant('{uninstallexe}');

  if not RegGetSubkeyNames(
    HKEY_CURRENT_USER,
    'Software\Microsoft\Windows\CurrentVersion\Uninstall',
    Names) then
    Exit;

  for I := 0 to GetArrayLength(Names) - 1 do
  begin
    KeyName := 'Software\Microsoft\Windows\CurrentVersion\Uninstall\' + Names[I];
    DisplayName := '';
    Publisher := '';
    UninstallCommand := '';

    if RegQueryStringValue(HKEY_CURRENT_USER, KeyName, 'DisplayName', DisplayName) and
       RegQueryStringValue(HKEY_CURRENT_USER, KeyName, 'Publisher', Publisher) and
       (CompareText(DisplayName, 'NetZero Mail') = 0) and
       (CompareText(Publisher, 'thdev-afk') = 0) then
    begin
      if RegQueryStringValue(HKEY_CURRENT_USER, KeyName, 'UninstallString', UninstallCommand) then
        UninstallerExe := GetUninstallerExecutable(UninstallCommand)
      else
        UninstallerExe := '';

      // Never run the uninstaller belonging to this installation.
      if (UninstallerExe <> '') and
         (CompareText(UninstallerExe, CurrentUninstaller) = 0) then
        Continue;

      if UninstallerExe = '' then
      begin
        Log('Removing orphaned NetZero Mail uninstall registration: ' + KeyName);
        RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, KeyName);
      end
      else if CompareText(
        AddBackslash(ExtractFileDir(UninstallerExe)),
        CurrentDirectory) = 0 then
      begin
        // A second registration in the active folder must not uninstall the
        // files that are about to be refreshed.
        Log('Removing duplicate NetZero Mail registration in current folder: ' + KeyName);
        RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, KeyName);
      end
      else if FileExists(UninstallerExe) then
      begin
        Log('Uninstalling older NetZero Mail installation: ' + UninstallerExe);
        if Exec(
          UninstallerExe,
          '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART',
          ExtractFileDir(UninstallerExe),
          SW_HIDE,
          ewWaitUntilTerminated,
          ExitCode) then
        begin
          Log('Older NetZero Mail uninstaller exited with code ' + IntToStr(ExitCode));
        end
        else
        begin
          Log('Could not run older NetZero Mail uninstaller; leaving its registration intact.');
        end;
      end
      else
      begin
        Log('Removing orphaned NetZero Mail registration with missing uninstaller: ' + KeyName);
        RegDeleteKeyIncludingSubkeys(HKEY_CURRENT_USER, KeyName);
      end;
    end;
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  // Run before the new files and shortcuts are copied.
  if CurStep = ssInstall then
    CleanupLegacyEntries;
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  RegisteredPath: string;
begin
  if CurUninstallStep = usUninstall then
  begin
    if RegQueryStringValue(HKEY_CURRENT_USER, 'Software\NetZeroMail', 'ExecutablePath', RegisteredPath) and
       (CompareText(RegisteredPath, ExpandConstant('{app}\NetZeroMail.exe')) = 0) then
    begin
      RegDeleteValue(HKEY_CURRENT_USER, 'Software\NetZeroMail', 'ExecutablePath');
      RegDeleteValue(HKEY_CURRENT_USER, 'Software\NetZeroMail', 'InstallDir');
      RegDeleteValue(HKEY_CURRENT_USER, 'Software\NetZeroMail', 'InstalledVersion');
      RegDeleteValue(HKEY_CURRENT_USER, 'Software\NetZeroMail', 'UninstallerPath');
    end;
  end;
end;

// No [UninstallDelete] section: never remove the user's application-data directory.
