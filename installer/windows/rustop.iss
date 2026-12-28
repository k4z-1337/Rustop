; Rustop Windows Installer (Inno Setup 6)
; Builds a native Next -> Next -> Install wizard with per-user or all-users install,
; Start Menu & Desktop shortcuts, optional .rdp file association, PATH integration, and clean Uninstaller.

#ifndef AppVersion
  #define AppVersion "0.3.1"
#endif

#define AppName "Rustop"
#define AppPublisher "Rustop"
#define AppURL "https://github.com/k4z-1337/Rustop"
#define AppExeName "rustop.exe"

[Setup]
AppId={{8D7B1F42-5E1C-4B89-9C4E-42A1B89E7A01}
AppName={#AppName}
AppVersion={#AppVersion}
AppVerName={#AppName} {#AppVersion}
AppPublisher={#AppPublisher}
AppPublisherURL={#AppURL}
AppSupportURL={#AppURL}/issues
AppUpdatesURL={#AppURL}/releases
DefaultDirName={autopf}\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
LicenseFile=..\..\LICENSE-MIT
PrivilegesRequired=lowest
PrivilegesRequiredOverridesAllowed=dialog
OutputDir=..\..\dist
OutputBaseFilename=rustop-windows-x86_64-setup
SetupIconFile=..\..\assets\rustop.ico
UninstallDisplayIcon={app}\{#AppExeName}
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
ChangesAssociations=yes
ChangesEnvironment=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"
Name: "addtopath"; Description: "Add Rustop to PATH (allows running `rustop` from terminal / Win+R)"; GroupDescription: "System integration:"
Name: "associate_rdp"; Description: "Open .rdp connection files with Rustop"; GroupDescription: "System integration:"; Flags: unchecked

[Files]
Source: "..\..\target\release\{#AppExeName}"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE-MIT"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Comment: "Fast Remote Desktop Connection"; AppUserModelID: "Rustop.RemoteDesktop"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExeName}"; Tasks: desktopicon; Comment: "Fast Remote Desktop Connection"; AppUserModelID: "Rustop.RemoteDesktop"

[Registry]
; Optional .rdp file association (uses HKA so it works both per-user and all-users cleanly!)
Root: HKA; Subkey: "Software\Classes\Rustop.RDPFile"; ValueType: string; ValueName: ""; ValueData: "Remote Desktop Connection (Rustop)"; Flags: uninsdeletekey; Tasks: associate_rdp
Root: HKA; Subkey: "Software\Classes\Rustop.RDPFile\DefaultIcon"; ValueType: string; ValueName: ""; ValueData: "{app}\{#AppExeName},0"; Tasks: associate_rdp
Root: HKA; Subkey: "Software\Classes\Rustop.RDPFile\shell\open\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" ""%1"""; Tasks: associate_rdp
Root: HKA; Subkey: "Software\Classes\Rustop.RDPFile\shell\edit\command"; ValueType: string; ValueName: ""; ValueData: """{app}\{#AppExeName}"" /edit ""%1"""; Tasks: associate_rdp
Root: HKA; Subkey: "Software\Classes\.rdp"; ValueType: string; ValueName: ""; ValueData: "Rustop.RDPFile"; Tasks: associate_rdp

[Run]
Filename: "{app}\{#AppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(AppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[Code]
const
  EnvKeyUser = 'Environment';
  EnvKeyMachine = 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment';

procedure AddDirToPath(Dir: string);
var
  RootKey: Integer;
  SubKey, PathVal: string;
begin
  if IsAdminInstallMode then
  begin
    RootKey := HKEY_LOCAL_MACHINE;
    SubKey := EnvKeyMachine;
  end
  else
  begin
    RootKey := HKEY_CURRENT_USER;
    SubKey := EnvKeyUser;
  end;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', PathVal) then
    PathVal := '';

  if Pos(';' + UpperCase(Dir) + ';', ';' + UpperCase(PathVal) + ';') = 0 then
  begin
    if (Length(PathVal) > 0) and (PathVal[Length(PathVal)] <> ';') then
      PathVal := PathVal + ';';
    PathVal := PathVal + Dir;
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', PathVal);
  end;
end;

procedure RemoveDirFromPath(Dir: string);
var
  RootKey: Integer;
  SubKey, PathVal, UpperDir: string;
  P: Integer;
begin
  if IsAdminInstallMode then
  begin
    RootKey := HKEY_LOCAL_MACHINE;
    SubKey := EnvKeyMachine;
  end
  else
  begin
    RootKey := HKEY_CURRENT_USER;
    SubKey := EnvKeyUser;
  end;

  if not RegQueryStringValue(RootKey, SubKey, 'Path', PathVal) then
    Exit;

  UpperDir := UpperCase(Dir);
  P := Pos(';' + UpperDir + ';', ';' + UpperCase(PathVal) + ';');
  if P > 0 then
  begin
    Delete(PathVal, P, Length(Dir));
    StringChangeEx(PathVal, ';;', ';', True);
    if (Length(PathVal) > 0) and (PathVal[1] = ';') then Delete(PathVal, 1, 1);
    if (Length(PathVal) > 0) and (PathVal[Length(PathVal)] = ';') then Delete(PathVal, Length(PathVal), 1);
    RegWriteExpandStringValue(RootKey, SubKey, 'Path', PathVal);
  end;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if (CurStep = ssPostInstall) and WizardIsTaskSelected('addtopath') then
    AddDirToPath(ExpandConstant('{app}'));
end;

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
begin
  if CurUninstallStep = usPostUninstall then
    RemoveDirFromPath(ExpandConstant('{app}'));
end;
