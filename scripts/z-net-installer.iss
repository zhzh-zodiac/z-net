; Inno Setup script for z-net Windows desktop installer.
; Built in CI via:
;   ISCC.exe /DAppVersion=0.0.12 /DSourceDir=..\dist\z-net-windows-x64 /DOutputDir=..\dist /DOutputBaseFilename=z-net-v0.0.12-windows-x64-setup scripts\z-net-installer.iss

#ifndef AppVersion
  #define AppVersion "0.0.0"
#endif
#ifndef SourceDir
  #define SourceDir "..\dist\z-net-windows-x64"
#endif
#ifndef OutputDir
  #define OutputDir "..\dist"
#endif
#ifndef OutputBaseFilename
  #define OutputBaseFilename "z-net-windows-x64-setup"
#endif

[Setup]
AppId={{8F6E2A3C-9B44-4E8B-B1C0-5E7E9C3D8A11}
AppName=z-net
AppVersion={#AppVersion}
AppPublisher=z-net
DefaultDirName={localappdata}\Programs\z-net
DefaultGroupName=z-net
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir={#OutputDir}
OutputBaseFilename={#OutputBaseFilename}
SetupIconFile=..\apps\flutter\windows\runner\resources\app_icon.ico
UninstallDisplayIcon={app}\z-net.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes
CloseApplicationsFilter=z-net.exe
RestartApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "{#SourceDir}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\z-net"; Filename: "{app}\z-net.exe"
Name: "{group}\Uninstall z-net"; Filename: "{uninstallexe}"
Name: "{autodesktop}\z-net"; Filename: "{app}\z-net.exe"; Tasks: desktopicon

[Run]
Filename: "{app}\z-net.exe"; Description: "Launch z-net"; Flags: nowait postinstall skipifsilent

[Code]
const
  RunKey = 'Software\Microsoft\Windows\CurrentVersion\Run';

procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  Command: String;
begin
  if CurUninstallStep = usUninstall then
    if RegQueryStringValue(HKCU, RunKey, 'z-net', Command) then
      if CompareText(Trim(Command), ExpandConstant('"{app}\z-net.exe"')) = 0 then
        RegDeleteValue(HKCU, RunKey, 'z-net');
end;
