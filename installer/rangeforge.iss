; RangeForge installer (Inno Setup 6)
; Per-user install to %LOCALAPPDATA%\RangeForge so plugins/, reports/ and docs
; stay writable without admin rights.

#define AppName "RangeForge"
#define AppVer "1.2.0"
#define AppExe "RangeForge.App.exe"
#define SrcApp "..\dist\app"

[Setup]
AppId={{8B3C6F2A-1E4D-4C7B-9A21-0F1A2B3C4D5E}
AppName={#AppName}
AppVersion={#AppVer}
AppPublisher=RangeForge
DefaultDirName={localappdata}\{#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=RangeForge-Setup-{#AppVer}
SetupIconFile=rangeforge.ico
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\{#AppExe}
UninstallDisplayName={#AppName} {#AppVer}

[Tasks]
Name: "desktopicon"; Description: "Create a &desktop shortcut"; GroupDescription: "Additional icons:"

[Files]
Source: "{#SrcApp}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
