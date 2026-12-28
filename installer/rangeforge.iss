; RangeForge installer (Inno Setup 6)
; Per-user install to %LOCALAPPDATA%\RangeForge so plugins/, reports/ and docs
; stay writable without admin rights.

#define AppName "RangeForge"
; AppVer comes from build\publish.ps1 via /DAppVer=$Version (single source of truth:
; Directory.Build.props at the repo root). The fallback keeps a bare ISCC run working.
#ifndef AppVer
  #define AppVer "1.5.1"
#endif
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
Name: "defenderexclusion"; Description: "Add a Windows Defender exclusion for RangeForge (recommended for a security tool; you'll approve a UAC prompt)"; GroupDescription: "Antivirus:"; Flags: unchecked
Name: "bitdefenderexclusion"; Description: "Open Bitdefender's exclusion page and prep the path (Bitdefender blocks third-party changes - you'll click through the console)"; GroupDescription: "Antivirus:"; Flags: unchecked

[Files]
Source: "{#SrcApp}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion
Source: "add-defender-exclusion.ps1"; DestDir: "{app}"; Flags: ignoreversion
Source: "add-bitdefender-exclusion.ps1"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\{#AppExe}"
Name: "{autoprograms}\{#AppName} — Add Defender Exclusion (admin)"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\add-defender-exclusion.ps1"" -Path ""{app}"""; IconFilename: "{app}\{#AppExe}"
Name: "{autoprograms}\{#AppName} — Add Bitdefender Exclusion"; Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\add-bitdefender-exclusion.ps1"" -Path ""{app}"""; IconFilename: "{app}\{#AppExe}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\{#AppExe}"; Tasks: desktopicon

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\add-defender-exclusion.ps1"" -Path ""{app}"""; Tasks: defenderexclusion; Flags: runhidden; StatusMsg: "Adding Windows Defender exclusion (approve the UAC prompt)..."
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File ""{app}\add-bitdefender-exclusion.ps1"" -Path ""{app}"""; Tasks: bitdefenderexclusion; Flags: nowait; StatusMsg: "Opening Bitdefender's exclusion page..."
Filename: "{app}\{#AppExe}"; Description: "Launch {#AppName}"; Flags: nowait postinstall skipifsilent
