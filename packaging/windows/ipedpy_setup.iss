; =============================================================================
; Inno Setup 6 Script para IPEDPY - Suite Forense Movil (Windows 10/11 x64)
; Genera el instalador grafico IPEDPY-Setup-x64.exe con ADB incluido
; =============================================================================

#define MyAppName "IPEDPY Digital Forensics"
#define MyAppVersion "0.2.0"
#define MyAppPublisher "IPEDPY / SHA256.US Forensics"
#define MyAppURL "https://github.com/julljoll/IPEDPY"
#define MyAppExeName "ipedpy.exe"

[Setup]
AppId={{8D6B4F9A-4E2A-4D7E-9A1C-7F93E2105B42}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}
DefaultDirName={autopf}\IPEDPY
DefaultGroupName={#MyAppName}
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
LicenseFile=..\..\LICENSE
OutputDir=..\..\dist\installer
OutputBaseFilename=IPEDPY-Setup-v{#MyAppVersion}-x64
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
PrivilegesRequired=lowest
ChangesEnvironment=yes

[Languages]
Name: "spanish"; MessagesFile: "compiler:Languages\Spanish.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Files]
Source: "..\..\dist\ipedpy.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\..\tools\platform-tools\*"; DestDir: "{app}\platform-tools"; Flags: ignoreversion recursesubdirs createallsubdirs; Check: DirExists(ExpandConstant('..\..\tools\platform-tools'))

[Icons]
Name: "{group}\{#MyAppName} CLI"; Filename: "{cmd}"; Parameters: "/k ""{app}\{#MyAppExeName}"" android-matrix"; WorkingDir: "{app}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{cmd}"; Parameters: "/k ""{app}\{#MyAppExeName}"" --help"; WorkingDir: "{app}"

[Registry]
Root: HKCU; Subkey: "Environment"; ValueType: expandsz; ValueName: "IPEDPY_ADB_PATH"; ValueData: "{app}\platform-tools\adb.exe"; Flags: uninsdeletevalue
