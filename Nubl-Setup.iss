#define MyAppName "Nubl"
#define MyAppVersion "1.0.7"
#define MyAppPublisher "Nubl"
#define MyAppExeName "Nubl.exe"

[Setup]
AppId={{B7165B0E-3D92-4F32-A80D-03A9BBDA042C}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
SetupIconFile=assets\nubl-icon.ico
DefaultDirName={localappdata}\Programs\Nubl
DefaultGroupName=Nubl
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
OutputDir=dist
OutputBaseFilename=Nubl-Setup
UninstallDisplayIcon={app}\{#MyAppExeName}
ArchitecturesInstallIn64BitMode=x64compatible
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "dist\Nubl-desktop\Nubl.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Nubl"; Filename: "{app}\{#MyAppExeName}"
Name: "{autodesktop}\Nubl"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Tasks]
Name: "desktopicon"; Description: "إنشاء اختصار على سطح المكتب"; GroupDescription: "الاختصارات:"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "تشغيل Nubl"; Flags: postinstall nowait skipifsilent
