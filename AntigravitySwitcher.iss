[Setup]
AppName=Antigravity Switcher
AppVersion=2.0.0
DefaultDirName={localappdata}\Programs\AntigravitySwitcher
DefaultGroupName=Antigravity Switcher
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=Output
OutputBaseFilename=AntigravitySwitcherSetup
SetupIconFile=tray_icon.ico
UninstallDisplayIcon={app}\AntigravitySwitcher.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Tasks]
Name: "desktopicon"; Description: "Create a Desktop shortcut"
Name: "startup"; Description: "Start minimized in System Tray on Windows sign-in"

[Files]
Source: "dist\AntigravitySwitcher.exe"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{autoprograms}\Antigravity Switcher"; Filename: "{app}\AntigravitySwitcher.exe"
Name: "{autodesktop}\Antigravity Switcher"; Filename: "{app}\AntigravitySwitcher.exe"; Tasks: desktopicon

[Registry]
Root: HKCU; Subkey: "Software\Microsoft\Windows\CurrentVersion\Run"; ValueType: string; ValueName: "AntigravitySwitcher"; ValueData: """{app}\AntigravitySwitcher.exe"" --tray-only"; Flags: uninsdeletevalue; Tasks: startup

[Run]
Filename: "{app}\AntigravitySwitcher.exe"; Description: "Launch Antigravity Switcher"; Flags: nowait postinstall skipifsilent