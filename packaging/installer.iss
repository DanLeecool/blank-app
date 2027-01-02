; Inno Setup 6 installer script for BMNN Portal Scanner (Full Edition with bundled Vietnamese OCR)
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#define MyAppName "Ra soat BMNN"
#define MyAppDisplayName "Rà soát BMNN — Cổng TTĐT"
#define MyAppExeName "BMNN-Scanner.exe"
#define MyAppPublisher "BMNN Scanner (Open Source)"

[Setup]
AppId={{8F9F4A52-2C7D-4E53-9B3C-B6A71B44E901}
AppName={#MyAppDisplayName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={localappdata}\Programs\BMNN-Scanner
DefaultGroupName={#MyAppDisplayName}
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=Setup-BMNN-Scanner
SetupIconFile=..\assets\bmnn_icon.ico
UninstallDisplayIcon={app}\{#MyAppExeName}
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
CloseApplications=yes

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Tạo biểu tượng Rà soát BMNN ngoài màn hình Desktop"; GroupDescription: "Biểu tượng khởi động:"

[Files]
Source: "..\dist\BMNN-Scanner\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{autoprograms}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\bmnn_icon.ico"; Comment: "Phần mềm rà soát BMNN trên Cổng thông tin điện tử"
Name: "{autodesktop}\{#MyAppDisplayName}"; Filename: "{app}\{#MyAppExeName}"; IconFilename: "{app}\assets\bmnn_icon.ico"; Tasks: desktopicon; Comment: "Nháy đúp để chạy Rà soát BMNN (cửa sổ ứng dụng riêng)"

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "Khởi chạy Rà soát BMNN ngay sau khi cài đặt"; Flags: nowait postinstall skipifsilent

[UninstallDelete]
; Only remove generated log/runtime files inside install dir; never delete user data in %LOCALAPPDATA%\BMNN-Scanner\data
Type: filesandordirs; Name: "{app}\_internal\__pycache__"
