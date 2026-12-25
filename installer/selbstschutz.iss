; Installer für SelbstSchutz (Inno Setup 6). GitHub Actions baut ihn aus dist\:
;   ISCC.exe installer\selbstschutz.iss   ->   target\installer\selbstschutz-setup.exe

#define Dist "..\dist"
#define Exe "selbstschutz.exe"
#define Version GetStringFileInfo(AddBackslash(SourcePath) + Dist + "\" + Exe, "ProductVersion")
#if Version == ""
  #error dist\selbstschutz.exe fehlt oder hat keine Versionsinfos
#endif

[Setup]
; Die AppId nie ändern, sonst erkennt Windows neue Versionen nicht als Update.
AppId={{7B0E3C52-6F0B-4B0E-9C59-3D1A5E84F2A7}
AppName=SelbstSchutz
AppVersion={#Version}
AppPublisher=Mathias Leppich
AppPublisherURL=https://github.com/muhqu/SelbstSchutz
AppCopyright=Copyright (c) 2026 Mathias Leppich, MIT License
VersionInfoVersion={#Version}
VersionInfoProductTextVersion={#Version}
; Der Ordner ist fest: base_dir() in src/system.rs erwartet genau diesen Pfad, und nur
; Administratoren dürfen dort schreiben.
DefaultDirName={autopf}\SelbstSchutz
DisableDirPage=yes
UsePreviousAppDir=no
DirExistsWarning=no
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
; Setzt das Tool beim Start (hold_app_mutex() in src/system.rs).
AppMutex=Global\SelbstSchutz
; Sprache wie in der App: Deutsch bei deutschem Windows, sonst Englisch.
ShowLanguageDialog=no
WizardStyle=modern
UninstallDisplayIcon={app}\{#Exe}
OutputDir=..\target\installer
OutputBaseFilename=selbstschutz-setup
; Nur fürs Signieren (/DUninstallerDir=...): Der Uninstaller steckt komprimiert im Installer und
; muss deshalb vorher signiert werden. Fehlt in dem Ordner die signierte Datei, legt ISCC dort die
; unsignierte uninst-*.e32 ab und bricht ab. Ihr Inhalt hängt nicht von den Dateien in dist\ ab.
#ifdef UninstallerDir
SignedUninstaller=yes
SignedUninstallerDir={#UninstallerDir}
#endif

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"
Name: "de"; MessagesFile: "compiler:Languages\German.isl"

[CustomMessages]
en.RemoveFailed=The protection could not be removed, so SelbstSchutz was not uninstalled.%n%nRestart the PC and try again. If the program is damaged, run the installer again first. Details are in last-run.log in the program folder.
de.RemoveFailed=Der Schutz konnte nicht entfernt werden. SelbstSchutz wurde deshalb nicht deinstalliert.%n%nStarte den PC neu und versuche es noch einmal. Falls das Programm beschädigt ist, führe vorher den Installer erneut aus. Details stehen in last-run.log im Programmordner.
en.RemovingRules=Removing the protection ...
de.RemovingRules=Schutz wird entfernt ...

[Files]
Source: "{#Dist}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs

[Icons]
Name: "{autoprograms}\SelbstSchutz"; Filename: "{app}\{#Exe}"

[Run]
; runascurrentuser: Das Tool verlangt Adminrechte, die der Installer schon hat.
Filename: "{app}\{#Exe}"; Description: "{cm:LaunchProgram,SelbstSchutz}"; Flags: postinstall nowait skipifsilent runascurrentuser

[UninstallDelete]
; Dateien, die das Tool selbst anlegt.
Type: files; Name: "{app}\config.txt"
Type: files; Name: "{app}\apply.ps1"
Type: files; Name: "{app}\result.txt"
Type: files; Name: "{app}\last-run.log"
Type: filesandordirs; Name: "{app}\staging"

[Code]
// Erst die AppLocker-Regeln entfernen, dann die Dateien. Sonst bliebe die Sperre aktiv,
// ohne dass es noch ein Tool gibt, um sie aufzuheben.
procedure CurUninstallStepChanged(CurUninstallStep: TUninstallStep);
var
  ExitCode: Integer;
begin
  if CurUninstallStep <> usUninstall then
    Exit;
  UninstallProgressForm.StatusLabel.Caption := CustomMessage('RemovingRules');
  if not Exec(ExpandConstant('{app}\{#Exe}'), '--remove-protection', '', SW_HIDE, ewWaitUntilTerminated, ExitCode)
    or (ExitCode <> 0) then
  begin
    SuppressibleMsgBox(CustomMessage('RemoveFailed'), mbCriticalError, MB_OK, IDOK);
    Abort;
  end;
end;
