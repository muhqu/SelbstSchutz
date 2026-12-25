![SelbstSchutz](resources/banner-2000x160.png)

[English](README.md) | **Deutsch**

# SelbstSchutz

Ein kleines Windows-Tool mit Oberfläche, das für ausgewählte Konten das Starten
von heruntergeladenen Programmen sperrt. Gedacht für Familien-PCs: Ein
eingeschränktes Konto darf nur noch installierte Software starten (plus Ausnahmen,
standardmäßig alles von Microsoft Signierte). Eine `setup.exe` aus dem Download-Ordner, eine `.exe` im ZIP-Anhang oder
auf dem USB-Stick wird blockiert.

Technisch nutzt das Tool **AppLocker**. Die Regeln werden über die MDM-WMI-Bridge
gesetzt (`root\cimv2\mdm\dmmap`, AppLocker-CSP). Dadurch klappt es auch unter
**Windows 11 Home**, wo es keinen Richtlinien-Editor gibt.

Die Oberfläche besteht aus nativen Windows-Steuerelementen (Win32 über
`native-windows-gui`). Windows zeichnet sie selbst, wie jeden Systemdialog. Es braucht
also keine Grafikkarte, kein OpenGL und kein DirectX. Das Tool läuft in jeder VM,
per Remotedesktop und auf jedem PC. Die Visual-C++-Laufzeit ist fest eingebunden
(`.cargo/config.toml`), es muss nichts nachinstalliert werden.

> **Status:** Erstversion, unter Windows 11 Home getestet und funktioniert gut. Die Kernlogik
> (Regelerzeugung, Ereignis-Parser, Konfiguration) ist mit Unit-Tests abgedeckt.

## Wieso?

Wer einen Familien-PC ganz normal benutzt, muss eigentlich **nie** Programme aus dem Internet herunterladen
und ausführen. Viele Webseiten versprechen aber Word-Vorlagen oder PDF-Dokumente und verlinken als Download
stattdessen Malware, Adware oder Infostealer. Ohne Erfahrung ist kaum zu erkennen, ob eine Datei wirklich das
ist, was sie zu sein scheint: `DokumentVorlage_xyz.exe` klingt nach einem Dokument, ist aber ein Programm.

Ich habe SelbstSchutz geschrieben, um meine Familie davor zu schützen.

## Funktionen

- **Konten:** Konto auswählen und „Einschränken“ klicken. Admins sind nie eingeschränkt.
- **Audit-Modus:** Es wird nur protokolliert, was blockiert würde. Ideal für die ersten Tage.
- **Scharf schalten:** Nicht erlaubte Programme, Installer (MSI) und Skripte werden blockiert.
- **Audit-Ansicht:** Zeigt blockierte Starts (Datei, Konto, Herausgeber). Freigabe mit einem Klick:
  - *Herausgeber + Produkt*: signierte Software inkl. künftiger Updates (empfohlen)
  - *Herausgeber (alles)*: alles von diesem Hersteller (bei Microsoft & Co. zu breit)
  - *Nur diese Datei*: genau diese Version, per Hash
- **Ausnahmen:** Vorlagen für alle Microsoft-Produkte (standardmäßig aktiv), Liste aller Freigaben, Pfadregeln für Fortgeschrittene.
- **Im eingeschränkten Konto nutzbar:** Das Tool verlangt Adminrechte. Beim Start fragt Windows nach
  einem Admin-Passwort. Danach erkennt das Tool, wer gerade angemeldet ist, und filtert
  die Audit-Ansicht auf dieses Konto. Mit „Neue Freigaben sofort anwenden“ ist eine Freigabe in
  wenigen Sekunden aktiv, ohne dass du das Konto wechseln musst.
- **Regeln exportieren und importieren:** Mehrere Familien-PCs mit einer einzigen Datei gleich einrichten.

## Sprache

Die Oberfläche gibt es auf Deutsch und Englisch. Sie richtet sich nach der Windows-Anzeigesprache des
Admin-Kontos, unter dem das Tool läuft; bei allen anderen Sprachen erscheint Englisch. Mit dem Startparameter
`--lang de` oder `--lang en` (z. B. in der Verknüpfung) lässt sich die Sprache festlegen.

## Bauen

Voraussetzungen auf einem Windows-Rechner:

1. Rust mit MSVC-Toolchain: <https://rustup.rs> (installiert bei Bedarf die „Visual Studio Build Tools“)
2. Im Projektordner:

```powershell
cargo test            # Unit-Tests der Kernlogik
cargo build --release
```

Ergebnis: `target\release\selbstschutz.exe` (eine Datei, keine Laufzeitabhängigkeiten).

## Veröffentlichen

GitHub Actions ([build.yml](.github/workflows/build.yml)) baut und testet jeden Push auf `main` und jeden
Pull Request. Für ein Release die Version in `Cargo.toml` anpassen, `cargo build` ausführen (aktualisiert
`Cargo.lock`), committen und einen passenden Tag pushen:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

Danach liegt unter „Releases“ ein Entwurf mit Installer, ZIP und Prüfsummen, den du von Hand veröffentlichst.

Ohne weitere Einrichtung sind Installer und EXE **nicht signiert**. Für die Signatur über
[SignPath Foundation](https://signpath.org) im GitHub-Repo unter *Settings → Secrets and variables → Actions* anlegen:

| Art | Name | Inhalt |
|---|---|---|
| Secret | `SIGNPATH_API_TOKEN` | API-Token eines Benutzers mit Submitter-Recht |
| Variable | `SIGNPATH_ORGANIZATION_ID` | Organisations-ID (schaltet das Signieren ein) |
| Variable | `SIGNPATH_PROJECT_SLUG` | Projekt-Slug |
| Variable | `SIGNPATH_POLICY_SLUG` | Slug der Signing Policy |

Standard-Artefakt-Konfiguration in SignPath (für EXE und Uninstaller):

```xml
<artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
  <parameters>
    <parameter name="version" required="true" />
  </parameters>
  <zip-file>
    <pe-file path="selbstschutz.exe" product-name="SelbstSchutz" product-version="${version}">
      <authenticode-sign/>
    </pe-file>
    <pe-file path="uninstaller.exe">
      <authenticode-sign/>
    </pe-file>
  </zip-file>
</artifact-configuration>
```

Dazu eine zweite Artefakt-Konfiguration mit dem Slug `installer`. Jedes Release braucht deshalb zwei Freigaben
in SignPath: erst EXE und Uninstaller, dann den Installer, der sie enthält. Der Produktname wird nur bei der
EXE geprüft, weil Inno Setup ihn in den beiden anderen Dateien mit Leerzeichen auffüllt.

```xml
<artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
  <zip-file>
    <pe-file path="selbstschutz-setup.exe">
      <authenticode-sign/>
    </pe-file>
  </zip-file>
</artifact-configuration>
```

## Installieren

1. Mit deinem Admin-Konto anmelden und `selbstschutz-…-x64-setup.exe` von den
   [Releases](https://github.com/muhqu/SelbstSchutz/releases) herunterladen.
2. Ausführen. Die Releases sind noch nicht signiert, SmartScreen warnt daher eventuell:
   **Weitere Informationen** → **Trotzdem ausführen**.

Der Installer legt das Programm in `C:\Program Files\SelbstSchutz` ab und erstellt einen Startmenü-Eintrag für
alle Konten. Zum Aktualisieren den neueren Installer ausführen; deine Konfiguration bleibt erhalten.

Deinstallieren kannst du unter *Einstellungen → Apps → Installierte Apps*. Dabei wird zuerst der **Schutz
entfernt**, dann werden das Programm und seine Konfiguration gelöscht. Lässt sich der Schutz nicht entfernen,
wird nichts deinstalliert.

### Ohne Installer

Das geht auch mit der EXE aus dem ZIP oder einer selbst gebauten. Das Programm **muss** in diesem Ordner
liegen, in den nur Admins schreiben dürfen, sonst würde es im eingeschränkten Konto selbst blockiert bzw.
könnte manipuliert werden:

```powershell
# PowerShell als Administrator
New-Item -ItemType Directory -Force "C:\Program Files\SelbstSchutz" | Out-Null
Copy-Item .\selbstschutz.exe "C:\Program Files\SelbstSchutz\"
```

Eine Verknüpfung für alle Konten im Startmenü:
`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\SelbstSchutz.lnk` → Ziel `C:\Program Files\SelbstSchutz\selbstschutz.exe`.

Zum Löschen zuerst im Tool auf **Schutz entfernen** klicken, dann den Ordner und die Verknüpfung löschen.

### Dateien im Programmordner

In `C:\Program Files\SelbstSchutz` legt das Tool auch seine Konfiguration (`config.txt`), die erzeugten Regeln
(`staging\*.xml`), das SYSTEM-Skript (`apply.ps1`) und das Protokoll des letzten Laufs (`last-run.log`) ab.

## Empfohlener Ablauf

1. **Das Konto auf „Standardbenutzer“ stellen** (Einstellungen → Konten → Andere Benutzer →
   Kontotyp ändern). Ein Administrator kann die Sperre per Rechteerhöhung umgehen.
2. Tool starten → Reiter **Konten** → das Konto auswählen → **Einschränken**.
3. **Audit-Modus anwenden.** Das Konto ein paar Tage ganz normal benutzen.
4. Reiter **Audit** → gewollte Programme (Zoom, Druckertool, …) erlauben. Unbekanntes aus
   Downloads/Temp **nicht** erlauben.
5. **Scharf schalten.**
6. Später, wenn etwas blockiert wird: Im eingeschränkten Konto das Tool starten, Admin-Passwort
   eingeben, im Reiter Audit freigeben, fertig.

Tipp: Zoom am besten als „Zoom Workplace für alle Benutzer“ (MSI, nach `C:\Program Files`) installieren,
dann braucht es keine Ausnahme. Die neue Teams-App ist ein MSIX-Paket und läuft über die App-Paket-Regel.

## Gleiche Regeln auf mehreren PCs

1. Auf dem fertig eingerichteten PC: Reiter **Ausnahmen** → **Exportieren …** und die Datei speichern, zum Beispiel
   auf einem USB-Stick.
2. Auf dem anderen PC: Reiter **Ausnahmen** → **Importieren …** und die Datei auswählen. **Ja** ersetzt die
   vorhandenen Regeln, **Nein** ergänzt nur fehlende Ausnahmen.
3. Im Reiter **Konten** die einzuschränkenden Konten wählen und den gewünschten Modus anwenden. Ist schon ein Modus
   aktiv und „Neue Freigaben sofort anwenden“ aus, den Modus erneut anwenden.

Die Datei enthält die Ausnahmen und die Einstellung für gesperrte Windows-Bordmittel. Konten und Modus sind nicht
enthalten, denn sie werden auf jedem PC einzeln gewählt. Importiere nur Dateien, denen du vertraust: Jede Ausnahme
erlaubt das Starten von Programmen. Pfadregeln sind nur sinnvoll, wenn das eingeschränkte Konto auch auf dem anderen
PC nicht in den Ordner schreiben kann.

## Testen in einer VM

Windows 11 Home hat kein Hyper-V. Nimm VirtualBox oder VMware Workstation (für privat kostenlos) mit
einer Windows-11-Home-ISO. Dort ein Admin- und ein Standardkonto anlegen und durchspielen:

- Audit-Modus → im Standardkonto `notepad.exe` (muss gehen) und eine kopierte Exe in Downloads starten
  → im Tool unter Audit muss sie als „würde blockiert“ auftauchen.
- Scharf schalten → dieselbe Exe muss mit „Diese App wurde von Ihrem Systemadministrator blockiert“ scheitern.
- Freigeben per Hash → Exe startet wieder.
- Schutz entfernen → alles wieder wie vorher.
- Nach einem Neustart prüfen, ob die Regeln noch greifen.
- Scharf schalten und das Programm deinstallieren → die blockierte Exe startet wieder, der Programmordner ist weg.

## Notfall: Schutz entfernen

- Normalerweise: Tool starten → **Schutz entfernen**.
- Admins sind nie eingeschränkt. Du kannst dich also jederzeit mit deinem Konto anmelden.
- Falls das Tool selbst nicht mehr startet: PowerShell als Administrator:

```powershell
schtasks /Create /TN SelbstSchutz-Remove /SC ONCE /ST 00:00 /RU SYSTEM /F `
  /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \`"C:\Program Files\SelbstSchutz\apply.ps1\`" -Action Remove"
schtasks /Run /TN SelbstSchutz-Remove
# ein paar Sekunden warten, dann:
schtasks /Delete /TN SelbstSchutz-Remove /F
```

## Was die Regeln genau tun

| Sammlung | Jeder (S-1-1-0) | Admins & nicht eingeschränkte Konten |
|---|---|---|
| Programme (EXE) | `%WINDIR%\*` (ohne beschreibbare Unterordner und LOLBins), `%PROGRAMFILES%\*`, Ausnahmen | alles |
| Installer (MSI) | `%WINDIR%\Installer\*` (Reparaturen/Updates), Ausnahmen | alles |
| Skripte | `%WINDIR%\*` (ohne beschreibbare Unterordner), `%PROGRAMFILES%\*`, Ausnahmen | alles |
| App-Pakete | alle signierten Pakete (Store-Apps, neues Teams) | – |

- Nicht eingeschränkte Konten bekommen eine eigene Regel über ihre SID. Das ist nötig, weil ein
  Admin ohne Rechteerhöhung die Administratorengruppe nur als „deny-only“ im Token trägt.
- **Neu angelegte Konten sind automatisch eingeschränkt**, bis du die Regeln erneut anwendest.
- Gesperrte „LOLBins“ (abschaltbar): mshta, wscript, cscript, cmstp, regsvr32, MSBuild,
  InstallUtil, RegAsm, RegSvcs. Sie bleiben auch trotz der Microsoft-Vorlage gesperrt.
- Die Microsoft-Vorlage erlaubt alle von Microsoft signierten Programme und MSI-Installer, egal in welchem
  Ordner. Signierte Skripte gehören nicht dazu.
- Die beiden AppLocker-Ereignisprotokolle werden auf je 16 MB vergrößert. Es sind Ringpuffer: Sind sie
  voll, überschreibt Windows die ältesten Einträge. Aufräumen ist nicht nötig.
- Die Regeln liegen in einer eigenen Gruppe `SelbstSchutz`. Andere AppLocker-Gruppen bleiben unangetastet.

## Grenzen und Risiken

- **Windows 11 Home ist für den AppLocker-CSP nicht offiziell dokumentiert.** Die Methode ist von der
  Community (u. a. dem Entwickler von Hard_Configurator) getestet. Ein Windows-Update könnte sie brechen.
  Darum nach großen Feature-Updates kurz testen. Microsoft entwickelt AppLocker nicht weiter, unterstützt es aber.
- Geschützt ist nur das **Starten** von EXE/MSI/Skripten. Phishing im Browser, gestohlene Passwörter oder
  Makros in Office-Dokumenten fängt das nicht ab. Bitte SmartScreen und Defender eingeschaltet lassen.
- Bereits installierte Interpreter (z. B. Python unter `C:\Program Files`) können weiterhin Skripte
  ausführen. Auf einem Familien-PC meist kein Thema.
- DLL-Regeln sind bewusst aus (Performance, Stabilität).
- Store-Apps bleiben erlaubt. Sie sind von Microsoft geprüft und laufen in einer Sandbox.

## Projektstruktur

Die Kommentare im Quellcode sind auf Deutsch.

```
src/main.rs     Oberfläche (native Win32-Steuerelemente)
src/banner.rs   Banner oben im Fenster, skaliert mit der Fensterbreite (resources/banner-2000x160.png)
src/lib.rs      Bindet die Kernmodule ein (Tests laufen ohne Admin-Manifest)
src/i18n.rs     Sprachwahl und die Makros t!/tf! für deutsche und englische Texte
src/policy.rs   Konfiguration + AppLocker-XML-Erzeugung (nur std, getestet)
src/events.rs   Auswertung der AppLocker-Ereignisse 8003/8004/8006/8007 (nur std, getestet)
src/system.rs   PowerShell/schtasks/wevtutil-Aufrufe, Konten, Anwenden als SYSTEM
src/apply.ps1   Wird als SYSTEM ausgeführt und schreibt die Regeln in die MDM-WMI-Bridge
vendor/         native-windows-gui 1.0.13 mit korrigiertem GDI-Handle-Leck (siehe Cargo.toml)
build.rs        Bettet das Manifest „requireAdministrator“ und die Versionsinfos ein
installer/      Inno-Setup-Skript für den Installer
```

## Code signing policy

Die Signatur über die SignPath Foundation ist geplant, aber noch nicht aktiv. Bisherige Releases sind
nicht signiert. Sobald das Projekt aufgenommen ist, gilt:

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Committer und Reviewer: Mathias Leppich
- Approver (gibt jede Signatur frei): Mathias Leppich

Signiert werden nur Dateien, die GitHub Actions aus dem Quellcode dieses Repositorys gebaut hat.

**Datenschutz:** This program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it. Konfiguration, Regeln und
Protokolle bleiben auf dem PC.

**Änderungen am System:** SelbstSchutz setzt AppLocker-Regeln und vergrößert die AppLocker-Protokolle.
Details stehen unter [Was die Regeln genau tun](#was-die-regeln-genau-tun), das Entfernen unter
[Notfall: Schutz entfernen](#notfall-schutz-entfernen).

## Lizenz

[MIT](LICENSE). Die mitgelieferte Bibliothek `native-windows-gui` steht ebenfalls unter
[MIT](vendor/native-windows-gui/LICENSE).
