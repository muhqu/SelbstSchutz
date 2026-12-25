![SelbstSchutz](resources/banner-2000x160.png)

**English** | [Deutsch](README.de.md)

# SelbstSchutz

A small Windows tool with a graphical interface that stops selected accounts from starting
downloaded programs. It is made for family PCs: a restricted account can only start installed
software (plus exceptions, by default everything signed by Microsoft). A `setup.exe` from the Downloads
folder, an `.exe` in a ZIP attachment or on a USB stick is blocked. The name is German for “self-protection”.

Under the hood, the tool uses **AppLocker**. It sets the rules through the MDM WMI bridge
(`root\cimv2\mdm\dmmap`, AppLocker CSP). This also works on **Windows 11 Home**, which has no
policy editor.

The interface consists of native Windows controls (Win32 via `native-windows-gui`). Windows draws
them itself, like any system dialog, so no graphics card, OpenGL or DirectX is needed. The tool runs in
any VM, over Remote Desktop and on any PC. The Visual C++ runtime is linked statically
(`.cargo/config.toml`), so there is nothing else to install.

> **Status:** First version, tested and working well on Windows 11 Home. The core logic (rule
> generation, event parser, configuration) is covered by unit tests.

## Why?

Anyone using a family PC for everyday things should **never** really need to download and run programs from
the internet. But many websites promise Word templates or PDF documents and link to malware, adware or info
stealers as the download instead. Without experience, it is hard to tell whether a file really is what it
appears to be: `DocumentTemplate_xyz.exe` sounds like a document, but it is a program.

I wrote SelbstSchutz to protect my family from this.

## Features

- **Accounts:** Select an account and click “Restrict”. Admins are never restricted.
- **Audit mode:** Only logs what would be blocked. Ideal for the first few days.
- **Turn on blocking:** Programs, installers (MSI) and scripts that are not allowed are blocked.
- **Audit view:** Shows blocked starts (file, account, publisher). Allow them with one click:
  - *Publisher + product*: signed software including future updates (recommended)
  - *Publisher (everything)*: everything from this vendor (too broad for Microsoft and the like)
  - *This file only*: exactly this version, by hash
- **Exceptions:** Presets for all Microsoft products (active by default), a list of everything you have allowed, and path rules for advanced users.
- **Usable from the restricted account:** The tool requires admin rights, so Windows asks for an admin
  password when it starts. The tool then detects who is currently signed in and filters the audit view
  to that account. With “Apply new exceptions immediately”, an exception is active within a few seconds,
  without switching accounts.
- **Export and import rules:** Set up several family PCs the same way with a single file.

## Language

The interface is available in English and German. It follows the Windows display language of the admin
account the tool runs as; any language other than German gets English. To choose the language yourself,
start the tool with `--lang en` or `--lang de` (for example in the shortcut).

## Building

On a Windows machine you need:

1. Rust with the MSVC toolchain: <https://rustup.rs> (installs the “Visual Studio Build Tools” if needed)
2. In the project folder:

```powershell
cargo test            # unit tests for the core logic
cargo build --release
```

Result: `target\release\selbstschutz.exe` (a single file, no runtime dependencies).

## Releasing

GitHub Actions ([build.yml](.github/workflows/build.yml)) builds and tests every push to `main` and every
pull request. For a release, update the version in `Cargo.toml`, run `cargo build` (updates `Cargo.lock`),
commit, and push a matching tag:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

A draft with the installer, ZIP and checksums then appears under “Releases”, ready for you to publish manually.

Without further setup, the installer and the EXE are **not signed**. To sign them through
[SignPath Foundation](https://signpath.org), create the following in the GitHub repo under
*Settings → Secrets and variables → Actions*:

| Kind | Name | Content |
|---|---|---|
| Secret | `SIGNPATH_API_TOKEN` | API token of a user with submitter permission |
| Variable | `SIGNPATH_ORGANIZATION_ID` | Organization ID (turns signing on) |
| Variable | `SIGNPATH_PROJECT_SLUG` | Project slug |
| Variable | `SIGNPATH_POLICY_SLUG` | Signing policy slug |

Default artifact configuration in SignPath (for the EXE and the uninstaller):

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

A second artifact configuration with the slug `installer`. Each release therefore needs two approvals in
SignPath: first the EXE and the uninstaller, then the installer that contains them. The product name is only
checked for the EXE, because Inno Setup pads it with spaces in the other two files.

```xml
<artifact-configuration xmlns="http://signpath.io/artifact-configuration/v1">
  <zip-file>
    <pe-file path="selbstschutz-setup.exe">
      <authenticode-sign/>
    </pe-file>
  </zip-file>
</artifact-configuration>
```

## Installing

1. Sign in with your admin account and download `selbstschutz-…-x64-setup.exe` from the
   [releases](https://github.com/muhqu/SelbstSchutz/releases).
2. Run it. Releases are not signed yet, so SmartScreen may warn you: **More info** → **Run anyway**.

The installer puts the program in `C:\Program Files\SelbstSchutz` and adds a Start menu entry for all
accounts. To update, run the newer installer; your configuration is kept.

To uninstall, use *Settings → Apps → Installed apps*. This first **removes the protection** and then deletes
the program along with its configuration. If the protection cannot be removed, nothing is uninstalled.

### Without the installer

This also works with the EXE from the ZIP or one you built yourself. The program **must** be in this folder,
which only admins can write to. Otherwise it would itself be blocked in the restricted account, or could be
tampered with:

```powershell
# PowerShell as administrator
New-Item -ItemType Directory -Force "C:\Program Files\SelbstSchutz" | Out-Null
Copy-Item .\selbstschutz.exe "C:\Program Files\SelbstSchutz\"
```

To add a Start menu shortcut for all accounts, create
`C:\ProgramData\Microsoft\Windows\Start Menu\Programs\SelbstSchutz.lnk` → target `C:\Program Files\SelbstSchutz\selbstschutz.exe`.

To delete it later, first click **Remove protection** in the tool, then delete the folder and the shortcut.

### Files in the program folder

The tool also stores its configuration (`config.txt`), the generated rules (`staging\*.xml`), the SYSTEM
script (`apply.ps1`) and the log of the last run (`last-run.log`) in `C:\Program Files\SelbstSchutz`.

## Recommended steps

1. **Change the account to “Standard User”** (Settings → Accounts → Other users → Change account type).
   An administrator can bypass the block by elevating.
2. Start the tool → **Accounts** tab → select the account → **Restrict**.
3. **Apply audit mode.** Use the account as usual for a few days.
4. **Audit** tab → allow the programs you want (Zoom, printer tool, …). Do **not** allow unknown files
   from Downloads or Temp.
5. **Turn on blocking.**
6. Later, when something is blocked: start the tool in the restricted account, enter the admin password,
   allow the program in the Audit tab, done.

Tip: Install Zoom as “Zoom Workplace for all users” (MSI, installs to `C:\Program Files`) and you won't need
an exception. The new Teams app is an MSIX package and is covered by the app package rule.

## Same rules on several PCs

1. On the PC that is already set up: **Exceptions** tab → **Export …** and save the file, for example to a USB stick.
2. On the other PC: **Exceptions** tab → **Import …** and select the file. **Yes** replaces the existing rules,
   **No** only adds missing exceptions.
3. In the **Accounts** tab, choose the accounts to restrict and apply the mode you want. If a mode is already active
   and “Apply new exceptions immediately” is off, apply it again.

The file contains the exceptions and the setting for blocked Windows tools. Accounts and the mode are not included,
because they are chosen separately on each PC. Only import files you trust: every exception allows programs to run.
Path rules only make sense if the restricted account cannot write to that folder on the other PC either.

## Testing in a VM

Windows 11 Home does not include Hyper-V. Use VirtualBox or VMware Workstation (free for personal use) with a
Windows 11 Home ISO. Create an admin account and a standard account there, then go through these steps:

- Audit mode → in the standard account, start `notepad.exe` (must work) and an exe copied to Downloads
  → it must show up in the tool under Audit as “would be blocked”.
- Turn on blocking → the same exe must fail with a Windows message that the system administrator has blocked the app.
- Allow it by hash → the exe starts again.
- Remove protection → everything is back to how it was.
- After a reboot, check that the rules are still in effect.
- Turn on blocking and uninstall the program → the blocked exe starts again, and the program folder is gone.

## Emergency: removing the protection

- Normally: start the tool → **Remove protection**.
- Admins are never restricted, so you can always sign in with your own account.
- If the tool itself no longer starts, use PowerShell as administrator:

```powershell
schtasks /Create /TN SelbstSchutz-Remove /SC ONCE /ST 00:00 /RU SYSTEM /F `
  /TR "powershell.exe -NoProfile -ExecutionPolicy Bypass -File \`"C:\Program Files\SelbstSchutz\apply.ps1\`" -Action Remove"
schtasks /Run /TN SelbstSchutz-Remove
# wait a few seconds, then:
schtasks /Delete /TN SelbstSchutz-Remove /F
```

## What the rules do

| Collection | Everyone (S-1-1-0) | Admins & unrestricted accounts |
|---|---|---|
| Programs (EXE) | `%WINDIR%\*` (without writable subfolders and LOLBins), `%PROGRAMFILES%\*`, exceptions | everything |
| Installers (MSI) | `%WINDIR%\Installer\*` (repairs/updates), exceptions | everything |
| Scripts | `%WINDIR%\*` (without writable subfolders), `%PROGRAMFILES%\*`, exceptions | everything |
| App packages | all signed packages (Store apps, new Teams) | – |

- Each unrestricted account gets its own rule based on its SID. This is necessary because an admin who has
  not elevated carries the Administrators group in their token only as “deny-only”.
- **Newly created accounts are restricted automatically** until you apply the rules again.
- Blocked “LOLBins” (can be turned off): mshta, wscript, cscript, cmstp, regsvr32, MSBuild,
  InstallUtil, RegAsm, RegSvcs. They stay blocked even with the Microsoft preset.
- The Microsoft preset allows all programs and MSI installers signed by Microsoft, in any folder.
  Signed scripts are not included.
- The two AppLocker event logs are enlarged to 16 MB each. They are ring buffers: when they are full, Windows
  overwrites the oldest entries. No cleanup is needed.
- The rules live in their own group, `SelbstSchutz`. Other AppLocker groups are left untouched.

## Limits and risks

- **The AppLocker CSP is not officially documented for Windows 11 Home.** The method has been tested by the
  community (including the developer of Hard_Configurator). A Windows update could break it, so run a quick
  test after major feature updates. Microsoft no longer develops AppLocker but still supports it.
- Only **starting** EXE/MSI/script files is covered. This does not stop phishing in the browser, stolen
  passwords or macros in Office documents. Please keep SmartScreen and Defender turned on.
- Interpreters that are already installed (e.g. Python under `C:\Program Files`) can still run scripts.
  On a family PC this is rarely an issue.
- DLL rules are deliberately off (performance, stability).
- Store apps remain allowed. They are vetted by Microsoft and run in a sandbox.

## Project structure

Comments in the source code are in German.

```
src/main.rs     User interface (native Win32 controls)
src/banner.rs   Banner at the top of the window, scales with its width (resources/banner-2000x160.png)
src/lib.rs      Pulls in the core modules (tests run without the admin manifest)
src/i18n.rs     Language selection and the t!/tf! macros for German and English texts
src/policy.rs   Configuration + AppLocker XML generation (std only, tested)
src/events.rs   Evaluates AppLocker events 8003/8004/8006/8007 (std only, tested)
src/system.rs   PowerShell/schtasks/wevtutil calls, accounts, applying as SYSTEM
src/apply.ps1   Runs as SYSTEM and writes the rules to the MDM WMI bridge
vendor/         native-windows-gui 1.0.13 with a fixed GDI handle leak (see Cargo.toml)
build.rs        Embeds the “requireAdministrator” manifest and the version info
installer/      Inno Setup script for the installer
```

## Code signing policy

Signing through SignPath Foundation is planned but not active yet. Releases so far are not signed. Once the
project has been accepted, the following applies:

Free code signing provided by [SignPath.io](https://about.signpath.io), certificate by
[SignPath Foundation](https://signpath.org).

- Committers and reviewers: Mathias Leppich
- Approver (approves every signature): Mathias Leppich

Only files that GitHub Actions has built from the source code in this repository are signed.

**Privacy:** This program will not transfer any information to other networked systems unless
specifically requested by the user or the person installing or operating it. Configuration, rules and
logs stay on the PC.

**Changes to the system:** SelbstSchutz sets AppLocker rules and enlarges the AppLocker logs.
See [What the rules do](#what-the-rules-do) for details and
[Emergency: removing the protection](#emergency-removing-the-protection) for how to undo this.

## License

[MIT](LICENSE). The bundled library `native-windows-gui` is also licensed under
[MIT](vendor/native-windows-gui/LICENSE).
