//! Windows-Anbindung: Konten auflisten, Regeln als SYSTEM anwenden,
//! Ereignisprotokolle lesen. Nutzt nur Bordmittel (PowerShell, schtasks,
//! wevtutil) über `std::process::Command` – keine zusätzlichen Crates.

use crate::events::{self, EventGroup};
use crate::policy::{self, Config, Mode, RuleSet};
use crate::{t, tf};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

const APPLY_PS1: &str = include_str!("apply.ps1");
const TASK_NAME: &str = "SelbstSchutz-Apply";
const LOG_EXE: &str = "Microsoft-Windows-AppLocker/EXE and DLL";
const LOG_MSI: &str = "Microsoft-Windows-AppLocker/MSI and Script";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalUser {
    pub sid: String,
    pub name: String,
    pub enabled: bool,
    pub is_admin: bool,
    /// Das Konto, unter dem das Tool gerade (erhöht) läuft – also deins.
    pub is_tool_user: bool,
    /// Das Konto, das gerade am Bildschirm angemeldet ist (z. B. das eingeschränkte).
    pub is_session_user: bool,
}

/// Ablageort: "C:\Program Files\SelbstSchutz". Dort dürfen nur Administratoren
/// schreiben – wichtig, weil apply.ps1 später als SYSTEM ausgeführt wird.
pub fn base_dir() -> PathBuf {
    let pf = std::env::var("ProgramFiles").unwrap_or_else(|_| r"C:\Program Files".to_string());
    PathBuf::from(pf).join("SelbstSchutz")
}

/// Zeigt dem Installer (`AppMutex` in installer/selbstschutz.iss), dass das Tool läuft.
/// Das Handle bleibt absichtlich offen, Windows schließt es beim Beenden.
#[cfg(windows)]
pub fn hold_app_mutex() {
    use core::ffi::c_void;
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateMutexW(attributes: *const c_void, initial_owner: i32, name: *const u16) -> *mut c_void;
    }
    let name: Vec<u16> = "Global\\SelbstSchutz\0".encode_utf16().collect();
    unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
}

fn config_path() -> PathBuf {
    base_dir().join("config.txt")
}

pub fn load_config() -> Config {
    match fs::read_to_string(config_path()) {
        Ok(text) => Config::parse(&text),
        Err(_) => Config::default(),
    }
}

pub fn save_config(cfg: &Config) -> Result<(), String> {
    fs::create_dir_all(base_dir()).map_err(|e| tf!(de: "Ordner {} nicht anlegbar: {}", en: "Could not create folder {}: {}", base_dir().display(), e))?;
    fs::write(config_path(), cfg.serialize()).map_err(|e| tf!(de: "Konfiguration nicht speicherbar: {}", en: "Could not save the configuration: {}", e))
}

pub fn export_rules(path: &Path, rules: &RuleSet) -> Result<(), String> {
    fs::write(path, rules.serialize()).map_err(|e| tf!(de: "Regeldatei nicht speicherbar: {}", en: "Could not save the rule file: {}", e))
}

pub fn import_rules(path: &Path) -> Result<RuleSet, String> {
    let text = fs::read_to_string(path).map_err(|e| tf!(de: "Regeldatei nicht lesbar: {}", en: "Could not read the rule file: {}", e))?;
    RuleSet::parse(&text)
}

fn hidden(cmd: &mut Command) -> &mut Command {
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    cmd
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    let out = hidden(Command::new(program).args(args))
        .output()
        .map_err(|e| tf!(de: "{} konnte nicht gestartet werden: {}", en: "Could not start {}: {}", program, e))?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    if out.status.success() {
        Ok(stdout)
    } else {
        Err(tf!(
            de: "{} meldet einen Fehler: {} {}",
            en: "{} reported an error: {} {}",
            program,
            stdout.trim(),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Führt ein PowerShell-Skript aus (UTF-16LE/Base64, damit es kein Quoting-Problem gibt).
fn powershell(script: &str) -> Result<String, String> {
    let full = format!("[Console]::OutputEncoding = [System.Text.Encoding]::UTF8\n{}", script);
    let utf16: Vec<u8> = full.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    let encoded = base64(&utf16);
    run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", &encoded],
    )
}

pub fn list_users() -> Result<Vec<LocalUser>, String> {
    let script = r#"
$admins = @()
try {
  $admins = @(Get-CimInstance Win32_Group -Filter "SID='S-1-5-32-544'" |
    Get-CimAssociatedInstance -ResultClassName Win32_UserAccount | ForEach-Object { $_.SID })
} catch {}
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$session = ''
try {
  $u = (Get-CimInstance Win32_ComputerSystem).UserName
  if ($u) { $session = (New-Object System.Security.Principal.NTAccount($u)).Translate([System.Security.Principal.SecurityIdentifier]).Value }
} catch {}
Get-LocalUser | ForEach-Object {
  $sid = $_.SID.Value
  $a = if ($admins -contains $sid) {'1'} else {'0'}
  $m = if ($sid -eq $me) {'1'} else {'0'}
  $s = if ($sid -eq $session) {'1'} else {'0'}
  $e = if ($_.Enabled) {'1'} else {'0'}
  "USER`t$sid`t$e`t$a`t$m`t$s`t$($_.Name)"
}
"#;
    let out = powershell(script)?;
    let users = parse_users(&out);
    if users.is_empty() {
        return Err(t!(de: "Keine lokalen Konten gefunden.", en: "No local accounts found.").into());
    }
    Ok(users)
}

pub fn parse_users(out: &str) -> Vec<LocalUser> {
    out.lines()
        .filter_map(|l| {
            let l = l.trim_end_matches('\r').trim_start_matches('\u{feff}');
            let f: Vec<&str> = l.splitn(7, '\t').collect();
            if f.len() != 7 || f[0] != "USER" {
                return None;
            }
            Some(LocalUser {
                sid: f[1].to_string(),
                enabled: f[2] == "1",
                is_admin: f[3] == "1",
                is_tool_user: f[4] == "1",
                is_session_user: f[5] == "1",
                name: f[6].to_string(),
            })
        })
        .collect()
}

pub fn service_status() -> String {
    match powershell("(Get-Service AppIDSvc).Status") {
        Ok(s) => match s.trim() {
            "Running" => t!(de: "läuft", en: "running").into(),
            "Stopped" => t!(de: "gestoppt", en: "stopped").into(),
            other => other.to_string(),
        },
        Err(_) => t!(de: "unbekannt", en: "unknown").into(),
    }
}

/// Prüft die Konfiguration vor dem Anwenden.
pub fn validate(cfg: &Config, users: &[LocalUser]) -> Result<(), String> {
    if users.is_empty() {
        return Err(t!(de: "Die Kontenliste ist noch nicht geladen.", en: "The account list has not been loaded yet.").into());
    }
    if cfg.restricted_sids.is_empty() {
        return Err(t!(de: "Es ist noch kein Konto zum Einschränken ausgewählt (Reiter \"Konten\").", en: "No account has been selected for restriction yet (\"Accounts\" tab).").into());
    }
    if users.iter().any(|u| u.is_tool_user && cfg.is_restricted(&u.sid)) {
        return Err(t!(de: "Das Konto, unter dem das Tool läuft (deins), kann nicht eingeschränkt werden.", en: "The account this tool is running as (yours) cannot be restricted.").into());
    }
    if !users.iter().any(|u| u.is_admin && !cfg.is_restricted(&u.sid)) {
        return Err(t!(de: "Mindestens ein Administrator-Konto muss uneingeschränkt bleiben.", en: "At least one administrator account must remain unrestricted.").into());
    }
    Ok(())
}

/// Erzeugt die Regeln und wendet sie als SYSTEM an.
pub fn apply(cfg: &Config, users: &[LocalUser], mode: Mode) -> Result<String, String> {
    validate(cfg, users)?;
    let unrestricted: Vec<String> = users
        .iter()
        .filter(|u| !cfg.is_restricted(&u.sid))
        .map(|u| u.sid.clone())
        .collect();
    let staging = base_dir().join("staging");
    fs::create_dir_all(&staging).map_err(|e| tf!(de: "Staging-Ordner nicht anlegbar: {}", en: "Could not create the staging folder: {}", e))?;
    for (col, xml) in policy::build_all(cfg, &unrestricted, mode) {
        fs::write(staging.join(col.file_name()), xml).map_err(|e| tf!(de: "Regeldatei nicht schreibbar: {}", en: "Could not write the rule file: {}", e))?;
    }
    run_as_system("Apply")?;
    Ok(match mode {
        Mode::Audit => t!(de: "Regeln im Audit-Modus aktiv. Es wird nur protokolliert, nichts blockiert.", en: "Rules are active in audit mode. Starts are only logged, nothing is blocked.").into(),
        Mode::Enforce => t!(de: "Schutz ist scharf geschaltet. Nicht erlaubte Programme werden blockiert.", en: "Blocking is on. Programs that are not allowed will be blocked.").into(),
    })
}

pub fn remove() -> Result<String, String> {
    run_as_system("Remove")?;
    Ok(t!(de: "Alle SelbstSchutz-Regeln wurden entfernt.", en: "All SelbstSchutz rules have been removed.").into())
}

fn run_as_system(action: &str) -> Result<String, String> {
    let dir = base_dir();
    fs::create_dir_all(&dir).map_err(|e| tf!(de: "Ordner nicht anlegbar: {}", en: "Could not create folder: {}", e))?;
    let script = dir.join("apply.ps1");
    let result = dir.join("result.txt");
    // Mit BOM schreiben, damit Windows PowerShell 5.1 die Datei als UTF-8 liest.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend_from_slice(APPLY_PS1.as_bytes());
    fs::write(&script, bytes).map_err(|e| tf!(de: "apply.ps1 nicht schreibbar: {}", en: "Could not write apply.ps1: {}", e))?;
    let _ = fs::remove_file(&result);

    let tr = format!(
        "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"{}\" -Action {}",
        script.display(),
        action
    );
    run(
        "schtasks.exe",
        &["/Create", "/TN", TASK_NAME, "/TR", &tr, "/SC", "ONCE", "/ST", "00:00", "/RU", "SYSTEM", "/RL", "HIGHEST", "/F"],
    )?;
    let outcome = run("schtasks.exe", &["/Run", "/TN", TASK_NAME]).and_then(|_| wait_for_result(&result));
    let _ = run("schtasks.exe", &["/Delete", "/TN", TASK_NAME, "/F"]);
    outcome
}

fn wait_for_result(path: &PathBuf) -> Result<String, String> {
    let start = Instant::now();
    while start.elapsed() < Duration::from_secs(120) {
        if let Ok(text) = fs::read_to_string(path) {
            let text = text.trim_start_matches('\u{feff}').trim().to_string();
            if !text.is_empty() {
                return if text.starts_with("OK") {
                    Ok(text)
                } else {
                    Err(tf!(
                        de: "Die Regeln konnten nicht geändert werden: {} (Details: {})",
                        en: "Could not change the rules: {} (details: {})",
                        text.trim_start_matches("ERROR: "),
                        base_dir().join("last-run.log").display()
                    ))
                };
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(t!(de: "Zeitüberschreitung: Die SYSTEM-Aufgabe hat nicht geantwortet.", en: "Timed out: the SYSTEM task did not respond.").into())
}

pub fn read_events() -> Result<Vec<EventGroup>, String> {
    let script = format!(
        r#"
foreach ($log in @('{}', '{}')) {{
  try {{
    # Direkt nach Blockierungen filtern: AppLocker protokolliert auch jeden erlaubten Start.
    Get-WinEvent -FilterHashtable @{{ LogName = $log; Id = 8003, 8004, 8006, 8007 }} -MaxEvents 2000 -ErrorAction Stop |
      ForEach-Object {{ "EVT`t" + $_.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss') + "`t" + ($_.ToXml() -replace "`r|`n", ' ') }}
  }} catch {{
    # "Keine Treffer" ist kein Fehler.
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {{ throw }}
  }}
}}
exit 0
"#,
        LOG_EXE, LOG_MSI
    );
    let out = powershell(&script)?;
    let mut groups = events::group(events::parse_lines(&out));
    // Windows lässt das Feld FileHash im Ereignis oft leer. Dann selbst berechnen.
    for g in groups.iter_mut().filter(|g| g.hash.is_empty()) {
        g.hash = authenticode_hash(&g.path).unwrap_or_default();
    }
    Ok(groups)
}

pub fn clear_logs() -> Result<(), String> {
    run("wevtutil.exe", &["cl", LOG_EXE])?;
    run("wevtutil.exe", &["cl", LOG_MSI])?;
    Ok(())
}

/// SHA256, wie ihn AppLocker für Hash-Regeln verwendet: bei EXE/DLL der
/// Authenticode-Hash (ohne Signatur und Prüfsumme), sonst der ganze Dateiinhalt.
/// `None`, wenn die Datei fehlt oder nicht lesbar ist.
#[cfg(windows)]
pub fn authenticode_hash(path: &str) -> Option<String> {
    use core::ffi::c_void;
    use std::os::windows::io::AsRawHandle;

    #[link(name = "wintrust")]
    extern "system" {
        fn CryptCATAdminAcquireContext2(
            admin: *mut *mut c_void,
            subsystem: *const c_void,
            algorithm: *const u16,
            policy: *const c_void,
            flags: u32,
        ) -> i32;
        fn CryptCATAdminCalcHashFromFileHandle2(
            admin: *mut c_void,
            file: *mut c_void,
            len: *mut u32,
            hash: *mut u8,
            flags: u32,
        ) -> i32;
        fn CryptCATAdminReleaseContext(admin: *mut c_void, flags: u32) -> i32;
    }

    let file = fs::File::open(path).ok()?;
    let algorithm: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut hash = [0u8; 32];
    let mut len = hash.len() as u32;
    let ok = unsafe {
        let mut admin = std::ptr::null_mut();
        if CryptCATAdminAcquireContext2(&mut admin, std::ptr::null(), algorithm.as_ptr(), std::ptr::null(), 0) == 0 {
            return None;
        }
        let ok = CryptCATAdminCalcHashFromFileHandle2(admin, file.as_raw_handle() as *mut c_void, &mut len, hash.as_mut_ptr(), 0);
        CryptCATAdminReleaseContext(admin, 0);
        ok
    };
    (ok != 0 && len == 32).then(|| hash.iter().map(|b| format!("{:02X}", b)).collect())
}

#[cfg(not(windows))]
pub fn authenticode_hash(_path: &str) -> Option<String> {
    None
}

pub fn file_len(path: &str) -> u64 {
    fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_matches_reference() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    /// Eine signierte EXE enthält ihren Authenticode-Hash in der eigenen Signatur.
    #[cfg(windows)]
    #[test]
    fn authenticode_hash_matches_embedded_signature() {
        let path = format!(r"{}\explorer.exe", std::env::var("windir").unwrap());
        let hash = authenticode_hash(&path).unwrap();
        let bytes: Vec<u8> = (0..32).map(|i| u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).unwrap()).collect();
        let data = fs::read(&path).unwrap();
        assert!(data.windows(32).any(|w| w == bytes), "{} steht nicht in der Signatur", hash);
        assert!(authenticode_hash(r"C:\gibt\es\nicht.exe").is_none());
    }

    fn users() -> Vec<LocalUser> {
        parse_users(
            "\u{feff}USER\tS-1-5-21-1-500\t0\t1\t0\t0\tAdministrator\r\n\
             USER\tS-1-5-21-1-1001\t1\t1\t1\t0\tJürgen\r\n\
             USER\tS-1-5-21-1-1002\t1\t0\t0\t1\tAnna Maria\r\n\
             junk line\n",
        )
    }

    #[test]
    fn parses_users() {
        let u = users();
        assert_eq!(u.len(), 3);
        assert_eq!(u[1].name, "Jürgen");
        assert!(u[1].is_tool_user && u[1].is_admin);
        assert!(u[2].is_session_user && !u[2].is_admin);
        assert_eq!(u[2].name, "Anna Maria");
    }

    #[test]
    fn validation() {
        let u = users();
        let mut cfg = Config::default();
        assert!(validate(&cfg, &u).is_err());
        cfg.set_restricted("S-1-5-21-1-1002", true);
        assert!(validate(&cfg, &u).is_ok());
        cfg.set_restricted("S-1-5-21-1-1001", true);
        assert!(validate(&cfg, &u).is_err());
    }
}
