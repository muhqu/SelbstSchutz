//! AppLocker-Regelwerk: Konfiguration, Speicherformat und XML-Erzeugung.
//!
//! Dieses Modul nutzt nur die Standardbibliothek und ist plattformunabhängig
//! testbar (`cargo test` läuft auch unter Linux).
//!
//! Sicherheitsmodell
//! -----------------
//! AppLocker sperrt in einer Regelsammlung alles, was nicht ausdrücklich erlaubt
//! ist – und zwar für *alle* Benutzer. Darum:
//!
//! * Jeder (S-1-1-0) darf Programme aus `%WINDIR%` und `%PROGRAMFILES%` starten.
//!   Ausgenommen sind Unterordner von Windows, in die normale Benutzer schreiben
//!   können, sowie bekannte "LOLBins" (mshta, wscript, ...).
//! * Administratoren (S-1-5-32-544) dürfen alles.
//! * Jedes Konto, das NICHT eingeschränkt werden soll, bekommt eine eigene
//!   "alles erlaubt"-Regel über seine SID. Das ist nötig, weil ein Admin-Konto
//!   ohne Rechteerhöhung (UAC) die Administratoren-Gruppe nur als "deny-only"
//!   im Token hat und sonst selbst blockiert würde.
//! * Eingeschränkte Konten dürfen damit nur noch installierte Software starten,
//!   plus die Ausnahmen (Herausgeber-, Hash- oder Pfadregeln).
//! * Neu angelegte Konten sind automatisch eingeschränkt, bis die Regeln mit
//!   ihnen als "nicht eingeschränkt" neu angewendet werden.

use crate::{t, tf};

pub const SID_EVERYONE: &str = "S-1-1-0";
pub const SID_ADMINS: &str = "S-1-5-32-544";

pub const PUBLISHER_MICROSOFT: &str = "O=MICROSOFT CORPORATION, L=REDMOND, S=WASHINGTON, C=US";

/// Unterordner von Windows, in denen Standardbenutzer Dateien anlegen dürfen.
/// Ohne diese Ausnahmen könnte man eine .exe dorthin kopieren und starten.
const USER_WRITABLE_WINDOWS_DIRS: &[&str] = &[
    r"%WINDIR%\Tasks\*",
    r"%WINDIR%\Temp\*",
    r"%WINDIR%\tracing\*",
    r"%WINDIR%\Registration\CRMLog\*",
    r"%SYSTEM32%\FxsTmp\*",
    r"%SYSTEM32%\com\dmp\*",
    r"%SYSTEM32%\Microsoft\Crypto\RSA\MachineKeys\*",
    r"%SYSTEM32%\spool\PRINTERS\*",
    r"%SYSTEM32%\spool\SERVERS\*",
    r"%SYSTEM32%\spool\drivers\color\*",
    r"%SYSTEM32%\Tasks\*",
    r"%SYSTEM32%\Tasks_Migrated\*",
    r"%WINDIR%\SysWOW64\FxsTmp\*",
    r"%WINDIR%\SysWOW64\com\dmp\*",
    r"%WINDIR%\SysWOW64\Tasks\*",
];

/// Windows-Bordmittel, die gern von Schadsoftware missbraucht werden und die
/// ein normaler Anwender praktisch nie direkt braucht.
const LOLBINS: &[&str] = &[
    r"%SYSTEM32%\mshta.exe",
    r"%WINDIR%\SysWOW64\mshta.exe",
    r"%SYSTEM32%\wscript.exe",
    r"%WINDIR%\SysWOW64\wscript.exe",
    r"%SYSTEM32%\cscript.exe",
    r"%WINDIR%\SysWOW64\cscript.exe",
    r"%SYSTEM32%\cmstp.exe",
    r"%WINDIR%\SysWOW64\cmstp.exe",
    r"%SYSTEM32%\regsvr32.exe",
    r"%WINDIR%\SysWOW64\regsvr32.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v4.0.30319\MSBuild.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\MSBuild.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v4.0.30319\InstallUtil.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\InstallUtil.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v4.0.30319\RegAsm.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\RegAsm.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v4.0.30319\RegSvcs.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\RegSvcs.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v2.0.50727\MSBuild.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v2.0.50727\MSBuild.exe",
    r"%WINDIR%\Microsoft.NET\Framework\v2.0.50727\InstallUtil.exe",
    r"%WINDIR%\Microsoft.NET\Framework64\v2.0.50727\InstallUtil.exe",
];

/// Dateinamen der LOLBins (ohne Pfad, ohne Duplikate).
fn lolbin_names() -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    for path in LOLBINS {
        let name = path.rsplit('\\').next().unwrap_or(path).to_uppercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    names
}

/// Ist das ein gesperrtes Bordmittel von Microsoft? `binary` ist der Originalname
/// aus den Versionsdaten. Mit Sprachdatei meldet Windows dort "MSHTA.EXE.MUI",
/// bei einer Kopie ohne Sprachdatei "MSHTA.EXE".
pub fn is_microsoft_lolbin(publisher: &str, binary: &str) -> bool {
    let b = binary.to_uppercase();
    let b = b.strip_suffix(".MUI").unwrap_or(&b);
    publisher.eq_ignore_ascii_case(PUBLISHER_MICROSOFT) && lolbin_names().iter().any(|n| n == b)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Nur protokollieren, nichts blockieren.
    Audit,
    /// Scharf: nicht erlaubte Starts werden blockiert.
    Enforce,
}

impl Mode {
    pub fn enforcement_attr(self) -> &'static str {
        match self {
            Mode::Audit => "AuditOnly",
            Mode::Enforce => "Enabled",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mode::Audit => t!(de: "Audit-Modus (nur protokollieren)", en: "Audit mode (log only)"),
            Mode::Enforce => t!(de: "Erzwungen (blockiert)", en: "Enforced (blocking)"),
        }
    }
    fn key(self) -> &'static str {
        match self {
            Mode::Audit => "audit",
            Mode::Enforce => "enforce",
        }
    }
    fn parse(s: &str) -> Option<Mode> {
        match s {
            "audit" => Some(Mode::Audit),
            "enforce" => Some(Mode::Enforce),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Collection {
    Exe,
    Msi,
    Script,
    Appx,
}

impl Collection {
    pub const ALL: [Collection; 4] = [Collection::Exe, Collection::Msi, Collection::Script, Collection::Appx];

    pub fn xml_type(self) -> &'static str {
        match self {
            Collection::Exe => "Exe",
            Collection::Msi => "Msi",
            Collection::Script => "Script",
            Collection::Appx => "Appx",
        }
    }
    /// Dateiname im Staging-Ordner; muss zu apply.ps1 passen.
    pub fn file_name(self) -> &'static str {
        match self {
            Collection::Exe => "exe.xml",
            Collection::Msi => "msi.xml",
            Collection::Script => "script.xml",
            Collection::Appx => "appx.xml",
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Collection::Exe => t!(de: "Programm", en: "Program"),
            Collection::Msi => t!(de: "Installer", en: "Installer"),
            Collection::Script => t!(de: "Skript", en: "Script"),
            Collection::Appx => t!(de: "App-Paket", en: "App package"),
        }
    }
    fn key(self) -> &'static str {
        match self {
            Collection::Exe => "exe",
            Collection::Msi => "msi",
            Collection::Script => "script",
            Collection::Appx => "appx",
        }
    }
    fn parse(s: &str) -> Option<Collection> {
        match s {
            "exe" => Some(Collection::Exe),
            "msi" => Some(Collection::Msi),
            "script" => Some(Collection::Script),
            "appx" => Some(Collection::Appx),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExceptionKind {
    /// Signierte Software eines Herausgebers (optional eingeschränkt auf ein Produkt),
    /// beliebige Datei und Version. Übersteht Updates.
    Publisher { publisher: String, product: String },
    /// Genau diese Datei (Authenticode-SHA256 aus dem AppLocker-Ereignis).
    Hash { hash: String, file_name: String, file_len: u64 },
    /// Pfadregel – nur für Ordner verwenden, in die das Konto NICHT schreiben kann.
    Path { path: String },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowRule {
    pub label: String,
    pub collection: Collection,
    pub kind: ExceptionKind,
}

impl AllowRule {
    /// Stabile ID aus dem Inhalt – doppelte Regeln werden so erkannt.
    pub fn id(&self) -> String {
        let seed = match &self.kind {
            ExceptionKind::Publisher { publisher, product } => {
                format!("pub|{}|{}|{}", self.collection.key(), publisher.to_uppercase(), product.to_uppercase())
            }
            ExceptionKind::Hash { hash, .. } => format!("hash|{}|{}", self.collection.key(), normalize_hash(hash)),
            ExceptionKind::Path { path } => format!("path|{}|{}", self.collection.key(), path.to_uppercase()),
        };
        guid_from(&seed)
    }

    pub fn describe(&self) -> String {
        match &self.kind {
            ExceptionKind::Publisher { publisher, product } => {
                let prod = if product == "*" { t!(de: "alle Produkte", en: "all products").to_string() } else { product.clone() };
                tf!(de: "Herausgeber: {} / {}", en: "Publisher: {} / {}", short_publisher(publisher), prod)
            }
            ExceptionKind::Hash { hash, file_name, .. } => {
                let h = normalize_hash(hash);
                let short = if h.len() > 12 { &h[..12] } else { &h[..] };
                tf!(de: "Datei: {} (SHA256 {}…)", en: "File: {} (SHA256 {}…)", file_name, short)
            }
            ExceptionKind::Path { path } => tf!(de: "Pfad: {}", en: "Path: {}", path),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub restricted_sids: Vec<String>,
    pub exceptions: Vec<AllowRule>,
    pub block_lolbins: bool,
    /// Zuletzt erfolgreich angewendeter Modus (None = kein Schutz aktiv).
    pub applied: Option<Mode>,
    /// Neue Freigaben sofort anwenden (praktisch beim Erlauben direkt im eingeschränkten Konto).
    pub auto_apply: bool,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            restricted_sids: Vec::new(),
            exceptions: presets(),
            block_lolbins: true,
            applied: None,
            auto_apply: true,
        }
    }
}

/// Vorlagen: alle signierten Microsoft-Produkte (Programme und MSI-Installer)
/// sowie Zoom. Die LOLBins nimmt `build_collection` aus der Microsoft-Regel
/// wieder heraus, denn sie sind ebenfalls von Microsoft signiert.
/// Die Zoom-Herausgebernamen bitte im Audit-Modus kontrollieren.
pub fn presets() -> Vec<AllowRule> {
    let p = |label: &str, collection: Collection, publisher: &str| AllowRule {
        label: label.to_string(),
        collection,
        kind: ExceptionKind::Publisher { publisher: publisher.to_string(), product: "*".to_string() },
    };
    vec![
        p(t!(de: "Microsoft (alle Produkte)", en: "Microsoft (all products)"), Collection::Exe, PUBLISHER_MICROSOFT),
        p(t!(de: "Microsoft (alle Installer)", en: "Microsoft (all installers)"), Collection::Msi, PUBLISHER_MICROSOFT),
        p("Zoom", Collection::Exe, "O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US"),
        p(t!(de: "Zoom (neuer Firmenname)", en: "Zoom (new company name)"), Collection::Exe, "O=ZOOM COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US"),
    ]
}

impl Config {
    /// Fügt eine Regel hinzu, falls sie noch nicht existiert. Gibt `true` zurück, wenn neu.
    pub fn add_exception(&mut self, mut rule: AllowRule) -> bool {
        if let ExceptionKind::Hash { hash, .. } = &mut rule.kind {
            *hash = normalize_hash(hash);
        }
        let id = rule.id();
        if self.exceptions.iter().any(|r| r.id() == id) {
            return false;
        }
        self.exceptions.push(rule);
        true
    }

    pub fn is_restricted(&self, sid: &str) -> bool {
        self.restricted_sids.iter().any(|s| s.eq_ignore_ascii_case(sid))
    }

    pub fn set_restricted(&mut self, sid: &str, restricted: bool) {
        self.restricted_sids.retain(|s| !s.eq_ignore_ascii_case(sid));
        if restricted {
            self.restricted_sids.push(sid.to_string());
        }
    }

    /// Einfaches, tab-getrenntes Textformat (keine Abhängigkeiten nötig).
    pub fn serialize(&self) -> String {
        let mut out = String::from(t!(de: "# SelbstSchutz-Konfiguration – wird vom Tool verwaltet\nversion\t1\n", en: "# SelbstSchutz configuration – managed by the tool\nversion\t1\n"));
        out += &format!("applied\t{}\n", self.applied.map(|m| m.key()).unwrap_or("none"));
        out += &format!("lolbins\t{}\n", if self.block_lolbins { 1 } else { 0 });
        out += &format!("autoapply\t{}\n", if self.auto_apply { 1 } else { 0 });
        for sid in &self.restricted_sids {
            out += &format!("restricted\t{}\n", clean(sid));
        }
        for r in &self.exceptions {
            out += &rule_line(r);
        }
        out
    }

    pub fn parse(text: &str) -> Config {
        let mut cfg = Config {
            restricted_sids: Vec::new(),
            exceptions: Vec::new(),
            block_lolbins: true,
            applied: None,
            auto_apply: true,
        };
        let presets = presets();
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            match f[0] {
                "applied" if f.len() >= 2 => cfg.applied = Mode::parse(f[1]),
                "lolbins" if f.len() >= 2 => cfg.block_lolbins = f[1] == "1",
                "autoapply" if f.len() >= 2 => cfg.auto_apply = f[1] == "1",
                "restricted" if f.len() >= 2 && !f[1].is_empty() => cfg.restricted_sids.push(f[1].to_string()),
                "rule" if f.len() >= 5 => {
                    let Some(rule) = parse_rule(&f, &presets) else { continue };
                    cfg.add_exception(rule);
                }
                _ => {}
            }
        }
        cfg
    }
}

/// Eine Freigabe als Zeile, gemeinsam für Konfiguration und Export.
fn rule_line(r: &AllowRule) -> String {
    let col = r.collection.key();
    let label = clean(&r.label);
    match &r.kind {
        ExceptionKind::Publisher { publisher, product } => {
            format!("rule\t{}\tpublisher\t{}\t{}\t{}\n", col, label, clean(publisher), clean(product))
        }
        ExceptionKind::Hash { hash, file_name, file_len } => {
            format!("rule\t{}\thash\t{}\t{}\t{}\t{}\n", col, label, normalize_hash(hash), clean(file_name), file_len)
        }
        ExceptionKind::Path { path } => format!("rule\t{}\tpath\t{}\t{}\n", col, label, clean(path)),
    }
}

/// Gegenstück zu `rule_line`, `f` sind die Spalten der Zeile.
fn parse_rule(f: &[&str], presets: &[AllowRule]) -> Option<AllowRule> {
    if f.len() < 5 {
        return None;
    }
    let collection = Collection::parse(f[1])?;
    let kind = match (f[2], f.len()) {
        ("publisher", n) if n >= 6 => ExceptionKind::Publisher { publisher: f[4].to_string(), product: f[5].to_string() },
        ("hash", n) if n >= 7 => ExceptionKind::Hash {
            hash: f[4].to_string(),
            file_name: f[5].to_string(),
            file_len: f[6].parse().unwrap_or(0),
        },
        ("path", _) => ExceptionKind::Path { path: f[4].to_string() },
        _ => return None,
    };
    let mut rule = AllowRule { label: f[3].to_string(), collection, kind };
    // Vorlagen in der aktuellen Sprache anzeigen, auch wenn sie in einer anderen gespeichert wurden.
    if let Some(preset) = presets.iter().find(|p| p.id() == rule.id()) {
        rule.label = preset.label.clone();
    }
    Some(rule)
}

/// Liegt der Pfad im Benutzerbereich? Eine Pfadregel dort würde den Schutz aushebeln.
pub fn is_user_area_path(path: &str) -> bool {
    let upper = path.trim().to_uppercase();
    upper == "*"
        || upper.contains("\\USERS\\")
        || upper.contains("%OSDRIVE%\\USERS")
        || upper.contains("APPDATA")
        || upper.contains("DOWNLOADS")
}

const EXPORT_HEADER: &str = "SelbstSchutz-rules";

/// Regeln zum Übertragen auf andere PCs. Enthält absichtlich keine Konten (SIDs gelten
/// nur auf einem PC) und nicht den Modus: Beides wählt man auf jedem PC selbst.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RuleSet {
    pub exceptions: Vec<AllowRule>,
    pub block_lolbins: bool,
}

impl RuleSet {
    pub fn from_config(cfg: &Config) -> RuleSet {
        RuleSet { exceptions: cfg.exceptions.clone(), block_lolbins: cfg.block_lolbins }
    }

    pub fn serialize(&self) -> String {
        let mut out = format!("{}\t1\n", EXPORT_HEADER);
        out += &format!("lolbins\t{}\n", if self.block_lolbins { 1 } else { 0 });
        for r in &self.exceptions {
            out += &rule_line(r);
        }
        out
    }

    /// Strenger als `Config::parse`, denn die Datei kommt von außen: Bei einer
    /// fehlerhaften oder unsicheren Zeile wird nichts importiert.
    pub fn parse(text: &str) -> Result<RuleSet, String> {
        let mut lines = text.trim_start_matches('\u{feff}').lines().enumerate();
        let header: Vec<&str> = lines.next().map(|(_, l)| l.trim_end().split('\t').collect()).unwrap_or_default();
        if header.first() != Some(&EXPORT_HEADER) {
            return Err(t!(de: "Das ist keine Regeldatei von SelbstSchutz.", en: "This is not a SelbstSchutz rule file.").into());
        }
        if header.get(1) != Some(&"1") {
            return Err(t!(
                de: "Die Regeldatei stammt aus einer anderen Version von SelbstSchutz und kann nicht gelesen werden.",
                en: "The rule file comes from a different version of SelbstSchutz and cannot be read."
            ).into());
        }
        let presets = presets();
        let mut cfg = Config { exceptions: Vec::new(), ..Config::default() };
        for (i, line) in lines {
            if line.starts_with('#') || line.trim().is_empty() {
                continue;
            }
            let f: Vec<&str> = line.split('\t').collect();
            let invalid = || tf!(de: "Zeile {} der Regeldatei ist ungültig.", en: "Line {} of the rule file is invalid.", i + 1);
            match f[..] {
                ["lolbins", "0"] => cfg.block_lolbins = false,
                ["lolbins", "1"] => cfg.block_lolbins = true,
                ["rule", ..] => {
                    let rule = parse_rule(&f, &presets).ok_or_else(invalid)?;
                    let safe = match &rule.kind {
                        // "*" würde jede signierte Software erlauben.
                        ExceptionKind::Publisher { publisher, .. } => !publisher.trim().is_empty() && publisher.trim() != "*",
                        ExceptionKind::Hash { hash, .. } => normalize_hash(hash).len() == 64,
                        ExceptionKind::Path { path } => !path.trim().is_empty() && !is_user_area_path(path),
                    };
                    if !safe {
                        return Err(tf!(
                            de: "Zeile {} der Regeldatei würde den Schutz aushebeln oder ist ungültig: {}",
                            en: "Line {} of the rule file would defeat the protection or is invalid: {}",
                            i + 1,
                            rule.describe()
                        ));
                    }
                    cfg.add_exception(rule);
                }
                _ => return Err(invalid()),
            }
        }
        Ok(RuleSet::from_config(&cfg))
    }
}

/// Erzeugt die vier RuleCollection-XMLs (Exe, Msi, Script, Appx).
/// `unrestricted_sids`: alle lokalen Konten, die NICHT eingeschränkt werden.
pub fn build_all(cfg: &Config, unrestricted_sids: &[String], mode: Mode) -> Vec<(Collection, String)> {
    Collection::ALL
        .iter()
        .map(|&c| (c, build_collection(c, cfg, unrestricted_sids, mode)))
        .collect()
}

pub fn build_collection(col: Collection, cfg: &Config, unrestricted_sids: &[String], mode: Mode) -> String {
    let mut path_rules: Vec<String> = Vec::new();
    let mut publisher_rules: Vec<String> = Vec::new();
    let mut hash_rules: Vec<String> = Vec::new();
    let c = col.xml_type();

    let unrestricted: Vec<&String> = {
        let mut v: Vec<&String> = Vec::new();
        for s in unrestricted_sids {
            if !s.trim().is_empty() && !v.iter().any(|x| x.eq_ignore_ascii_case(s)) {
                v.push(s);
            }
        }
        v
    };

    let add_full_access =|rules: &mut Vec<String>| {
        rules.push(path_rule(c, t!(de: "Administratoren: alle Dateien", en: "Administrators: all files"), SID_ADMINS, "*", &[]));
        for sid in &unrestricted {
            rules.push(path_rule(c, &tf!(de: "Nicht eingeschränktes Konto {}: alle Dateien", en: "Unrestricted account {}: all files", sid), sid, "*", &[]));
        }
    };

    match col {
        Collection::Exe | Collection::Script => {
            let mut exceptions: Vec<&str> = USER_WRITABLE_WINDOWS_DIRS.to_vec();
            if col == Collection::Exe && cfg.block_lolbins {
                exceptions.extend_from_slice(LOLBINS);
            }
            path_rules.push(path_rule(c, t!(de: "Jeder: Windows-Ordner", en: "Everyone: Windows folder"), SID_EVERYONE, r"%WINDIR%\*", &exceptions));
            path_rules.push(path_rule(c, t!(de: "Jeder: Programme-Ordner", en: "Everyone: Program Files folder"), SID_EVERYONE, r"%PROGRAMFILES%\*", &[]));
            add_full_access(&mut path_rules);
        }
        Collection::Msi => {
            path_rules.push(path_rule(
                c,
                t!(de: "Jeder: zwischengespeicherte Windows-Installer (Reparatur/Updates)", en: "Everyone: cached Windows installers (repairs/updates)"),
                SID_EVERYONE,
                r"%WINDIR%\Installer\*",
                &[],
            ));
            add_full_access(&mut path_rules);
        }
        Collection::Appx => {
            publisher_rules.push(publisher_rule(c, t!(de: "Jeder: alle signierten App-Pakete", en: "Everyone: all signed app packages"), SID_EVERYONE, "*", "*", "0.0.0.0", ""));
        }
    }

    for r in cfg.exceptions.iter().filter(|r| r.collection == col) {
        let name = tf!(de: "Ausnahme: {}", en: "Exception: {}", r.label);
        match &r.kind {
            ExceptionKind::Publisher { publisher, product } => {
                // Freigaben addieren sich: Ohne diese Ausnahmen würde eine Microsoft-Regel
                // die in der Windows-Regel gesperrten LOLBins wieder erlauben.
                let exceptions = if col == Collection::Exe && cfg.block_lolbins && publisher.eq_ignore_ascii_case(PUBLISHER_MICROSOFT) {
                    lolbin_exceptions()
                } else {
                    String::new()
                };
                publisher_rules.push(publisher_rule(c, &name, SID_EVERYONE, publisher, product, "*", &exceptions))
            }
            ExceptionKind::Hash { hash, file_name, file_len } => {
                hash_rules.push(hash_rule(c, &name, SID_EVERYONE, hash, file_name, *file_len))
            }
            ExceptionKind::Path { path } => path_rules.push(path_rule(c, &name, SID_EVERYONE, path, &[])),
        }
    }

    let mut xml = format!("<RuleCollection Type=\"{}\" EnforcementMode=\"{}\">", c, mode.enforcement_attr());
    for r in path_rules.iter().chain(publisher_rules.iter()).chain(hash_rules.iter()) {
        xml += r;
    }
    xml += "</RuleCollection>";
    xml
}

fn path_rule(col: &str, name: &str, sid: &str, path: &str, exceptions: &[&str]) -> String {
    let id = guid_from(&format!("{}|path|{}|{}|{}", col, sid, path.to_uppercase(), exceptions.len()));
    let mut s = format!(
        "<FilePathRule Id=\"{}\" Name=\"{}\" Description=\"\" UserOrGroupSid=\"{}\" Action=\"Allow\"><Conditions><FilePathCondition Path=\"{}\" /></Conditions>",
        id,
        xml_escape(name),
        xml_escape(sid),
        xml_escape(path)
    );
    if !exceptions.is_empty() {
        s += "<Exceptions>";
        for e in exceptions {
            s += &format!("<FilePathCondition Path=\"{}\" />", xml_escape(e));
        }
        s += "</Exceptions>";
    }
    s += "</FilePathRule>";
    s
}

/// Ausnahmen für Microsoft-Herausgeberregeln: die Originale über ihren Pfad,
/// Kopien an anderen Orten (z. B. Downloads) über den signierten Originalnamen.
fn lolbin_exceptions() -> String {
    let mut s = String::from("<Exceptions>");
    for name in lolbin_names() {
        for binary in [name.clone(), format!("{}.MUI", name)] {
            s += &format!(
                "<FilePublisherCondition PublisherName=\"{}\" ProductName=\"*\" BinaryName=\"{}\"><BinaryVersionRange LowSection=\"*\" HighSection=\"*\" /></FilePublisherCondition>",
                xml_escape(PUBLISHER_MICROSOFT),
                xml_escape(&binary)
            );
        }
    }
    for path in LOLBINS {
        s += &format!("<FilePathCondition Path=\"{}\" />", xml_escape(path));
    }
    s += "</Exceptions>";
    s
}

fn publisher_rule(col: &str, name: &str, sid: &str, publisher: &str, product: &str, low_version: &str, exceptions: &str) -> String {
    let product = if product.trim().is_empty() || product == "-" { "*" } else { product };
    let id = guid_from(&format!("{}|pub|{}|{}|{}", col, sid, publisher.to_uppercase(), product.to_uppercase()));
    format!(
        "<FilePublisherRule Id=\"{}\" Name=\"{}\" Description=\"\" UserOrGroupSid=\"{}\" Action=\"Allow\"><Conditions><FilePublisherCondition PublisherName=\"{}\" ProductName=\"{}\" BinaryName=\"*\"><BinaryVersionRange LowSection=\"{}\" HighSection=\"*\" /></FilePublisherCondition></Conditions>{}</FilePublisherRule>",
        id,
        xml_escape(name),
        xml_escape(sid),
        xml_escape(publisher),
        xml_escape(product),
        low_version,
        exceptions
    )
}

fn hash_rule(col: &str, name: &str, sid: &str, hash: &str, file_name: &str, file_len: u64) -> String {
    let h = normalize_hash(hash);
    let id = guid_from(&format!("{}|hash|{}|{}", col, sid, h));
    format!(
        "<FileHashRule Id=\"{}\" Name=\"{}\" Description=\"\" UserOrGroupSid=\"{}\" Action=\"Allow\"><Conditions><FileHashCondition><FileHash Type=\"SHA256\" Data=\"0x{}\" SourceFileName=\"{}\" SourceFileLength=\"{}\" /></FileHashCondition></Conditions></FileHashRule>",
        id,
        xml_escape(name),
        xml_escape(sid),
        h,
        xml_escape(file_name),
        file_len
    )
}

/// Hex-Hash ohne "0x", Großbuchstaben, nur Hex-Zeichen.
pub fn normalize_hash(h: &str) -> String {
    let h = h.trim();
    let h = h.strip_prefix("0x").or_else(|| h.strip_prefix("0X")).unwrap_or(h);
    h.chars().filter(|c| c.is_ascii_hexdigit()).collect::<String>().to_uppercase()
}

/// "O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, ..." -> "ZOOM VIDEO COMMUNICATIONS, INC."
pub fn short_publisher(p: &str) -> String {
    let parts: Vec<&str> = p.split(", ").collect();
    let is_key = |s: &str| {
        let mut it = s.splitn(2, '=');
        match (it.next(), it.next()) {
            (Some(k), Some(_)) => !k.is_empty() && k.len() <= 6 && k.chars().all(|c| c.is_ascii_uppercase()),
            _ => false,
        }
    };
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    for part in parts {
        if inside {
            if is_key(part) {
                break;
            }
            out.push(part);
        } else if let Some(rest) = part.strip_prefix("O=") {
            out.push(rest);
            inside = true;
        }
    }
    if out.is_empty() {
        p.to_string()
    } else {
        out.join(", ")
    }
}

pub fn xml_escape(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            '\'' => o.push_str("&apos;"),
            c if (c as u32) < 0x20 && c != '\t' => o.push(' '),
            c => o.push(c),
        }
    }
    o
}

fn clean(s: &str) -> String {
    s.replace(['\t', '\r', '\n'], " ")
}

/// Deterministische GUID aus einem Text (zwei FNV-1a-64-Hashes).
pub fn guid_from(seed: &str) -> String {
    fn fnv(bytes: &[u8], basis: u64) -> u64 {
        let mut h = basis;
        for b in bytes {
            h ^= *b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h
    }
    let a = fnv(seed.as_bytes(), 0xcbf2_9ce4_8422_2325);
    let b = fnv(seed.as_bytes(), 0x8422_2325_cbf2_9ce4);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        (a >> 32) as u32,
        (a >> 16) & 0xffff,
        a & 0xffff,
        (b >> 48) & 0xffff,
        b & 0xffff_ffff_ffff
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg() -> Config {
        let mut c = Config::default();
        c.restricted_sids.push("S-1-5-21-1-2-3-1002".into());
        c.add_exception(AllowRule {
            label: "Tool & Co <x>".into(),
            collection: Collection::Exe,
            kind: ExceptionKind::Hash { hash: "0xabcdef01".into(), file_name: "tool.exe".into(), file_len: 42 },
        });
        c
    }

    #[test]
    fn exe_collection_contains_core_rules() {
        let xml = build_collection(Collection::Exe, &cfg(), &["S-1-5-21-1-2-3-1001".into()], Mode::Audit);
        assert!(xml.starts_with("<RuleCollection Type=\"Exe\" EnforcementMode=\"AuditOnly\">"));
        assert!(xml.contains(r#"Path="%WINDIR%\*""#));
        assert!(xml.contains(r#"Path="%PROGRAMFILES%\*""#));
        assert!(xml.contains(r#"UserOrGroupSid="S-1-5-32-544""#));
        assert!(xml.contains(r#"UserOrGroupSid="S-1-5-21-1-2-3-1001""#));
        assert!(!xml.contains("S-1-5-21-1-2-3-1002"), "eingeschränktes Konto darf keine Vollzugriffsregel haben");
        assert!(xml.contains(r"%WINDIR%\Temp\*"));
        assert!(xml.contains("mshta.exe"));
        assert!(xml.contains(r#"Data="0xABCDEF01""#));
        assert!(xml.contains("Tool &amp; Co &lt;x&gt;"));
        assert!(xml.contains("Exception: Microsoft (all products)"));
    }

    #[test]
    fn enforce_and_msi() {
        let xml = build_collection(Collection::Msi, &cfg(), &[], Mode::Enforce);
        assert!(xml.contains("EnforcementMode=\"Enabled\""));
        assert!(xml.contains(r"%WINDIR%\Installer\*"));
        assert!(!xml.contains("%PROGRAMFILES%"));
        assert!(xml.contains("Microsoft (all installers)"));
        assert!(!xml.contains("ZOOM"), "Exe-Ausnahmen gehören nicht in Msi");
        assert!(!xml.contains("<Exceptions>"));
    }

    #[test]
    fn appx_allows_signed_packages() {
        let xml = build_collection(Collection::Appx, &cfg(), &[], Mode::Enforce);
        assert!(xml.contains(r#"PublisherName="*" ProductName="*" BinaryName="*""#));
    }

    #[test]
    fn lolbins_toggle() {
        let mut c = cfg();
        c.block_lolbins = false;
        let xml = build_collection(Collection::Exe, &c, &[], Mode::Audit);
        assert!(!xml.contains("mshta.exe"));
        let script = build_collection(Collection::Script, &cfg(), &[], Mode::Audit);
        assert!(!script.contains("mshta.exe"));
        assert!(script.contains(r"%WINDIR%\Temp\*"));
    }

    #[test]
    fn microsoft_rule_keeps_lolbins_blocked() {
        let rule_of = |c: &Config| {
            let xml = build_collection(Collection::Exe, c, &[], Mode::Enforce);
            let start = xml.find("Exception: Microsoft (all products)").unwrap();
            let end = start + xml[start..].find("</FilePublisherRule>").unwrap();
            xml[start..end].to_string()
        };
        let rule = rule_of(&cfg());
        for n in ["MSHTA.EXE", "MSHTA.EXE.MUI", "WSCRIPT.EXE", "MSBUILD.EXE", "REGSVCS.EXE"] {
            assert!(rule.contains(&format!("BinaryName=\"{}\"", n)), "{} fehlt", n);
        }
        assert!(rule.contains(r#"<FilePathCondition Path="%SYSTEM32%\mshta.exe" />"#));
        let mut off = cfg();
        off.block_lolbins = false;
        assert!(!rule_of(&off).contains("<Exceptions>"));

        assert!(is_microsoft_lolbin(PUBLISHER_MICROSOFT, "mshta.exe.mui"));
        assert!(!is_microsoft_lolbin(PUBLISHER_MICROSOFT, "ONEDRIVE.EXE"));
        assert!(!is_microsoft_lolbin("O=ANDERE", "MSHTA.EXE"));
    }

    #[test]
    fn ids_are_unique_within_collection() {
        for col in Collection::ALL {
            let xml = build_collection(col, &cfg(), &["S-1-5-21-9".into(), "S-1-5-21-8".into()], Mode::Audit);
            let ids: Vec<&str> = xml.split("Id=\"").skip(1).map(|s| &s[..36]).collect();
            let mut sorted = ids.clone();
            sorted.sort();
            sorted.dedup();
            assert_eq!(ids.len(), sorted.len(), "doppelte IDs in {:?}", col);
        }
    }

    #[test]
    fn config_roundtrip_and_dedupe() {
        let mut c = cfg();
        c.applied = Some(Mode::Enforce);
        c.auto_apply = false;
        c.add_exception(AllowRule {
            label: "Pfad".into(),
            collection: Collection::Script,
            kind: ExceptionKind::Path { path: r"D:\Tools\*".into() },
        });
        let parsed = Config::parse(&c.serialize());
        assert_eq!(parsed, c);
        let mut p2 = parsed.clone();
        assert!(!p2.add_exception(c.exceptions[0].clone()));
    }

    #[test]
    fn preset_labels_follow_language() {
        let cfg = Config::parse(&format!("rule\texe\tpublisher\tMicrosoft (alle Produkte)\t{}\t*\n", PUBLISHER_MICROSOFT));
        assert_eq!(cfg.exceptions[0].label, "Microsoft (all products)");
    }

    #[test]
    fn rule_set_roundtrip_without_accounts() {
        let mut c = cfg();
        c.block_lolbins = false;
        c.applied = Some(Mode::Enforce);
        c.exceptions.retain(|r| !matches!(r.kind, ExceptionKind::Hash { .. }));
        c.add_exception(AllowRule {
            label: "Drucker".into(),
            collection: Collection::Exe,
            kind: ExceptionKind::Hash { hash: "AB".repeat(32), file_name: "drucker.exe".into(), file_len: 7 },
        });
        c.add_exception(AllowRule {
            label: "Pfad".into(),
            collection: Collection::Script,
            kind: ExceptionKind::Path { path: r"D:\Tools\*".into() },
        });
        let rules = RuleSet::from_config(&c);
        let text = rules.serialize();
        assert!(!text.contains("S-1-5-21"), "Konten gelten nur auf einem PC");
        assert!(!text.contains("enforce"));
        assert_eq!(RuleSet::parse(&text).unwrap(), rules);
        // Mit dem Windows-Editor gespeichert
        assert_eq!(RuleSet::parse(&format!("\u{feff}{}", text.replace('\n', "\r\n"))).unwrap(), rules);
    }

    #[test]
    fn rule_set_rejects_bad_files() {
        let parse = |line: &str| RuleSet::parse(&format!("SelbstSchutz-rules\t1\n{}\n", line));
        assert!(parse("lolbins\t1").is_ok());
        assert!(RuleSet::parse("").is_err());
        assert!(RuleSet::parse("Hallo").is_err());
        assert!(RuleSet::parse("SelbstSchutz-rules\t2\n").is_err());
        for bad in [
            "quatsch",
            "lolbins\tja",
            "rule\texe\tpublisher\tX",
            "rule\texe\tpublisher\tX\t*\t*",
            "rule\texe\thash\tX\tABCD\tx.exe\t1",
            "rule\texe\tpath\tX\t*",
            "rule\texe\tpath\tX\tC:\\Users\\Kind\\*",
            "rule\texe\tpath\tX\t",
        ] {
            assert!(parse(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn publisher_short_name() {
        assert_eq!(
            short_publisher("O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US"),
            "ZOOM VIDEO COMMUNICATIONS, INC."
        );
        assert_eq!(short_publisher(PUBLISHER_MICROSOFT), "MICROSOFT CORPORATION");
        assert_eq!(short_publisher("CN=Foo"), "CN=Foo");
    }

    #[test]
    fn guid_format() {
        let g = guid_from("x");
        assert_eq!(g.len(), 36);
        assert_eq!(g, guid_from("x"));
        assert_ne!(g, guid_from("y"));
    }
}
