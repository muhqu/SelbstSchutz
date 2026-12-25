//! Auswertung der AppLocker-Ereignisprotokolle.
//!
//! system.rs liest die Ereignisse per PowerShell (Get-WinEvent) und liefert
//! pro Ereignis eine Zeile: `EVT<TAB>lokale Zeit<TAB>Ereignis-XML`.
//! Hier wird das ohne XML-Bibliothek geparst (die Struktur ist fest).
//!
//! Relevante Ereignis-IDs:
//! * 8003 – EXE/DLL wäre blockiert worden (Audit)
//! * 8004 – EXE/DLL wurde blockiert
//! * 8006 – MSI/Skript wäre blockiert worden (Audit)
//! * 8007 – MSI/Skript wurde blockiert

use crate::policy::{is_microsoft_lolbin, normalize_hash, AllowRule, Collection, ExceptionKind};

#[allow(dead_code)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fqbn {
    pub publisher: String,
    pub product: String,
    pub binary: String,
    pub version: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEvent {
    pub time: String,
    pub enforced: bool,
    pub collection: Collection,
    pub user_sid: String,
    pub path: String,
    pub hash: String,
    pub fqbn: Option<Fqbn>,
}

/// Mehrere Ereignisse derselben Datei zusammengefasst.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EventGroup {
    pub last_time: String,
    pub count: u32,
    pub enforced: bool,
    pub collection: Collection,
    pub user_sid: String,
    pub path: String,
    pub hash: String,
    pub fqbn: Option<Fqbn>,
}

impl EventGroup {
    pub fn file_name(&self) -> String {
        self.path.rsplit(['\\', '/']).next().unwrap_or(&self.path).to_string()
    }

    /// Ist diese Datei durch eine vorhandene Ausnahme bereits erlaubt?
    pub fn is_covered_by(&self, rule: &AllowRule) -> bool {
        if rule.collection != self.collection {
            return false;
        }
        match &rule.kind {
            ExceptionKind::Hash { hash, .. } => !self.hash.is_empty() && normalize_hash(hash) == normalize_hash(&self.hash),
            ExceptionKind::Publisher { publisher, product } => match &self.fqbn {
                Some(f) => {
                    f.publisher.eq_ignore_ascii_case(publisher)
                        && (product == "*" || f.product.eq_ignore_ascii_case(product))
                        && !is_microsoft_lolbin(&f.publisher, &f.binary)
                }
                None => false,
            },
            ExceptionKind::Path { path } => wildcard_match(&path.to_uppercase(), &self.path.to_uppercase()),
        }
    }
}

/// Parst die Ausgabe von system::read_events.
pub fn parse_lines(output: &str) -> Vec<BlockEvent> {
    output
        .lines()
        .filter_map(|line| {
            let line = line.trim_end_matches('\r');
            let rest = line.strip_prefix("EVT\t")?;
            let mut it = rest.splitn(2, '\t');
            let time = it.next()?.to_string();
            let xml = it.next()?;
            parse_event_xml(&time, xml)
        })
        .collect()
}

pub fn parse_event_xml(time: &str, xml: &str) -> Option<BlockEvent> {
    let id: u32 = tag_text(xml, "EventID")?.trim().parse().ok()?;
    let enforced = match id {
        8003 | 8006 => false,
        8004 | 8007 => true,
        _ => return None,
    };
    let policy = tag_text(xml, "PolicyName").unwrap_or_default().to_uppercase();
    let collection = match policy.as_str() {
        "EXE" => Collection::Exe,
        "MSI" => Collection::Msi,
        "SCRIPT" => Collection::Script,
        _ => return None, // DLL wird nicht erzwungen
    };
    let user_sid = tag_text(xml, "TargetUser").unwrap_or_default();
    let path = match tag_text(xml, "FullFilePath").filter(|p| !p.is_empty() && p != "-") {
        Some(p) => p,
        None => expand_path(&tag_text(xml, "FilePath").unwrap_or_default()),
    };
    let hash = tag_text(xml, "FileHash").map(|h| normalize_hash(&h)).unwrap_or_default();
    let fqbn = tag_text(xml, "Fqbn").and_then(|f| parse_fqbn(&f));
    Some(BlockEvent { time: time.to_string(), enforced, collection, user_sid, path, hash, fqbn })
}

/// "O=FIRMA, L=ORT, C=DE\PRODUKT\DATEI.EXE\1.2.3.4" -> Fqbn. "-" = nicht signiert.
pub fn parse_fqbn(s: &str) -> Option<Fqbn> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        return None;
    }
    let mut parts = s.rsplitn(4, '\\');
    let version = parts.next()?.to_string();
    let binary = parts.next()?.to_string();
    let product = parts.next()?.to_string();
    let publisher = parts.next()?.to_string();
    if publisher.is_empty() {
        return None;
    }
    Some(Fqbn { publisher, product, binary, version })
}

/// Ersetzt die AppLocker-Variablen (%OSDRIVE% usw.) durch echte Pfade.
pub fn expand_path(p: &str) -> String {
    let env = |k: &str, d: &str| std::env::var(k).unwrap_or_else(|_| d.to_string());
    let sysdrive = env("SystemDrive", "C:");
    let windir = env("windir", r"C:\Windows");
    let progfiles = env("ProgramFiles", r"C:\Program Files");
    expand_path_with(p, &sysdrive, &windir, &progfiles)
}

pub fn expand_path_with(p: &str, sysdrive: &str, windir: &str, progfiles: &str) -> String {
    let upper = p.to_uppercase();
    let repl: [(&str, String); 4] = [
        ("%OSDRIVE%", sysdrive.to_string()),
        ("%SYSTEM32%", format!(r"{}\System32", windir)),
        ("%WINDIR%", windir.to_string()),
        ("%PROGRAMFILES%", progfiles.to_string()),
    ];
    for (var, value) in repl.iter() {
        if upper.starts_with(var) {
            return format!("{}{}", value, &p[var.len()..]);
        }
    }
    p.to_string()
}

/// Fasst Ereignisse pro (Sammlung, Pfad, Hash) zusammen, neueste zuerst.
pub fn group(events: Vec<BlockEvent>) -> Vec<EventGroup> {
    let mut groups: Vec<EventGroup> = Vec::new();
    for e in events {
        let key_path = e.path.to_uppercase();
        if let Some(g) = groups
            .iter_mut()
            .find(|g| g.collection == e.collection && g.path.to_uppercase() == key_path && g.hash == e.hash && g.user_sid == e.user_sid)
        {
            g.count += 1;
            g.enforced |= e.enforced;
            if e.time > g.last_time {
                g.last_time = e.time.clone();
            }
            if g.fqbn.is_none() {
                g.fqbn = e.fqbn.clone();
            }
        } else {
            groups.push(EventGroup {
                last_time: e.time,
                count: 1,
                enforced: e.enforced,
                collection: e.collection,
                user_sid: e.user_sid,
                path: e.path,
                hash: e.hash,
                fqbn: e.fqbn,
            });
        }
    }
    groups.sort_by(|a, b| b.last_time.cmp(&a.last_time));
    groups
}

/// Einfacher Platzhalter-Vergleich: nur `*` (beliebig viele Zeichen).
fn wildcard_match(pattern: &str, text: &str) -> bool {
    let parts: Vec<&str> = pattern.split('*').collect();
    if parts.len() == 1 {
        return pattern == text;
    }
    let mut pos = 0usize;
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() {
            continue;
        }
        if i == 0 {
            if !text.starts_with(part) {
                return false;
            }
            pos = part.len();
        } else if i == parts.len() - 1 {
            return text.len() >= pos + part.len() && text[pos..].ends_with(part);
        } else {
            match text[pos..].find(part) {
                Some(idx) => pos += idx + part.len(),
                None => return false,
            }
        }
    }
    true
}

/// Liefert den Text des ersten Elements mit diesem (lokalen) Namen.
fn tag_text(xml: &str, name: &str) -> Option<String> {
    let open_plain = format!("<{}>", name);
    let open_attr = format!("<{} ", name);
    let (start, after_open) = if let Some(i) = xml.find(&open_plain) {
        (i, i + open_plain.len())
    } else if let Some(i) = xml.find(&open_attr) {
        let gt = xml[i..].find('>')? + i;
        if xml[..gt].ends_with('/') {
            return Some(String::new());
        }
        (i, gt + 1)
    } else {
        return None;
    };
    let _ = start;
    let close = format!("</{}>", name);
    let end = xml[after_open..].find(&close)? + after_open;
    Some(xml_unescape(xml[after_open..end].trim()))
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-AppLocker' Guid='{cbda4dbf-8d5d-4f69-9578-be14aa540d22}'/><EventID>8004</EventID><Version>0</Version><Level>2</Level><TimeCreated SystemTime='2026-12-19T17:50:12.1234567Z'/><Security UserID='S-1-5-21-111-222-333-1002'/></System><UserData><RuleAndFileData xmlns='http://schemas.microsoft.com/schemas/event/Microsoft.Windows/1.0.0.0'><PolicyNameLength>3</PolicyNameLength><PolicyName>EXE</PolicyName><RuleId>{00000000-0000-0000-0000-000000000000}</RuleId><RuleNameLength>1</RuleNameLength><RuleName>-</RuleName><RuleSddlLength>1</RuleSddlLength><RuleSddl>-</RuleSddl><TargetUser>S-1-5-21-111-222-333-1002</TargetUser><TargetProcessId>4242</TargetProcessId><FilePathLength>40</FilePathLength><FilePath>%OSDRIVE%\USERS\JÜRGEN\DOWNLOADS\ZOOMINSTALLER.EXE</FilePath><FileHashLength>32</FileHashLength><FileHash>A1B2C3D4E5F60718293A4B5C6D7E8F90A1B2C3D4E5F60718293A4B5C6D7E8F90</FileHash><FqbnLength>90</FqbnLength><Fqbn>O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US\ZOOM\ZOOMINSTALLER.EXE\6.3.0.1234</Fqbn><TargetLogonId>0x1234</TargetLogonId></RuleAndFileData></UserData></Event>"#;

    #[test]
    fn parses_blocked_exe() {
        let line = format!("EVT\t2026-12-19 18:50:12\t{}\r\nGARBAGE\n", SAMPLE);
        let ev = parse_lines(&line);
        assert_eq!(ev.len(), 1);
        let e = &ev[0];
        assert!(e.enforced);
        assert_eq!(e.collection, Collection::Exe);
        assert_eq!(e.user_sid, "S-1-5-21-111-222-333-1002");
        assert!(e.path.ends_with(r"\USERS\JÜRGEN\DOWNLOADS\ZOOMINSTALLER.EXE"), "{}", e.path);
        let f = e.fqbn.as_ref().unwrap();
        assert_eq!(f.publisher, "O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US");
        assert_eq!(f.product, "ZOOM");
        assert_eq!(f.binary, "ZOOMINSTALLER.EXE");
        assert_eq!(f.version, "6.3.0.1234");
    }

    #[test]
    fn audit_script_unsigned() {
        let xml = SAMPLE
            .replace("<EventID>8004</EventID>", "<EventID>8006</EventID>")
            .replace("<PolicyName>EXE</PolicyName>", "<PolicyName>SCRIPT</PolicyName>")
            .replace(
                "O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US\\ZOOM\\ZOOMINSTALLER.EXE\\6.3.0.1234",
                "-",
            );
        let e = parse_event_xml("t", &xml).unwrap();
        assert!(!e.enforced);
        assert_eq!(e.collection, Collection::Script);
        assert!(e.fqbn.is_none());
    }

    #[test]
    fn ignores_allowed_and_dll() {
        assert!(parse_event_xml("t", &SAMPLE.replace(">8004<", ">8002<")).is_none());
        assert!(parse_event_xml("t", &SAMPLE.replace(">EXE<", ">DLL<")).is_none());
    }

    #[test]
    fn full_file_path_preferred() {
        let xml = SAMPLE.replace("<TargetLogonId>", r"<FullFilePath>C:\Users\Jürgen\Downloads\ZoomInstaller.exe</FullFilePath><TargetLogonId>");
        let e = parse_event_xml("t", &xml).unwrap();
        assert_eq!(e.path, r"C:\Users\Jürgen\Downloads\ZoomInstaller.exe");
    }

    #[test]
    fn grouping_and_coverage() {
        let e = parse_event_xml("2026-12-19 10:00:00", SAMPLE).unwrap();
        let mut e2 = e.clone();
        e2.time = "2026-12-19 11:00:00".into();
        let groups = group(vec![e, e2]);
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0].count, 2);
        assert_eq!(groups[0].last_time, "2026-12-19 11:00:00");
        assert_eq!(groups[0].file_name(), "ZOOMINSTALLER.EXE");

        let zoom = AllowRule {
            label: "Zoom".into(),
            collection: Collection::Exe,
            kind: ExceptionKind::Publisher {
                publisher: "O=ZOOM VIDEO COMMUNICATIONS, INC., L=SAN JOSE, S=CALIFORNIA, C=US".into(),
                product: "*".into(),
            },
        };
        assert!(groups[0].is_covered_by(&zoom));
        let microsoft = crate::policy::presets().into_iter().find(|r| r.label == "Microsoft (all products)").unwrap();
        assert!(!groups[0].is_covered_by(&microsoft));
        let mut ms = groups[0].clone();
        ms.fqbn = parse_fqbn(&format!(r"{}\MICROSOFT OFFICE\SETUP.EXE\16.0.0.0", crate::policy::PUBLISHER_MICROSOFT));
        assert!(ms.is_covered_by(&microsoft));
        ms.fqbn = parse_fqbn(&format!(r"{}\INTERNET EXPLORER\MSHTA.EXE\11.0.0.0", crate::policy::PUBLISHER_MICROSOFT));
        assert!(!ms.is_covered_by(&microsoft), "gesperrte Bordmittel müssen im Audit sichtbar bleiben");
        let by_hash = AllowRule {
            label: "x".into(),
            collection: Collection::Exe,
            kind: ExceptionKind::Hash { hash: format!("0x{}", groups[0].hash.to_lowercase()), file_name: "x".into(), file_len: 0 },
        };
        assert!(groups[0].is_covered_by(&by_hash));
        let by_path = AllowRule {
            label: "x".into(),
            collection: Collection::Exe,
            kind: ExceptionKind::Path { path: r"*\DOWNLOADS\*".into() },
        };
        assert!(groups[0].is_covered_by(&by_path));
    }

    #[test]
    fn path_expansion() {
        assert_eq!(expand_path_with(r"%OSDRIVE%\X\a.exe", "C:", r"C:\Windows", r"C:\Program Files"), r"C:\X\a.exe");
        assert_eq!(expand_path_with(r"%SYSTEM32%\a.exe", "C:", r"C:\Windows", r"C:\PF"), r"C:\Windows\System32\a.exe");
        assert_eq!(expand_path_with(r"%PROGRAMFILES%\a.exe", "C:", r"C:\W", r"C:\PF"), r"C:\PF\a.exe");
        assert_eq!(expand_path_with(r"%REMOVABLE%\a.exe", "C:", r"C:\W", r"C:\PF"), r"%REMOVABLE%\a.exe");
    }

    #[test]
    fn wildcard() {
        assert!(wildcard_match(r"C:\A\*", r"C:\A\B\C.EXE"));
        assert!(!wildcard_match(r"C:\A\*", r"C:\B\C.EXE"));
        assert!(wildcard_match("*", "anything"));
        assert!(wildcard_match(r"*\X\*.EXE", r"C:\X\Y.EXE"));
        assert!(wildcard_match("ABC", "ABC"));
    }
}
