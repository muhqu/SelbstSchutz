//! Oberflächensprache: Deutsch oder Englisch.
//!
//! Beide Fassungen stehen direkt an der Verwendungsstelle nebeneinander:
//! `t!(de: "Konto", en: "Account")` für feste Texte, `tf!(...)` wie `format!`.
//! Fehlt eine Fassung, übersetzt der Compiler das Programm nicht. Für eine
//! weitere Sprache `Lang` und die beiden Makros erweitern; der Compiler zeigt
//! dann jede Stelle, an der noch eine Übersetzung fehlt.

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Lang {
    En = 0,
    De = 1,
}

/// Bis `init` gilt Englisch. So hängen auch die Tests nicht von der Windows-Sprache ab.
static CURRENT: AtomicU8 = AtomicU8::new(Lang::En as u8);

impl Lang {
    /// Aus einer Windows-LANGID. Die unteren 10 Bit sind die Hauptsprache, 0x07 ist
    /// Deutsch (auch Österreich, Schweiz usw.). Alles andere bekommt Englisch.
    fn from_langid(id: u16) -> Lang {
        if id & 0x3FF == 0x07 {
            Lang::De
        } else {
            Lang::En
        }
    }

    /// Wertet `--lang de` bzw. `--lang en` aus.
    fn from_args(args: impl Iterator<Item = String>) -> Option<Lang> {
        let value = args.skip_while(|a| a != "--lang").nth(1)?;
        match value.to_ascii_lowercase().as_str() {
            "de" => Some(Lang::De),
            "en" => Some(Lang::En),
            _ => None,
        }
    }
}

pub fn current() -> Lang {
    if CURRENT.load(Ordering::Relaxed) == Lang::De as u8 {
        Lang::De
    } else {
        Lang::En
    }
}

/// Legt die Sprache fest: Startparameter `--lang`, sonst die Anzeigesprache von Windows.
pub fn init() {
    // Verlustbehaftet umwandeln: `args()` würde bei ungültigem Unicode abstürzen.
    let args = std::env::args_os().map(|a| a.to_string_lossy().into_owned());
    let lang = Lang::from_args(args).unwrap_or_else(system_lang);
    CURRENT.store(lang as u8, Ordering::Relaxed);
}

#[cfg(windows)]
fn system_lang() -> Lang {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetUserDefaultUILanguage() -> u16;
    }
    Lang::from_langid(unsafe { GetUserDefaultUILanguage() })
}

#[cfg(not(windows))]
fn system_lang() -> Lang {
    Lang::En
}

/// Fester Text in der aktuellen Sprache (`&'static str`).
#[macro_export]
macro_rules! t {
    (de: $de:literal, en: $en:literal $(,)?) => {
        match $crate::i18n::current() {
            $crate::i18n::Lang::De => $de,
            $crate::i18n::Lang::En => $en,
        }
    };
}

/// Wie `format!`, mit einer Vorlage je Sprache.
#[macro_export]
macro_rules! tf {
    (de: $de:literal, en: $en:literal $(, $arg:expr)* $(,)?) => {
        match $crate::i18n::current() {
            $crate::i18n::Lang::De => format!($de $(, $arg)*),
            $crate::i18n::Lang::En => format!($en $(, $arg)*),
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn langid() {
        assert_eq!(Lang::from_langid(0x0407), Lang::De); // Deutschland
        assert_eq!(Lang::from_langid(0x0C07), Lang::De); // Österreich
        assert_eq!(Lang::from_langid(0x0409), Lang::En);
        assert_eq!(Lang::from_langid(0x040C), Lang::En); // Französisch -> Englisch
    }

    #[test]
    fn args() {
        let parse = |s: &str| Lang::from_args(s.split(' ').map(String::from));
        assert_eq!(parse("x.exe --lang de"), Some(Lang::De));
        assert_eq!(parse("x.exe --lang EN"), Some(Lang::En));
        assert_eq!(parse("x.exe --lang fr"), None);
        assert_eq!(parse("x.exe --lang"), None);
        assert_eq!(parse("x.exe"), None);
    }

    #[test]
    fn macros() {
        assert_eq!(t!(de: "Konto", en: "Account"), "Account");
        assert_eq!(tf!(de: "{} Konten", en: "{} accounts", 2), "2 accounts");
    }
}
