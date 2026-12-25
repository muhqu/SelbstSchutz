//! Kernlogik von SelbstSchutz als Bibliothek.
//!
//! Getrennt von der Oberfläche (main.rs), damit `cargo test` ohne das
//! Admin-Manifest läuft: Das Manifest wird nur in die Programm-Exe
//! eingebettet, eine Test-Exe mit "requireAdministrator" würde Windows
//! sonst nicht ohne Rechteerhöhung starten (Fehler 740).

pub mod events;
pub mod i18n;
pub mod policy;
pub mod system;
