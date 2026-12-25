//! Bettet ein Manifest ein, das Administratorrechte verlangt.
//! In einem Standardkonto fragt Windows dann nach deinem Admin-Passwort.
//! Dazu kommen die Versionsinfos (Produktname, Version), die Windows in den
//! Dateieigenschaften anzeigt und SignPath vor dem Signieren prüft.
use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("SelbstSchutz").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("Manifest konnte nicht eingebettet werden");

        // Produkt- und Dateiversion übernimmt winresource aus Cargo.toml.
        winresource::WindowsResource::new()
            .set_language(0x0409) // Englisch; die Texte sind sprachneutral
            .set("ProductName", "SelbstSchutz")
            .set("FileDescription", "SelbstSchutz") // Programmname im UAC-Dialog
            .set("CompanyName", "Mathias Leppich")
            .set("LegalCopyright", "Copyright (c) 2026 Mathias Leppich, MIT License")
            .set("OriginalFilename", "selbstschutz.exe")
            .set("InternalName", "selbstschutz")
            .compile()
            .expect("Versionsinfos konnten nicht eingebettet werden");
    }
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=Cargo.toml");
}
