//! Bettet ein Manifest ein, das Administratorrechte verlangt.
//! In einem Standardkonto fragt Windows dann nach deinem Admin-Passwort.
use embed_manifest::manifest::ExecutionLevel;
use embed_manifest::{embed_manifest, new_manifest};

fn main() {
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        embed_manifest(new_manifest("SelbstSchutz").requested_execution_level(ExecutionLevel::RequireAdministrator))
            .expect("Manifest konnte nicht eingebettet werden");
    }
    println!("cargo:rerun-if-changed=build.rs");
}
