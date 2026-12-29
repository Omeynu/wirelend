//! Interface et logique indépendantes de Windows ; les appels système sont dans le binaire (`windows.rs`).
slint::include_modules!();
pub mod diagnostic;
pub mod dialogue;
pub mod etat;
pub mod lien;
pub mod memoire;
pub mod suivi;
pub mod vue;
