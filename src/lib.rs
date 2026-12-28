//! Interface et logique indépendantes de Windows ; les appels système sont dans le binaire (`windows.rs`).
slint::include_modules!();
pub mod etat;
pub mod memoire;
pub mod suivi;
pub mod vue;
