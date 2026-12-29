//! Ce PC utilise le partage d'un autre : mesures et dialogue, chacun dans son fil.
use crate::windows as systeme;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use wirelend::diagnostic::{Avis, INTERNET, Mesures, Verdict, sonder_dns, sonder_tcp};
use wirelend::dialogue::Dialogue;
use wirelend::etat::PASSERELLE;
use wirelend::lien::{Appareil, PORT};

const PAUSE: Duration = Duration::from_secs(5);
const DELAI: Duration = Duration::from_secs(2);

#[derive(Clone, Default)]
pub struct Releve {
    pub mesures: Mesures,
    pub verdict: Verdict,
    pub hote: String,
}

pub struct Client {
    /// Une nouvelle mesure repart de zéro si la carte ou le DNS change.
    pub cle: (String, Option<Ipv4Addr>),
    releve: Arc<Mutex<Releve>>,
    pub dialogue: Dialogue,
}

impl Client {
    pub fn nouveau(cle: (String, Option<Ipv4Addr>), hote: Option<Appareil>) -> Self {
        let releve = Arc::new(Mutex::new(Releve::default()));
        let (faible, dns) = (Arc::downgrade(&releve), SocketAddr::from((cle.1.unwrap_or(PASSERELLE), 53)));
        std::thread::spawn(move || {
            let (mut avis, mut nom) = (Avis::default(), String::new());
            // S'arrête quand le client est oublié.
            while let Some(partage) = faible.upgrade() {
                let (lien, ping) = systeme::joindre(PASSERELLE);
                let (dns, dns_ms) = sonder_dns(dns, DELAI);
                let mesures = Mesures { lien, ping, dns, dns_ms, internet: sonder_tcp(&INTERNET, DELAI) };
                if nom.is_empty() {
                    nom = systeme::nom_de(PASSERELLE).unwrap_or_default();
                }
                *partage.lock().unwrap_or_else(|e| e.into_inner()) = Releve { mesures, verdict: avis.noter(mesures.verdict()), hote: nom.clone() };
                drop(partage);
                // Tout va bien : deux fois moins de mesures.
                std::thread::sleep(if avis.verdict == Verdict::Ok { PAUSE * 2 } else { PAUSE });
            }
        });
        Self { cle, releve, dialogue: Dialogue::nouveau((PASSERELLE, PORT).into(), hote, systeme::mon_nom(), PAUSE) }
    }
    pub fn releve(&self) -> Releve {
        self.releve.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}
