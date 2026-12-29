//! Côté client : fil qui parle à l'hôte associé, pour ne jamais bloquer la fenêtre.
use crate::lien::{Appareil, Decision, Echec, Quoi, Reponse, Requete, Vue, associer, demander};
use std::net::SocketAddr;
use std::sync::mpsc::{RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub enum Action {
    Associer(String),
    Dissocier,
    Demander(Quoi),
    Annuler,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Suite {
    #[default]
    Aucune,
    Attente,
    Acceptee,
    Refusee,
    Echec,
    /// L'hôte traite déjà une demande, ou vient d'y répondre.
    Occupe,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Etat {
    pub hote: Option<Appareil>,
    /// Absente quand l'hôte ne répond pas.
    pub vue: Option<Vue>,
    pub demande: Option<Quoi>,
    pub suite: Suite,
    pub association: Option<Echec>,
    pub en_cours: bool,
    numero: u32,
}

pub struct Dialogue {
    pub adresse: SocketAddr,
    etat: Arc<Mutex<Etat>>,
    actions: Sender<Action>,
}

impl Dialogue {
    /// S'arrête quand il est oublié.
    pub fn nouveau(adresse: SocketAddr, hote: Option<Appareil>, mon_nom: String, pause: Duration) -> Self {
        let etat = Arc::new(Mutex::new(Etat { hote, ..Default::default() }));
        let (actions, rx) = channel();
        let partage = etat.clone();
        std::thread::spawn(move || {
            loop {
                // Travaille sur une copie : la fenêtre lit l'état pendant les échanges.
                let mut e = lire(&partage);
                relever(adresse, &mut e);
                poser(&partage, e.clone());
                match rx.recv_timeout(pause) {
                    Ok(a) => {
                        e.en_cours = true;
                        poser(&partage, e.clone());
                        agir(adresse, &mon_nom, &mut e, a);
                        e.en_cours = false;
                        poser(&partage, e);
                    }
                    Err(RecvTimeoutError::Timeout) => {}
                    Err(RecvTimeoutError::Disconnected) => return,
                }
            }
        });
        Self { adresse, etat, actions }
    }
    pub fn etat(&self) -> Etat {
        lire(&self.etat)
    }
    pub fn agir(&self, a: Action) {
        let _ = self.actions.send(a);
    }
}

fn lire(e: &Mutex<Etat>) -> Etat {
    e.lock().unwrap_or_else(|e| e.into_inner()).clone()
}
fn poser(p: &Mutex<Etat>, e: Etat) {
    *p.lock().unwrap_or_else(|e| e.into_inner()) = e;
}

fn relever(adresse: SocketAddr, e: &mut Etat) {
    let Some(h) = &e.hote else { return };
    e.vue = match demander(adresse, h, &Requete::Voir) {
        Ok(Reponse::Vue(v)) => Some(v),
        _ => None,
    };
    if e.suite == Suite::Attente
        && let Ok(Reponse::Demande(_, d)) = demander(adresse, h, &Requete::Suivre(e.numero))
    {
        e.suite = suite(d);
    }
}

fn suite(d: Decision) -> Suite {
    match d {
        Decision::Attente => Suite::Attente,
        Decision::Acceptee => Suite::Acceptee,
        Decision::Refusee => Suite::Refusee,
        Decision::Echec => Suite::Echec,
    }
}

fn agir(adresse: SocketAddr, mon_nom: &str, e: &mut Etat, a: Action) {
    match a {
        Action::Associer(code) => match associer(adresse, &code, mon_nom) {
            Ok(h) => *e = Etat { hote: Some(h), ..Default::default() },
            Err(x) => e.association = Some(x),
        },
        Action::Dissocier => {
            // Hôte absent : ce PC l'oublie quand même.
            if let Some(h) = &e.hote {
                let _ = demander(adresse, h, &Requete::Dissocier);
            }
            *e = Etat::default();
        }
        Action::Demander(q) => {
            let Some(h) = &e.hote else { return };
            (e.numero, e.suite) = match demander(adresse, h, &Requete::Demander(q.clone())) {
                Ok(Reponse::Demande(n, d)) => (n, suite(d)),
                Ok(Reponse::Occupe) => (0, Suite::Occupe),
                _ => (0, Suite::Echec),
            };
            e.demande = Some(q);
        }
        Action::Annuler => {
            if let Some(h) = &e.hote {
                let _ = demander(adresse, h, &Requete::Annuler(e.numero));
            }
            (e.suite, e.demande) = (Suite::Aucune, None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lien::{Hote, ecouter};
    use std::net::Ipv4Addr;

    #[test]
    fn du_code_a_la_reponse() {
        let h = Arc::new(Mutex::new(Hote::nouveau(Vue { nom: "H".into(), secours: Some("T".into()), ..Default::default() }, vec![])));
        let e = ecouter(Ipv4Addr::LOCALHOST, 0, h.clone()).unwrap();
        let code = h.lock().unwrap().proposer_code().unwrap();
        let d = Dialogue::nouveau(e.adresse, None, "C".into(), Duration::from_millis(20));
        let attendre = |quoi: &str, f: &dyn Fn(&Etat) -> bool| {
            for _ in 0..200 {
                if f(&d.etat()) {
                    return;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            panic!("{quoi} : {:?}", d.etat());
        };
        d.agir(Action::Associer("pas un code".into()));
        attendre("refus", &|e| e.association == Some(Echec::Refus));
        d.agir(Action::Associer(code));
        attendre("association", &|e| e.hote.is_some() && e.vue.is_some() && e.association.is_none());
        d.agir(Action::Demander(Quoi::Secours));
        attendre("attente", &|e| e.suite == Suite::Attente && !e.en_cours);
        let id = h.lock().unwrap().demande.as_ref().unwrap().id;
        h.lock().unwrap().decider(id, Decision::Acceptee);
        attendre("accord", &|e| e.suite == Suite::Acceptee);
        d.agir(Action::Dissocier);
        attendre("oubli", &|e| e.hote.is_none() && e.vue.is_none());
        assert!(h.lock().unwrap().appareils.is_empty());
    }
}
