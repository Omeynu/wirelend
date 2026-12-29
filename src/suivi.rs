//! Ce qui se passe pendant un partage : pannes, passage en secours, nouveaux appareils.
use crate::Phase;
use crate::etat::{Client, texte_mac};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub enum Avis {
    Coupure,
    Retour,
    Appareil(String),
    Secours(String),
    Seuil(u32),
    /// Un appareil associé attend une réponse.
    Demande(String),
}

/// Une coupure plus courte n'est ni annoncée ni compensée.
const PANNE: Duration = Duration::from_secs(10);
/// La connexion principale doit tenir ce temps avant qu'on y revienne.
const STABLE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub struct Suivi {
    panne: Option<Instant>,
    annoncee: bool,
    connus: Option<BTreeSet<String>>,
    principale_revenue: Option<Instant>,
}

impl Suivi {
    /// Avis à donner. Hors partage, tout est oublié.
    pub fn relever(&mut self, partage: bool, phase: Phase, clients: &[Client], t: Instant) -> Vec<Avis> {
        if !partage {
            *self = Self::default();
            return vec![];
        }
        let mut avis = vec![];
        if phase == Phase::Broken {
            self.panne.get_or_insert(t);
            if self.en_panne(t) && !self.annoncee {
                self.annoncee = true;
                avis.push(Avis::Coupure);
            }
        } else {
            self.panne = None;
            if self.annoncee && phase != Phase::Unplugged {
                self.annoncee = false;
                avis.push(Avis::Retour);
            }
        }
        // Premier relevé : les appareils déjà là ne sont pas des nouveautés.
        let premier = self.connus.is_none();
        let connus = self.connus.get_or_insert_default();
        for c in clients {
            if connus.insert(texte_mac(&c.mac)) && !premier {
                avis.push(Avis::Appareil(c.nom.clone().or(c.ip.map(|i| i.to_string())).unwrap_or_default()));
            }
        }
        avis
    }

    pub fn en_panne(&self, t: Instant) -> bool {
        self.panne.is_some_and(|p| t - p >= PANNE)
    }

    /// Vrai quand la connexion principale est revenue depuis assez longtemps.
    pub fn retour_possible(&mut self, principale_ok: bool, t: Instant) -> bool {
        if !principale_ok {
            self.principale_revenue = None;
            return false;
        }
        t - *self.principale_revenue.get_or_insert(t) >= STABLE
    }

    /// Après un changement de source, la panne précédente est close.
    pub fn source_changee(&mut self) {
        (self.panne, self.annoncee, self.principale_revenue) = (None, false, None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coupures() {
        let (mut s, t) = (Suivi::default(), Instant::now());
        let a = |n| t + Duration::from_secs(n);
        assert!(s.relever(true, Phase::Sharing, &[], t).is_empty());
        assert!(s.relever(true, Phase::Broken, &[], a(1)).is_empty());
        // Microcoupure.
        assert!(s.relever(true, Phase::Sharing, &[], a(5)).is_empty());
        assert!(s.relever(true, Phase::Broken, &[], a(20)).is_empty());
        assert_eq!(s.relever(true, Phase::Broken, &[], a(31)), [Avis::Coupure]);
        assert!(s.relever(true, Phase::Broken, &[], a(40)).is_empty() && s.en_panne(a(40)));
        assert_eq!(s.relever(true, Phase::Sharing, &[], a(50)), [Avis::Retour]);
    }

    #[test]
    fn appareils() {
        let (mut s, t) = (Suivi::default(), Instant::now());
        let c = |n: &str, m| Client { nom: Some(n.into()), mac: vec![m], ..Default::default() };
        assert!(s.relever(true, Phase::Sharing, &[c("a", 1)], t).is_empty());
        assert_eq!(s.relever(true, Phase::Sharing, &[c("a", 1), c("b", 2)], t), [Avis::Appareil("b".into())]);
        assert!(s.relever(true, Phase::Sharing, &[c("a", 1)], t).is_empty());
        assert!(s.relever(true, Phase::Sharing, &[c("a", 1), c("b", 2)], t).is_empty());
    }

    #[test]
    fn retour_sur_la_principale() {
        let (mut s, t) = (Suivi::default(), Instant::now());
        assert!(!s.retour_possible(true, t));
        assert!(!s.retour_possible(false, t + Duration::from_secs(30)));
        assert!(!s.retour_possible(true, t + Duration::from_secs(40)));
        assert!(s.retour_possible(true, t + Duration::from_secs(100)));
    }
}
