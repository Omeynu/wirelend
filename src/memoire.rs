//! Ce que l'appli retient : réglages et données consommées, en JSON dans son dossier.
use crate::lien::Appareil;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::collections::BTreeMap;
use std::io::{self, ErrorKind};
use std::net::Ipv4Addr;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Port {
    pub nom: String,
    pub numero: u16,
    pub udp: bool,
    /// Appareil visé : son adresse IP peut changer, pas celle-ci.
    pub mac: String,
    pub ip: Ipv4Addr,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Reglages {
    /// Carte de secours : identifiant et nom affiché quand elle est absente.
    pub secours: Option<(String, String)>,
    pub veille: bool,
    pub wifi_allume: bool,
    pub horloge: bool,
    pub notifications: bool,
    /// Alerte mensuelle, 0 : aucune.
    pub seuil_go: u32,
    pub noms: BTreeMap<String, String>,
    pub ports: Vec<Port>,
    /// Répondre aux appareils associés.
    pub repondre: bool,
    /// Partage en cours, ou qui l'était à la fermeture. Aucun après « Arrêter le partage ».
    pub dernier: Option<Dernier>,
}

/// Partage à reprendre quand l'appli se lance avec Windows.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Dernier {
    pub wifi: bool,
    pub source: String,
    pub sortie: String,
}

/// Clés des associations, dans leur propre fichier.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Associations {
    /// Appareils qui peuvent demander à ce PC.
    pub appareils: Vec<Appareil>,
    /// PC qui partage, vu de ce PC client.
    /// shortcut: un seul retenu, associer un autre PC le remplace ; une liste si quelqu'un alterne entre deux.
    pub hote: Option<Appareil>,
}

impl Default for Reglages {
    fn default() -> Self {
        Self { secours: None, veille: true, wifi_allume: true, horloge: true, notifications: true, seuil_go: 0, noms: BTreeMap::new(), ports: vec![], repondre: false, dernier: None }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Date {
    pub annee: u16,
    pub mois: u16,
    pub jour: u16,
}

impl Date {
    fn mois_cle(self) -> String {
        format!("{:04}-{:02}", self.annee, self.mois)
    }
    fn cle(self, jour: u16) -> String {
        format!("{}-{jour:02}", self.mois_cle())
    }
    pub fn jours_du_mois(self) -> u16 {
        match self.mois {
            4 | 6 | 9 | 11 => 30,
            2 if self.annee.is_multiple_of(4) && (!self.annee.is_multiple_of(100) || self.annee.is_multiple_of(400)) => 29,
            2 => 28,
            _ => 31,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Conso {
    jours: BTreeMap<String, u64>,
    /// Mois et seuil de la dernière alerte, pour n'en donner qu'une.
    alerte: Option<(String, u32)>,
}

impl Conso {
    pub fn ajouter(&mut self, d: Date, octets: u64) {
        *self.jours.entry(d.cle(d.jour)).or_default() += octets;
        while self.jours.len() > 400 {
            self.jours.pop_first();
        }
    }
    /// Octets de chaque jour du mois.
    pub fn mois(&self, d: Date) -> Vec<u64> {
        (1..=d.jours_du_mois()).map(|j| self.jours.get(&d.cle(j)).copied().unwrap_or(0)).collect()
    }
    /// Vrai une seule fois par mois et par seuil.
    pub fn seuil_franchi(&mut self, d: Date, seuil_go: u32) -> bool {
        let alerte = Some((d.mois_cle(), seuil_go));
        if seuil_go == 0 || self.alerte == alerte || self.mois(d).iter().sum::<u64>() < seuil_go as u64 * 1_000_000_000 {
            return false;
        }
        self.alerte = alerte;
        true
    }
}

/// Fichier absent : valeurs par défaut. Fichier illisible : mis de côté, jamais écrasé.
pub fn charger<T: DeserializeOwned + Default>(f: &Path) -> io::Result<T> {
    let texte = match std::fs::read_to_string(f) {
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
        r => r?,
    };
    serde_json::from_str(&texte).or_else(|_| {
        std::fs::rename(f, f.with_extension("abime.json"))?;
        Ok(T::default())
    })
}

/// Écrit à côté puis remplace : une coupure ne laisse pas un fichier à moitié écrit.
pub fn enregistrer<T: Serialize>(f: &Path, v: &T) -> io::Result<()> {
    if let Some(d) = f.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = f.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_string_pretty(v)?)?;
    std::fs::rename(tmp, f)
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: Date = Date { annee: 2026, mois: 12, jour: 28 };

    #[test]
    fn conso_et_seuil() {
        let mut c = Conso::default();
        c.ajouter(D, 600_000_000);
        c.ajouter(Date { jour: 1, ..D }, 300_000_000);
        c.ajouter(Date { mois: 11, ..D }, 5_000_000_000);
        assert_eq!((c.mois(D).len(), c.mois(D)[27], c.mois(D)[0]), (31, 600_000_000, 300_000_000));
        assert!(!c.seuil_franchi(D, 0) && !c.seuil_franchi(D, 1));
        c.ajouter(D, 100_000_000);
        assert!(c.seuil_franchi(D, 1));
        assert!(!c.seuil_franchi(D, 1));
        assert_eq!(Date { annee: 2028, mois: 2, jour: 1 }.jours_du_mois(), 29);
        assert_eq!(Date { annee: 2100, mois: 2, jour: 1 }.jours_du_mois(), 28);
    }

    #[test]
    fn fichiers() {
        let d = std::env::temp_dir().join(format!("wirelend-{}", std::process::id()));
        let f = d.join("reglages.json");
        assert_eq!(charger::<Reglages>(&f).unwrap(), Reglages::default());
        let r = Reglages { seuil_go: 60, ports: vec![Port { nom: "Jeu".into(), numero: 25565, udp: false, mac: "AA".into(), ip: [192, 168, 137, 2].into() }], ..Default::default() };
        enregistrer(&f, &r).unwrap();
        assert_eq!(charger::<Reglages>(&f).unwrap(), r);
        // Réglage absent d'un ancien fichier : valeur par défaut, le reste est gardé.
        std::fs::write(&f, r#"{"seuil_go":5}"#).unwrap();
        let ancien = charger::<Reglages>(&f).unwrap();
        assert!(ancien.seuil_go == 5 && ancien.veille);
        std::fs::write(&f, "{abîmé").unwrap();
        assert_eq!(charger::<Reglages>(&f).unwrap(), Reglages::default());
        assert!(d.join("reglages.abime.json").exists());
        std::fs::remove_dir_all(d).unwrap();
    }
}
