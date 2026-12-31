//! État du réseau relevé chaque seconde, et ce que l'interface doit en dire.
use crate::Phase;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

/// Adresse que Windows donne au PC qui partage.
/// shortcut: valeur par défaut d'ICS, à lire dans SharedAccess\Parameters\ScopeAddress si quelqu'un l'a changée.
pub const PASSERELLE: Ipv4Addr = Ipv4Addr::new(192, 168, 137, 1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Cable,
    Wifi,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Carte {
    pub guid: String,
    pub nom: String,
    /// Nom du réseau rejoint (SSID ou profil Windows).
    pub reseau: String,
    pub index: u32,
    pub wifi: bool,
    /// Vrai port Ethernet, pas une carte virtuelle.
    pub ethernet: bool,
    pub branchee: bool,
    /// Un routeur ou un serveur DHCP répond : ce n'est pas un câble direct vers un PC.
    pub sur_reseau: bool,
    pub internet: bool,
    /// Porte l'adresse que Windows donne à la passerelle du partage.
    pub partagee: bool,
    /// Partagée, mais câble débranché : Windows garde le réglage et retire l'adresse.
    pub retenue: bool,
    pub ip_fixe: bool,
    pub ip: Option<Ipv4Addr>,
    pub passerelle: Option<Ipv4Addr>,
    /// DNS réglé à la main, s'il y en a un.
    pub dns_fixe: Option<Ipv4Addr>,
    pub debit: u64,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Client {
    pub nom: Option<String>,
    pub ip: Option<Ipv4Addr>,
    pub mac: Vec<u8>,
    /// Vu récemment sur le réseau, pas seulement inscrit par ICS.
    pub vivant: bool,
    /// Fin du bail, comparable d'un client à l'autre.
    pub bail: Vec<u32>,
}

/// Un appareil par adresse matérielle : ICS garde les anciennes adresses d'un PC. Reste l'entrée vue sur le réseau, sinon le bail le plus récent.
/// Même nom avec une autre carte : l'ancienne entrée n'est retirée que si elle n'est plus vue.
pub fn sans_doublons(mut l: Vec<Client>) -> Vec<Client> {
    l.sort_by(|a, b| (b.vivant, &b.bail).cmp(&(a.vivant, &a.bail)));
    let mut garde: Vec<Client> = vec![];
    for c in l {
        if !garde.iter().any(|g| g.mac == c.mac || !c.vivant && c.nom.is_some() && g.nom == c.nom) {
            garde.push(c);
        }
    }
    garde.sort_by_key(|c| c.ip);
    garde
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Etat {
    pub cartes: Vec<Carte>,
    pub service_actif: bool,
    pub wifi_possible: bool,
    pub wifi_actif: bool,
    pub ssid: String,
    pub mot_de_passe: String,
    /// 0 automatique, 1 : 2,4 GHz, 2 : 5 GHz, 3 : 6 GHz.
    pub bande: i32,
    pub bandes: Vec<i32>,
    pub clients: Vec<Client>,
    /// Octets reçus puis envoyés par l'autre PC, depuis le démarrage de la carte.
    pub octets: (u64, u64),
    /// L'appli se lance à l'ouverture de session.
    pub demarrage: bool,
    /// Carte par laquelle Windows sort vers Internet, 0 si aucune.
    pub sortie_index: u32,
}

impl Etat {
    pub fn partage(&self) -> Option<Mode> {
        if self.wifi_actif {
            Some(Mode::Wifi)
        } else if self.cartes.iter().any(|c| c.ethernet && (c.retenue || c.partagee && self.service_actif)) {
            Some(Mode::Cable)
        } else {
            None
        }
    }

    /// Carte par laquelle ce PC utilise le partage d'un autre.
    pub fn client(&self) -> Option<&Carte> {
        if self.partage().is_some() {
            return None;
        }
        self.cartes.iter().find(|c| {
            // Un PC qui a aussi sa propre connexion et sort par elle n'est pas client.
            c.branchee && !c.partagee && c.passerelle == Some(PASSERELLE) && c.ip.is_some_and(|i| est_client(i, &[2], PASSERELLE)) && self.sortie_index == c.index
        })
    }

    /// Cartes qui peuvent fournir Internet.
    pub fn sources(&self) -> Vec<&Carte> {
        self.cartes.iter().filter(|c| c.branchee && c.sur_reseau && !c.partagee).collect()
    }

    /// Cartes où brancher l'autre PC.
    pub fn sorties(&self, source: &str) -> Vec<&Carte> {
        self.cartes.iter().filter(|c| c.ethernet && c.guid != source).collect()
    }

    /// Garde le choix s'il existe encore, sinon prend une carte qui a Internet.
    /// Pendant un partage, Windows reste sur la carte choisie, même tombée : ne pas en montrer une autre.
    pub fn choisir_source(&self, choix: &str) -> Option<&Carte> {
        if self.partage().is_some() && !choix.is_empty() {
            return self.cartes.iter().find(|c| c.guid == choix);
        }
        let s = self.sources();
        s.iter().find(|c| c.guid == choix).or_else(|| s.iter().find(|c| c.internet)).or(s.first()).copied()
    }

    /// La carte déjà partagée, sinon le choix, sinon un port branché en direct.
    pub fn choisir_sortie(&self, choix: &str, source: &str) -> Option<&Carte> {
        let s = self.sorties(source);
        s.iter()
            .find(|c| c.retenue || c.partagee && self.service_actif)
            .or_else(|| s.iter().find(|c| c.guid == choix))
            .or_else(|| s.iter().find(|c| c.branchee && !c.sur_reseau))
            .or(s.first())
            .copied()
    }

    pub fn phase(&self, mode: Mode, source: Option<&Carte>, sortie: Option<&Carte>) -> Phase {
        let internet = source.is_some_and(|c| c.internet);
        if self.partage().is_some() {
            if self.cartes.iter().any(|c| c.retenue) {
                return Phase::Unplugged;
            }
            return match (internet, self.clients.is_empty()) {
                (false, _) => Phase::Broken,
                (true, true) => Phase::Waiting,
                (true, false) => Phase::Sharing,
            };
        }
        if !internet {
            return Phase::NoSource;
        }
        match (mode, sortie) {
            (Mode::Wifi, _) if self.wifi_possible => Phase::Ready,
            (Mode::Wifi, _) => Phase::NoHotspot,
            (Mode::Cable, None) => Phase::NoAdapter,
            (Mode::Cable, Some(c)) if !c.branchee => Phase::NoCable,
            // Y activer le partage mettrait un second serveur DHCP sur un réseau existant.
            (Mode::Cable, Some(c)) if c.sur_reseau => Phase::OnNetwork,
            (Mode::Cable, Some(_)) => Phase::Ready,
        }
    }
}

/// Se souvient de la carte partagée quand son câble est débranché.
#[derive(Default)]
pub struct Retenue {
    guid: String,
    revenue: Option<Instant>,
}

impl Retenue {
    /// Après un rebranchement, Windows met quelques secondes à redonner l'adresse.
    const DELAI: Duration = Duration::from_secs(15);

    pub fn appliquer(&mut self, e: &mut Etat, maintenant: Instant) {
        if let Some(c) = e.cartes.iter().find(|c| c.ethernet && c.partagee && c.branchee && e.service_actif) {
            *self = Self { guid: c.guid.clone(), revenue: None };
            return;
        }
        let Some(c) = e.cartes.iter_mut().find(|c| c.guid == self.guid) else { return };
        if c.branchee {
            if maintenant - *self.revenue.get_or_insert(maintenant) > Self::DELAI {
                self.oublier();
                return;
            }
        } else {
            self.revenue = None;
        }
        c.retenue = true;
    }

    pub fn oublier(&mut self) {
        *self = Self::default();
    }
}

/// Règles de Windows : nom de 1 à 32 octets, mot de passe WPA2 de 8 à 63 caractères ASCII.
pub fn wifi_valide(ssid: &str, mot_de_passe: &str) -> bool {
    (1..=32).contains(&ssid.len()) && !ssid.contains(char::is_control) && (8..=63).contains(&mot_de_passe.len()) && mot_de_passe.bytes().all(|o| (32..127).contains(&o))
}

/// Contenu du QR code que lisent les téléphones pour rejoindre un Wi-Fi.
pub fn texte_qr(ssid: &str, mot_de_passe: &str) -> String {
    let e = |s: &str| s.chars().flat_map(|c| r#"\;,:""#.contains(c).then_some('\\').into_iter().chain([c])).collect::<String>();
    format!("WIFI:T:WPA;S:{};P:{};;", e(ssid), e(mot_de_passe))
}

/// Port passé au processus élevé : `tcp:25565:192.168.137.24`. L'adresse doit être celle d'un appareil du partage.
pub fn lire_port(s: &str, passerelle: Ipv4Addr) -> Option<(bool, u16, Ipv4Addr)> {
    let mut m = s.split(':');
    let udp = match m.next()? {
        "tcp" => false,
        "udp" => true,
        _ => return None,
    };
    let (numero, ip) = (m.next()?.parse().ok().filter(|n| *n != 0)?, m.next()?.parse().ok()?);
    (m.next().is_none() && est_client(ip, &[2], passerelle)).then_some((udp, numero, ip))
}

pub fn texte_mac(mac: &[u8]) -> String {
    mac.iter().map(|o| format!("{o:02X}")).collect::<Vec<_>>().join("-")
}

/// Voisin servi par le partage : même sous-réseau, ni la passerelle ni la diffusion, et une vraie adresse matérielle.
pub fn est_client(ip: Ipv4Addr, mac: &[u8], passerelle: Ipv4Addr) -> bool {
    let (i, p) = (ip.octets(), passerelle.octets());
    // Bit de poids faible du premier octet : adresse de groupe ou de diffusion.
    i[..3] == p[..3] && i[3] != 255 && ip != passerelle && mac.first().is_some_and(|o| o & 1 == 0) && mac.iter().any(|o| *o != 0)
}

/// Noms et fins de bail des PC servis, lus dans `hosts.ics` (« 192.168.137.24 PC.mshome.net # année mois jour-de-semaine jour heure… »).
pub fn noms_ics(texte: &str) -> Vec<(Ipv4Addr, String, Vec<u32>)> {
    texte
        .lines()
        .filter_map(|l| {
            let (hote, date) = l.split_once('#').unwrap_or((l, ""));
            let mut mots = hote.split_whitespace();
            let ip = mots.next()?.parse().ok()?;
            let nom = mots.next()?;
            let mut bail: Vec<u32> = date.split_whitespace().map_while(|m| m.parse().ok()).collect();
            if bail.len() > 2 {
                bail.remove(2); // le jour de la semaine fausserait la comparaison
            }
            Some((ip, nom.strip_suffix(".mshome.net").unwrap_or(nom).to_string(), bail))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn carte(guid: &str, ethernet: bool) -> Carte {
        Carte { guid: guid.into(), ethernet, wifi: !ethernet, branchee: true, ..Default::default() }
    }
    fn etat() -> Etat {
        let mut wifi = carte("w", false);
        (wifi.sur_reseau, wifi.internet) = (true, true);
        Etat { cartes: vec![wifi, carte("e", true)], wifi_possible: true, ..Default::default() }
    }
    fn phase(e: &Etat, m: Mode) -> Phase {
        let s = e.choisir_source("");
        e.phase(m, s, e.choisir_sortie("", s.map_or("", |c| &c.guid)))
    }

    #[test]
    fn avant_partage() {
        let mut e = etat();
        assert_eq!(phase(&e, Mode::Cable), Phase::Ready);
        assert_eq!(phase(&e, Mode::Wifi), Phase::Ready);
        e.wifi_possible = false;
        assert_eq!(phase(&e, Mode::Wifi), Phase::NoHotspot);
        e.cartes[1].sur_reseau = true;
        assert_eq!(phase(&e, Mode::Cable), Phase::OnNetwork);
        (e.cartes[1].branchee, e.cartes[1].sur_reseau) = (false, false);
        assert_eq!(phase(&e, Mode::Cable), Phase::NoCable);
        e.cartes.truncate(1);
        assert_eq!(phase(&e, Mode::Cable), Phase::NoAdapter);
        e.cartes[0].internet = false;
        assert_eq!(phase(&e, Mode::Cable), Phase::NoSource);
    }

    #[test]
    fn pendant_partage() {
        let mut e = etat();
        e.cartes[1].partagee = true;
        // Adresse restée après un redémarrage, service arrêté : pas de partage.
        assert_eq!(e.partage(), None);
        e.service_actif = true;
        assert_eq!(e.partage(), Some(Mode::Cable));
        assert_eq!(phase(&e, Mode::Cable), Phase::Waiting);
        e.clients.push(Client::default());
        assert_eq!(phase(&e, Mode::Cable), Phase::Sharing);
        e.cartes[0].internet = false;
        assert_eq!(phase(&e, Mode::Cable), Phase::Broken);
    }

    #[test]
    fn choix_gardes() {
        let mut e = etat();
        let mut autre = carte("w2", false);
        autre.sur_reseau = true;
        e.cartes.push(autre);
        assert_eq!(e.choisir_source("w2").unwrap().guid, "w2");
        assert_eq!(e.choisir_source("disparue").unwrap().guid, "w");
        assert!(e.sorties("e").is_empty());
    }

    #[test]
    fn source_tombee_pendant_partage() {
        let mut e = etat();
        let mut tel = carte("tel", false);
        (tel.sur_reseau, tel.internet) = (true, true);
        e.cartes.push(tel);
        (e.cartes[1].partagee, e.service_actif) = (true, true);
        (e.cartes[0].sur_reseau, e.cartes[0].internet, e.cartes[0].branchee) = (false, false, false);
        let s = e.choisir_source("w");
        assert_eq!(s.unwrap().guid, "w");
        assert_eq!(e.phase(Mode::Cable, s, e.choisir_sortie("", "w")), Phase::Broken);
    }

    #[test]
    fn client_du_partage() {
        let mut e = etat();
        assert!(e.client().is_none());
        let c = &mut e.cartes[1];
        (c.index, c.passerelle, c.ip) = (7, Some(PASSERELLE), Some([192, 168, 137, 24].into()));
        // Sort par sa propre connexion.
        assert!(e.client().is_none());
        e.sortie_index = 7;
        assert_eq!(e.client().unwrap().guid, "e");
        // Une box ordinaire.
        e.cartes[1].passerelle = Some([192, 168, 1, 1].into());
        assert!(e.client().is_none());
        // Le PC qui partage n'est pas client de lui-même.
        let c = &mut e.cartes[1];
        (c.passerelle, c.ip, c.partagee) = (Some(PASSERELLE), Some(PASSERELLE), true);
        assert!(e.client().is_none());
    }

    #[test]
    fn cable_debranche_pendant_partage() {
        let (mut r, t) = (Retenue::default(), Instant::now());
        let mut e = etat();
        r.appliquer(&mut e, t);
        assert_eq!(e.partage(), None);
        (e.cartes[1].partagee, e.service_actif) = (true, true);
        r.appliquer(&mut e, t);
        // Débranché : Windows retire l'adresse, le partage reste réglé.
        let mut d = etat();
        d.cartes[1].branchee = false;
        r.appliquer(&mut d, t);
        assert_eq!((d.partage(), phase(&d, Mode::Cable)), (Some(Mode::Cable), Phase::Unplugged));
        // Rebranché sans adresse : toléré un moment, puis le partage est considéré arrêté.
        let mut b = etat();
        r.appliquer(&mut b, t);
        assert!(b.partage().is_some());
        let mut b = etat();
        r.appliquer(&mut b, t + Duration::from_secs(16));
        assert_eq!(b.partage(), None);
    }

    #[test]
    fn reglages_wifi() {
        assert!(wifi_valide("PC-BUREAU", "tilleul-4827"));
        assert!(!wifi_valide("", "tilleul-4827") && !wifi_valide("a", "court") && !wifi_valide("a", "accentué-long") && !wifi_valide(&"é".repeat(17), "tilleul-4827"));
        assert_eq!(texte_qr("Chez; moi", r#"a\b:"c,d"#), r#"WIFI:T:WPA;S:Chez\; moi;P:a\\b\:\"c\,d;;"#);
    }

    #[test]
    fn ports() {
        let p = Ipv4Addr::new(192, 168, 137, 1);
        assert_eq!(lire_port("tcp:25565:192.168.137.24", p), Some((false, 25565, [192, 168, 137, 24].into())));
        assert!(lire_port("udp:1:192.168.137.2", p).unwrap().0);
        for s in ["tcp:0:192.168.137.24", "tcp:70000:192.168.137.24", "tcp:80:192.168.1.24", "tcp:80:192.168.137.1", "icmp:80:192.168.137.24", "tcp:80", "tcp:80:192.168.137.24:x"] {
            assert_eq!(lire_port(s, p), None, "{s}");
        }
    }

    #[test]
    fn doublons() {
        let c = |ip: u8, mac: u8, nom: &str, vivant, bail: u32| Client { nom: (!nom.is_empty()).then(|| nom.into()), ip: Some([192, 168, 137, ip].into()), mac: vec![mac], vivant, bail: vec![bail] };
        let ips = |l| sans_doublons(l).iter().map(|c| c.ip.unwrap().octets()[3]).collect::<Vec<_>>();
        // Même carte, deux adresses : la vivante, sinon le dernier bail.
        assert_eq!(ips(vec![c(24, 1, "PC", false, 9), c(80, 1, "PC", true, 1)]), [80]);
        assert_eq!(ips(vec![c(24, 1, "PC", false, 1), c(80, 1, "", false, 2)]), [80]);
        // Même nom, autre carte.
        assert_eq!(ips(vec![c(24, 1, "PC", false, 1), c(80, 2, "PC", true, 2)]), [80]);
        assert_eq!(ips(vec![c(24, 1, "PC", true, 1), c(80, 2, "PC", true, 2)]), [24, 80]);
        // Vrais appareils distincts, dont deux sans nom.
        assert_eq!(ips(vec![c(80, 2, "", false, 0), c(24, 1, "", false, 0)]), [24, 80]);
    }

    #[test]
    fn voisins() {
        let p = Ipv4Addr::new(192, 168, 137, 1);
        let mac = [0x3c, 0x52, 0x82, 1, 2, 3];
        assert!(est_client([192, 168, 137, 24].into(), &mac, p));
        assert!(!est_client(p, &mac, p));
        assert!(!est_client([192, 168, 137, 255].into(), &mac, p));
        assert!(!est_client([192, 168, 1, 24].into(), &mac, p));
        assert!(!est_client([192, 168, 137, 24].into(), &[0xff; 6], p));
        assert!(!est_client([192, 168, 137, 24].into(), &[0; 6], p));
        assert!(!est_client([192, 168, 137, 24].into(), &[], p));
    }

    #[test]
    fn lecture_hosts_ics() {
        let t = "# Copyright\r\n\r\n192.168.137.1 PC-BUREAU.mshome.net # 2031 12 1\r\n192.168.137.24 PC-ATELIER.mshome.net # 2027 1 5 8 22 10 0 0\r\nabîmé\r\n";
        let n = noms_ics(t);
        assert_eq!(n.len(), 2);
        assert_eq!(n[1], (Ipv4Addr::new(192, 168, 137, 24), "PC-ATELIER".into(), vec![2027, 1, 8, 22, 10, 0, 0]));
    }
}
