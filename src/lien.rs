//! Dialogue entre le PC qui partage (l'hôte) et un PC client associé.
//!
//! Association : SPAKE2 avec le code à 6 chiffres. Un attaquant ne peut essayer un code qu'en direct, et l'hôte n'accepte que
//! trois erreurs. Il en sort une clé propre à l'appareil. Ensuite, chaque connexion tire deux aléas et en dérive des clés
//! neuves : rien n'est lisible, modifiable ni rejouable. Le client demande, l'hôte décide.
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

pub const PORT: u16 = 47137;
/// Validité d'un code, et délai de réponse à une demande.
pub const DELAI: Duration = Duration::from_secs(120);
/// Après une réponse, le même appareil attend avant de redemander.
const REPIT: Duration = Duration::from_secs(10);
const ESSAIS: u8 = 3;
pub const APPAREILS_MAX: usize = 8;
const TRAME_MAX: usize = 2048;
const CONNEXIONS_MAX: usize = 8;
/// Durée totale d'un échange, quel que soit le débit de l'autre bout.
const ECHANGE: Duration = Duration::from_secs(5);

type Id = [u8; 8];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Appareil {
    pub id: Id,
    cle: [u8; 32],
    pub nom: String,
}

/// Ce que l'hôte montre à un appareil associé.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Vue {
    pub nom: String,
    pub source: String,
    pub internet: bool,
    pub octets_mois: u64,
    pub seuil_go: u32,
    /// Source de secours prête à prendre le relais.
    pub secours: Option<String>,
    /// L'ouverture de ports n'existe que par câble.
    pub ports: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Quoi {
    Secours,
    Port { nom: String, numero: u16, udp: bool },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Attente,
    Acceptee,
    Refusee,
    Echec,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Requete {
    Voir,
    Demander(Quoi),
    Suivre(u32),
    Annuler(u32),
    Dissocier,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub enum Reponse {
    Vue(Vue),
    Demande(u32, Decision),
    Occupe,
    Fait,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Echec {
    Injoignable,
    /// Code faux ou périmé, ou appareil dissocié.
    Refus,
}

impl From<std::io::Error> for Echec {
    fn from(_: std::io::Error) -> Self {
        Self::Injoignable
    }
}

/// Texte reçu d'un autre PC, sûr à afficher.
fn nom_sur(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(40).collect();
    s.trim().to_string()
}

// ---------- Cryptographie ----------

fn alea<const N: usize>() -> Result<[u8; N], Echec> {
    let mut b = [0; N];
    getrandom::fill(&mut b).map_err(|_| Echec::Refus)?;
    Ok(b)
}

fn deriver(cle: &[u8], sel: &[u8], usage: &str) -> [u8; 32] {
    let mut o = [0; 32];
    Hkdf::<Sha256>::new(Some(sel), cle).expand(usage.as_bytes(), &mut o).expect("32 octets tiennent dans HKDF");
    o
}

/// Chaque clé ne chiffre qu'un message : le nonce peut être constant.
fn sceller<T: Serialize>(cle: &[u8; 32], v: &T) -> Result<Vec<u8>, Echec> {
    let clair = serde_json::to_vec(v).map_err(|_| Echec::Refus)?;
    ChaCha20Poly1305::new(Key::from_slice(cle)).encrypt(&Nonce::default(), &clair[..]).map_err(|_| Echec::Refus)
}

fn ouvrir<T: DeserializeOwned>(cle: &[u8; 32], v: &[u8]) -> Result<T, Echec> {
    let clair = ChaCha20Poly1305::new(Key::from_slice(cle)).decrypt(&Nonce::default(), v).map_err(|_| Echec::Refus)?;
    serde_json::from_slice(&clair).map_err(|_| Echec::Refus)
}

/// Clés tirées de l'échange SPAKE2 : preuves des deux côtés, noms chiffrés, clé durable.
struct Accord {
    preuve_client: [u8; 32],
    preuve_hote: [u8; 32],
    nom_client: [u8; 32],
    nom_hote: [u8; 32],
    appareil: ([u8; 32], Id),
}

impl Accord {
    fn nouveau(k: &[u8]) -> Self {
        let d = |u| deriver(k, b"wirelend association 1", u);
        let mut id = [0; 8];
        id.copy_from_slice(&d("identifiant")[..8]);
        Self { preuve_client: d("preuve client"), preuve_hote: d("preuve hote"), nom_client: d("nom client"), nom_hote: d("nom hote"), appareil: (d("cle"), id) }
    }
}

fn identites() -> (Identity, Identity) {
    (Identity::new(b"wirelend client"), Identity::new(b"wirelend hote"))
}

/// Six chiffres équiprobables.
fn tirer_code() -> Result<String, Echec> {
    loop {
        let n = u32::from_le_bytes(alea()?);
        if n < 4_294_000_000 {
            return Ok(format!("{:06}", n % 1_000_000));
        }
    }
}

// ---------- Trames ----------

struct Fil {
    flux: TcpStream,
    fin: Instant,
}

impl Fil {
    fn nouveau(flux: TcpStream) -> std::io::Result<Self> {
        flux.set_nonblocking(false)?;
        flux.set_nodelay(true)?;
        Ok(Self { flux, fin: Instant::now() + ECHANGE })
    }
    fn reste(&self) -> Result<Duration, Echec> {
        self.fin.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).ok_or(Echec::Injoignable)
    }
    fn lire_exact(&mut self, mut b: &mut [u8]) -> Result<(), Echec> {
        while !b.is_empty() {
            self.flux.set_read_timeout(Some(self.reste()?))?;
            match self.flux.read(b)? {
                0 => return Err(Echec::Refus),
                n => b = &mut b[n..],
            }
        }
        Ok(())
    }
    fn lire(&mut self) -> Result<Vec<u8>, Echec> {
        let mut t = [0; 2];
        self.lire_exact(&mut t)?;
        let n = u16::from_be_bytes(t) as usize;
        if n > TRAME_MAX {
            return Err(Echec::Refus);
        }
        let mut b = vec![0; n];
        self.lire_exact(&mut b)?;
        Ok(b)
    }
    fn ecrire(&mut self, b: &[u8]) -> Result<(), Echec> {
        if b.len() > TRAME_MAX {
            return Err(Echec::Refus);
        }
        self.flux.set_write_timeout(Some(self.reste()?))?;
        let mut t = (b.len() as u16).to_be_bytes().to_vec();
        t.extend(b);
        Ok(self.flux.write_all(&t)?)
    }
}

// ---------- Client ----------

fn joindre(hote: SocketAddr, genre: u8) -> Result<Fil, Echec> {
    let mut f = Fil::nouveau(TcpStream::connect_timeout(&hote, Duration::from_secs(2))?)?;
    f.ecrire(&[genre])?;
    Ok(f)
}

/// Associe ce PC à l'hôte. L'appareil rendu porte le nom de l'hôte.
pub fn associer(hote: SocketAddr, code: &str, mon_nom: &str) -> Result<Appareil, Echec> {
    let mut f = joindre(hote, b'A')?;
    let (c, h) = identites();
    let (s, message) = Spake2::<Ed25519Group>::start_a(&Password::new(code.as_bytes()), &c, &h);
    f.ecrire(&message)?;
    let a = Accord::nouveau(&s.finish(&f.lire()?).map_err(|_| Echec::Refus)?);
    f.ecrire(&[&a.preuve_client[..], &sceller(&a.nom_client, &mon_nom)?].concat())?;
    let r = f.lire()?;
    let (preuve, nom) = r.split_at_checked(32).ok_or(Echec::Refus)?;
    if !bool::from(preuve.ct_eq(&a.preuve_hote)) {
        return Err(Echec::Refus);
    }
    Ok(Appareil { id: a.appareil.1, cle: a.appareil.0, nom: nom_sur(&ouvrir::<String>(&a.nom_hote, nom)?) })
}

pub fn demander(hote: SocketAddr, a: &Appareil, r: &Requete) -> Result<Reponse, Echec> {
    let mut f = joindre(hote, b'S')?;
    let sel = [f.lire()?, alea::<16>()?.to_vec()].concat();
    if sel.len() != 32 {
        return Err(Echec::Refus);
    }
    f.ecrire(&[&a.id[..], &sel[16..], &sceller(&deriver(&a.cle, &sel, "client"), r)?].concat())?;
    let mut r = ouvrir(&deriver(&a.cle, &sel, "hote"), &f.lire()?)?;
    if let Reponse::Vue(v) = &mut r {
        (v.nom, v.source) = (nom_sur(&v.nom), nom_sur(&v.source));
        v.secours = v.secours.as_deref().map(nom_sur);
    }
    Ok(r)
}

// ---------- Hôte ----------

struct Code {
    chiffres: String,
    fin: Instant,
    essais: u8,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Demande {
    pub id: u32,
    pub de: Id,
    /// Adresse réelle de l'appareil : un port ne s'ouvre jamais vers un autre que lui.
    pub ip: Ipv4Addr,
    pub quoi: Quoi,
    recue: Instant,
}

impl Demande {
    pub fn nouvelle(id: u32, de: &Appareil, ip: Ipv4Addr, quoi: Quoi) -> Self {
        Self { id, de: de.id, ip, quoi, recue: Instant::now() }
    }
}

/// État partagé entre l'appli et le fil qui répond aux appareils.
#[derive(Default)]
pub struct Hote {
    pub vue: Vue,
    pub appareils: Vec<Appareil>,
    pub demande: Option<Demande>,
    code: Option<Code>,
    numero: u32,
    /// Dernière décision, que le demandeur vient chercher.
    decision: Option<(u32, Id, Decision, Instant)>,
}

impl Hote {
    pub fn nouveau(vue: Vue, appareils: Vec<Appareil>) -> Self {
        Self { vue, appareils, ..Default::default() }
    }
    pub fn proposer_code(&mut self) -> Result<String, Echec> {
        let chiffres = tirer_code()?;
        self.code = Some(Code { chiffres: chiffres.clone(), fin: Instant::now() + DELAI, essais: ESSAIS });
        Ok(chiffres)
    }
    pub fn retirer_code(&mut self) {
        self.code = None;
    }
    /// Code encore utilisable. Une association réussie ou trop d'erreurs le retirent.
    pub fn code(&self) -> Option<&str> {
        self.code.as_ref().filter(|c| Instant::now() < c.fin).map(|c| c.chiffres.as_str())
    }
    pub fn decider(&mut self, id: u32, d: Decision) {
        if let Some(q) = self.demande.take_if(|q| q.id == id) {
            self.decision = Some((id, q.de, d, Instant::now()));
        }
    }
    /// Sans réponse à temps, une demande est refusée.
    pub fn perimer(&mut self, t: Instant) {
        if let Some(id) = self.demande.as_ref().filter(|d| t.saturating_duration_since(d.recue) >= DELAI).map(|d| d.id) {
            self.decider(id, Decision::Refusee);
        }
    }

    fn traiter(&mut self, de: Id, ip: Ipv4Addr, r: Requete) -> Reponse {
        match r {
            Requete::Voir => Reponse::Vue(self.vue.clone()),
            Requete::Demander(quoi) => {
                let repit = self.decision.as_ref().is_some_and(|d| d.1 == de && d.3.elapsed() < REPIT);
                let quoi = match quoi {
                    Quoi::Port { nom, numero, udp } if self.vue.ports && numero != 0 => Quoi::Port { nom: nom_sur(&nom), numero, udp },
                    Quoi::Secours if self.vue.secours.is_some() => Quoi::Secours,
                    _ => return Reponse::Demande(0, Decision::Echec),
                };
                if self.demande.is_some() || repit {
                    return Reponse::Occupe;
                }
                self.numero += 1;
                self.demande = Some(Demande { id: self.numero, de, ip, quoi, recue: Instant::now() });
                Reponse::Demande(self.numero, Decision::Attente)
            }
            Requete::Suivre(id) => {
                let attente = self.demande.as_ref().is_some_and(|d| d.id == id && d.de == de);
                let decision = self.decision.as_ref().filter(|d| d.0 == id && d.1 == de).map(|d| d.2);
                Reponse::Demande(id, if attente { Decision::Attente } else { decision.unwrap_or(Decision::Echec) })
            }
            Requete::Annuler(id) => {
                self.demande.take_if(|d| d.id == id && d.de == de);
                Reponse::Fait
            }
            Requete::Dissocier => {
                self.dissocier(de);
                Reponse::Fait
            }
        }
    }

    pub fn dissocier(&mut self, id: Id) {
        self.appareils.retain(|a| a.id != id);
        self.demande.take_if(|d| d.de == id);
    }
}

fn verrou(h: &Mutex<Hote>) -> MutexGuard<'_, Hote> {
    // Un fil en échec ne laisse pas d'état à moitié écrit : chaque modification est complète.
    h.lock().unwrap_or_else(|e| e.into_inner())
}

fn repondre(flux: TcpStream, ip: Ipv4Addr, hote: &Mutex<Hote>) -> Result<(), Echec> {
    let mut f = Fil::nouveau(flux)?;
    match f.lire()?[..] {
        [b'A'] => {
            let message = f.lire()?;
            let code = verrou(hote).code().map(str::to_string).ok_or(Echec::Refus)?;
            let (c, h) = identites();
            let (s, reponse) = Spake2::<Ed25519Group>::start_b(&Password::new(code.as_bytes()), &c, &h);
            let a = Accord::nouveau(&s.finish(&message).map_err(|_| Echec::Refus)?);
            f.ecrire(&reponse)?;
            let r = f.lire()?;
            let (preuve, nom) = r.split_at_checked(32).ok_or(Echec::Refus)?;
            let mut h = verrou(hote);
            // Le code a pu servir ou être retiré pendant l'échange.
            if h.code() != Some(&code) {
                return Err(Echec::Refus);
            }
            if !bool::from(preuve.ct_eq(&a.preuve_client)) {
                let c = h.code.as_mut().ok_or(Echec::Refus)?;
                c.essais -= 1;
                if c.essais == 0 {
                    h.code = None;
                }
                return Err(Echec::Refus);
            }
            let nom = nom_sur(&ouvrir::<String>(&a.nom_client, nom)?);
            h.code = None;
            if h.appareils.len() >= APPAREILS_MAX {
                return Err(Echec::Refus);
            }
            h.appareils.push(Appareil { id: a.appareil.1, cle: a.appareil.0, nom });
            let r = [&a.preuve_hote[..], &sceller(&a.nom_hote, &h.vue.nom)?].concat();
            drop(h);
            f.ecrire(&r)
        }
        [b'S'] => {
            let defi = alea::<16>()?;
            f.ecrire(&defi)?;
            let m = f.lire()?;
            let (id, reste) = m.split_first_chunk::<8>().ok_or(Echec::Refus)?;
            let (sien, corps) = reste.split_first_chunk::<16>().ok_or(Echec::Refus)?;
            let cle = verrou(hote).appareils.iter().find(|a| a.id == *id).map(|a| a.cle).ok_or(Echec::Refus)?;
            let sel = [defi, *sien].concat();
            let r = ouvrir(&deriver(&cle, &sel, "client"), corps)?;
            let r = verrou(hote).traiter(*id, ip, r);
            f.ecrire(&sceller(&deriver(&cle, &sel, "hote"), &r)?)
        }
        _ => Err(Echec::Refus),
    }
}

/// Écoute sur l'adresse du réseau partagé, jusqu'à ce qu'on l'oublie.
pub struct Ecoute {
    arret: Arc<AtomicBool>,
    pub adresse: SocketAddr,
}

impl Drop for Ecoute {
    fn drop(&mut self) {
        self.arret.store(true, Ordering::Relaxed);
    }
}

pub fn ecouter(ip: Ipv4Addr, port: u16, hote: Arc<Mutex<Hote>>) -> std::io::Result<Ecoute> {
    let l = TcpListener::bind((ip, port))?;
    l.set_nonblocking(true)?;
    let (adresse, arret) = (l.local_addr()?, Arc::new(AtomicBool::new(false)));
    let (fin, actives) = (arret.clone(), Arc::new(AtomicUsize::new(0)));
    std::thread::spawn(move || {
        while !fin.load(Ordering::Relaxed) {
            let Ok((flux, de)) = l.accept() else {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            };
            let IpAddr::V4(de) = de.ip() else { continue };
            // Seulement le réseau partagé.
            if de.octets()[..3] != ip.octets()[..3] || actives.load(Ordering::Relaxed) >= CONNEXIONS_MAX {
                continue;
            }
            actives.fetch_add(1, Ordering::Relaxed);
            let (hote, actives) = (hote.clone(), actives.clone());
            std::thread::spawn(move || {
                let _ = repondre(flux, de, &hote);
                actives.fetch_sub(1, Ordering::Relaxed);
            });
        }
    });
    Ok(Ecoute { arret, adresse })
}

#[cfg(test)]
mod tests {
    use super::*;
    const LO: Ipv4Addr = Ipv4Addr::LOCALHOST;

    fn hote() -> (Arc<Mutex<Hote>>, Ecoute) {
        let vue = Vue { nom: "PC-BUREAU".into(), source: "Wi-Fi".into(), secours: Some("Téléphone".into()), ports: true, ..Default::default() };
        let h = Arc::new(Mutex::new(Hote::nouveau(vue, vec![])));
        let e = ecouter(LO, 0, h.clone()).unwrap();
        (h, e)
    }
    fn associe() -> (Arc<Mutex<Hote>>, Ecoute, Appareil) {
        let (h, e) = hote();
        let code = verrou(&h).proposer_code().unwrap();
        let a = associer(e.adresse, &code, "ATELIER\n\u{7}").unwrap();
        (h, e, a)
    }

    #[test]
    fn association() {
        let (h, e, a) = associe();
        let sien = verrou(&h).appareils[0].clone();
        assert_eq!((a.nom.as_str(), sien.nom.as_str()), ("PC-BUREAU", "ATELIER"));
        assert_eq!((a.id, a.cle), (sien.id, sien.cle));
        // Le code n'a servi qu'une fois.
        assert!(verrou(&h).code().is_none());
        assert_eq!(associer(e.adresse, "000000", "x"), Err(Echec::Refus));
        assert!(matches!(demander(e.adresse, &a, &Requete::Voir), Ok(Reponse::Vue(v)) if v.source == "Wi-Fi"));
    }

    #[test]
    fn trois_codes_faux_au_plus() {
        let (h, e) = hote();
        let code = verrou(&h).proposer_code().unwrap();
        let faux = if code == "123456" { "654321" } else { "123456" };
        for _ in 0..3 {
            assert!(verrou(&h).code().is_some());
            assert_eq!(associer(e.adresse, faux, "x"), Err(Echec::Refus));
        }
        assert!(verrou(&h).code().is_none());
        assert_eq!(associer(e.adresse, &code, "x"), Err(Echec::Refus));
        assert!(verrou(&h).appareils.is_empty());
        // Code périmé.
        let code = verrou(&h).proposer_code().unwrap();
        verrou(&h).code.as_mut().unwrap().fin = Instant::now();
        assert_eq!(associer(e.adresse, &code, "x"), Err(Echec::Refus));
    }

    #[test]
    fn inconnu_ou_dissocie_refuse() {
        let (h, e, a) = associe();
        let mut intrus = a.clone();
        intrus.cle[0] ^= 1;
        assert_eq!(demander(e.adresse, &intrus, &Requete::Voir), Err(Echec::Refus));
        assert_eq!(demander(e.adresse, &a, &Requete::Dissocier), Ok(Reponse::Fait));
        assert!(verrou(&h).appareils.is_empty());
        assert_eq!(demander(e.adresse, &a, &Requete::Voir), Err(Echec::Refus));
    }

    #[test]
    fn rejeu_refuse() {
        let (_h, e, a) = associe();
        let echange = |rejoue: Option<&[u8]>| {
            let mut f = joindre(e.adresse, b'S').unwrap();
            let sel = [f.lire().unwrap(), vec![7; 16]].concat();
            let m = rejoue.map_or_else(|| [&a.id[..], &sel[16..], &sceller(&deriver(&a.cle, &sel, "client"), &Requete::Demander(Quoi::Secours)).unwrap()].concat(), <[u8]>::to_vec);
            f.ecrire(&m).unwrap();
            (m, f.lire())
        };
        let (m, r) = echange(None);
        assert!(r.is_ok());
        assert!(echange(Some(&m)).1.is_err());
    }

    #[test]
    fn demandes() {
        let (h, e, a) = associe();
        let d = |r| demander(e.adresse, &a, &r).unwrap();
        let port = Quoi::Port { nom: "Jeu".into(), numero: 25565, udp: false };
        assert_eq!(d(Requete::Demander(port.clone())), Reponse::Demande(1, Decision::Attente));
        let q = verrou(&h).demande.clone().unwrap();
        assert_eq!((q.ip, q.quoi), (LO, port.clone()));
        assert_eq!(d(Requete::Demander(Quoi::Secours)), Reponse::Occupe);
        verrou(&h).decider(1, Decision::Acceptee);
        assert_eq!(d(Requete::Suivre(1)), Reponse::Demande(1, Decision::Acceptee));
        // Pas de harcèlement : un répit après chaque réponse.
        assert_eq!(d(Requete::Demander(port.clone())), Reponse::Occupe);
        verrou(&h).decision = None;
        assert_eq!(d(Requete::Demander(port.clone())), Reponse::Demande(2, Decision::Attente));
        verrou(&h).perimer(Instant::now() + DELAI);
        assert_eq!(d(Requete::Suivre(2)), Reponse::Demande(2, Decision::Refusee));
        // Ce que l'hôte ne propose pas ne se demande pas.
        verrou(&h).decision = None;
        verrou(&h).vue.ports = false;
        assert_eq!(d(Requete::Demander(port)), Reponse::Demande(0, Decision::Echec));
        // La demande d'un autre appareil ne se lit pas et ne s'annule pas.
        assert!(matches!(d(Requete::Demander(Quoi::Secours)), Reponse::Demande(3, _)));
        let mut h = verrou(&h);
        assert_eq!(h.traiter([9; 8], LO, Requete::Suivre(3)), Reponse::Demande(3, Decision::Echec));
        h.traiter([9; 8], LO, Requete::Annuler(3));
        assert!(h.demande.is_some());
    }

    #[test]
    fn trames_anormales() {
        let (h, e, a) = associe();
        for octets in [&b"\xff\xff"[..], b"\x00\x01Z", b"\x00\x00", b"\x00\x01A\x00\x02zz", b"GET / HTTP/1.1\r\n\r\n"] {
            let mut f = TcpStream::connect(e.adresse).unwrap();
            let _ = f.write_all(octets);
        }
        std::thread::sleep(Duration::from_millis(200));
        assert!(demander(e.adresse, &a, &Requete::Voir).is_ok());
        assert!(verrou(&h).demande.is_none());
        let adresse = e.adresse;
        drop(e);
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(demander(adresse, &a, &Requete::Voir), Err(Echec::Injoignable));
    }
}
