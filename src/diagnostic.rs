//! Côté client : où la connexion coince-t-elle ?
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Dns {
    #[default]
    Muet,
    /// Répond, mais ne trouve pas : il n'a sans doute plus Internet.
    Sans,
    Ok,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Mesures {
    /// Le PC qui partage répond. Le temps manque si son pare-feu bloque le ping.
    pub lien: bool,
    pub ping: Option<u32>,
    pub dns: Dns,
    pub dns_ms: u32,
    /// Temps de réponse d'Internet, sans passer par les noms.
    pub internet: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Verdict {
    #[default]
    EnCours,
    Ok,
    /// Le PC qui partage ne répond pas.
    Lien,
    /// Il répond, mais n'a plus Internet.
    Hote,
    /// Internet passe, pas les noms de sites : réglage de ce PC.
    Noms,
}

impl Mesures {
    pub fn verdict(&self) -> Verdict {
        match (self.internet.is_some(), self.dns, self.lien) {
            (true, Dns::Ok, _) => Verdict::Ok,
            (true, ..) => Verdict::Noms,
            // Un filtre peut bloquer la mesure directe alors que les sites s'ouvrent.
            (false, Dns::Ok, _) => Verdict::Ok,
            (false, Dns::Sans, _) | (false, _, true) => Verdict::Hote,
            (false, Dns::Muet, false) => Verdict::Lien,
        }
    }
}

/// Ne change d'avis qu'après deux relevés identiques : une mesure perdue n'est pas une panne.
#[derive(Default)]
pub struct Avis {
    pub verdict: Verdict,
    vu: Verdict,
}

impl Avis {
    pub fn noter(&mut self, v: Verdict) -> Verdict {
        if self.verdict == Verdict::EnCours || v == self.vu {
            self.verdict = v;
        }
        self.vu = v;
        self.verdict
    }
}

/// Nom public que Windows interroge lui-même pour tester la connexion.
const NOM: &str = "www.msftconnecttest.com";

fn question(id: u16) -> Vec<u8> {
    let mut q = id.to_be_bytes().to_vec();
    q.extend([1, 0, 0, 1, 0, 0, 0, 0, 0, 0]); // récursion demandée, une question
    for m in NOM.split('.') {
        q.push(m.len() as u8);
        q.extend(m.bytes());
    }
    q.extend([0, 0, 1, 0, 1]); // type A, classe IN
    q
}

/// `None` : ce n'est pas la réponse attendue.
fn lire_reponse(id: u16, r: &[u8]) -> Option<Dns> {
    let e = r.first_chunk::<12>()?;
    (e[..2] == id.to_be_bytes() && e[2] & 0x80 != 0).then(|| if e[3] & 0x0f == 0 && (e[6], e[7]) != (0, 0) { Dns::Ok } else { Dns::Sans })
}

pub fn sonder_dns(serveur: SocketAddr, delai: Duration) -> (Dns, u32) {
    let debut = Instant::now();
    let essai = || -> std::io::Result<Dns> {
        let s = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        s.connect(serveur)?;
        let mut id = [0; 2];
        getrandom::fill(&mut id).map_err(std::io::Error::other)?;
        let id = u16::from_be_bytes(id);
        s.send(&question(id))?;
        let mut b = [0; 1500];
        loop {
            let reste = delai.saturating_sub(debut.elapsed()).max(Duration::from_millis(1));
            s.set_read_timeout(Some(reste))?;
            let n = s.recv(&mut b)?;
            if let Some(r) = lire_reponse(id, &b[..n]) {
                return Ok(r);
            }
            if debut.elapsed() >= delai {
                return Ok(Dns::Muet);
            }
        }
    };
    (essai().unwrap_or(Dns::Muet), debut.elapsed().as_millis() as u32)
}

/// Temps d'ouverture d'une connexion vers l'une de ces adresses.
pub fn sonder_tcp(adresses: &[SocketAddr], delai: Duration) -> Option<u32> {
    adresses.iter().find_map(|a| {
        let debut = Instant::now();
        TcpStream::connect_timeout(a, delai).ok().map(|_| debut.elapsed().as_millis() as u32)
    })
}

/// Résolveurs publics de Cloudflare et de Google, joints sans rien leur envoyer.
pub const INTERNET: [SocketAddr; 2] = [SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 443), SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 443)];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verdicts() {
        let m = |lien, dns, internet: bool| Mesures { lien, dns, internet: internet.then_some(9), ..Default::default() }.verdict();
        assert_eq!(m(true, Dns::Ok, true), Verdict::Ok);
        assert_eq!(m(false, Dns::Ok, true), Verdict::Ok); // ping bloqué
        assert_eq!(m(true, Dns::Muet, true), Verdict::Noms);
        assert_eq!(m(true, Dns::Sans, false), Verdict::Hote);
        assert_eq!(m(true, Dns::Muet, false), Verdict::Hote);
        assert_eq!(m(false, Dns::Muet, false), Verdict::Lien);
        assert_eq!(m(true, Dns::Ok, false), Verdict::Ok);
    }

    #[test]
    fn une_mesure_perdue_ne_compte_pas() {
        let mut a = Avis::default();
        assert_eq!(a.noter(Verdict::Ok), Verdict::Ok);
        assert_eq!(a.noter(Verdict::Hote), Verdict::Ok);
        assert_eq!(a.noter(Verdict::Ok), Verdict::Ok);
        a.noter(Verdict::Hote);
        assert_eq!(a.noter(Verdict::Hote), Verdict::Hote);
    }

    #[test]
    fn dns() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        let adresse = s.local_addr().unwrap();
        std::thread::spawn(move || {
            let mut b = [0; 512];
            for (code, reponses) in [(0, 1), (2, 0)] {
                let (n, de) = s.recv_from(&mut b).unwrap();
                assert!(b[..n].windows(4).any(|f| f == b"\x03www"));
                // D'abord une réponse d'un autre échange, à ignorer.
                s.send_to(&[b[0] ^ 1, b[1], 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0], de).unwrap();
                s.send_to(&[b[0], b[1], 0x81, 0x80 | code, 0, 1, 0, reponses, 0, 0, 0, 0], de).unwrap();
            }
        });
        let d = Duration::from_millis(500);
        assert_eq!(sonder_dns(adresse, d).0, Dns::Ok);
        assert_eq!(sonder_dns(adresse, d).0, Dns::Sans);
        assert_eq!(sonder_dns(adresse, Duration::from_millis(100)).0, Dns::Muet);
        assert_eq!(lire_reponse(1, &[0, 1, 0x81]), None);
    }
}
