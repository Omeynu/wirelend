//! Passe un `Etat` à la fenêtre.
use crate::etat::{Carte, Etat, Mode, texte_mac, texte_qr};
use crate::diagnostic::{self, Dns, Mesures};
use crate::dialogue::{self, Suite};
use crate::lien::{Appareil, Demande, Echec, Quoi};
use crate::memoire::{Conso, Date, Reglages};
use crate::{Adapter, App, Device, Phase, Port, Quantity, Request, Role, Verdict};
use slint::{Image, Model, ModelRc, Rgb8Pixel, SharedPixelBuffer, SharedString, VecModel};
use std::collections::VecDeque;

/// Secondes affichées par la courbe.
pub const DUREE: usize = 60;

/// Débit (octets par seconde vers l'autre PC) et volumes depuis que l'appli voit le partage.
#[derive(Clone, Default)]
pub struct Trafic {
    depart: Option<(u64, u64)>,
    dernier: u64,
    debits: VecDeque<f32>,
    pub recus: u64,
    pub envoyes: u64,
}

impl Trafic {
    /// Rend les octets échangés depuis le relevé précédent.
    pub fn relever(&mut self, octets: (u64, u64), secondes: f32) -> u64 {
        // Compteur revenu en arrière : la carte a été réinitialisée.
        if self.depart.is_none_or(|d| octets.0 < d.0 || octets.1 < d.1) || octets.0 < self.dernier {
            *self = Self { depart: Some(octets), dernier: octets.0, ..Default::default() };
            return 0;
        }
        let d = self.depart.unwrap();
        let avant = self.recus + self.envoyes;
        (self.recus, self.envoyes) = (octets.0 - d.0, octets.1 - d.1);
        self.debits.push_back((octets.0 - self.dernier) as f32 / secondes.max(0.1));
        self.dernier = octets.0;
        if self.debits.len() > DUREE {
            self.debits.pop_front();
        }
        (self.recus + self.envoyes).saturating_sub(avant)
    }

    pub fn debit(&self) -> f32 {
        self.debits.back().copied().unwrap_or(0.0)
    }

    /// Tracé dans un cadre de 250 × 72, le présent à droite.
    fn courbe(&self) -> String {
        let max = self.debits.iter().copied().fold(1.0, f32::max);
        let vide = DUREE - self.debits.len();
        let mut s = String::new();
        for (i, d) in self.debits.iter().enumerate() {
            let x = (vide + i) as f32 * 250.0 / (DUREE - 1) as f32;
            s += &format!("{}{x:.1} {:.1}", if i == 0 { "M" } else { "L" }, 70.0 - d / max * 66.0);
        }
        s
    }
}

/// Valeur à une décimale au plus et rang de l'unité (0 = unité, 1 = kilo, 2 = méga, 3 = giga).
pub fn quantite(v: f64) -> Quantity {
    let (mut v, mut unit) = (v, 0);
    while v >= 999.5 && unit < 3 {
        v /= 1000.0;
        unit += 1;
    }
    let value = if v < 10.0 { (v * 10.0).round() / 10.0 } else { v.round() };
    Quantity { value: value as f32, unit }
}

pub fn libelle(c: &Carte) -> SharedString {
    if c.reseau.is_empty() || c.reseau == c.nom { c.nom.as_str().into() } else { format!("{} ({})", c.nom, c.reseau).into() }
}

/// Ne remplace une liste que si elle change : la remplacer ferme les menus et les saisies en cours.
macro_rules! liste {
    ($app:expr, $lire:ident, $poser:ident, $v:expr) => {{
        let v: Vec<_> = $v;
        if !$app.$lire().iter().eq(v.iter().cloned()) {
            $app.$poser(ModelRc::new(VecModel::from(v)));
        }
    }};
}

/// QR code avec sa marge, un pixel par module.
fn image_qr(texte: &str) -> Image {
    let Ok(q) = qrcodegen::QrCode::encode_text(texte, qrcodegen::QrCodeEcc::Medium) else { return Image::default() };
    let t = q.size() as u32;
    let mut p = SharedPixelBuffer::<Rgb8Pixel>::new(t, t);
    for (i, c) in p.make_mut_slice().iter_mut().enumerate() {
        let o = if q.get_module(i as i32 % t as i32, i as i32 / t as i32) { 0 } else { 255 };
        *c = Rgb8Pixel::new(o, o, o);
    }
    Image::from_rgb8(p)
}

/// Plafond rond (1, 2 ou 5 × 10ⁿ) d'un graphique.
fn plafond(max: u64) -> f64 {
    let max = (max as f64).max(1e6);
    let base = 10f64.powf(max.log10().floor());
    [1.0, 2.0, 5.0, 10.0].into_iter().map(|m| m * base).find(|p| *p >= max).unwrap_or(max)
}

/// Ce PC utilise le partage d'un autre.
#[derive(Clone, Default)]
pub struct VueClient {
    pub mesures: Mesures,
    pub verdict: diagnostic::Verdict,
    /// Nom de l'hôte trouvé sur le réseau, vide si inconnu.
    pub hote: String,
    pub dialogue: dialogue::Etat,
    pub conso: Conso,
}

/// Association, du côté du PC qui partage.
#[derive(Clone, Default)]
pub struct VueHote {
    pub code: String,
    pub demande: Option<Demande>,
    pub appareils: Vec<Appareil>,
}

/// Tout ce que la fenêtre montre à un instant.
#[derive(Clone)]
pub struct Tableau {
    pub etat: Etat,
    pub mode: Mode,
    pub source: String,
    pub sortie: String,
    pub trafic: Trafic,
    pub reglages: Reglages,
    pub conso: Conso,
    pub date: Date,
    pub client: Option<VueClient>,
    pub hote: VueHote,
}

impl Tableau {
    pub fn phase(&self) -> Phase {
        let src = self.etat.choisir_source(&self.source);
        self.etat.phase(self.mode, src, self.etat.choisir_sortie(&self.sortie, src.map_or("", |c| &c.guid)))
    }
}

pub fn afficher(app: &App, t: &Tableau) {
    let Tableau { etat: e, mode, source, sortie, trafic, reglages, conso, date, client: cote_client, hote } = t;
    let conso = cote_client.as_ref().map_or(conso, |c| &c.conso);
    app.set_client(cote_client.is_some());
    if let Some(c) = cote_client {
        afficher_client(app, e, c);
    }
    afficher_hote(app, hote, reglages);
    let mode = *mode;
    let partage = e.partage();
    let mode = partage.unwrap_or(mode);
    let src = e.choisir_source(source);
    let guid_src = src.map_or("", |c| &c.guid);
    let out = e.choisir_sortie(sortie, guid_src);
    let rang = |l: &[&Carte], c: Option<&Carte>| c.and_then(|c| l.iter().position(|x| x.guid == c.guid)).map_or(-1, |i| i as i32);
    let (mut sources, sorties) = (e.sources(), e.sorties(guid_src));
    // Source tombée pendant un partage : toujours affichée.
    if let Some(s) = src
        && !sources.iter().any(|c| c.guid == s.guid)
    {
        sources.push(s);
    }

    app.set_wifi(mode == Mode::Wifi);
    app.set_active(partage.is_some());
    app.set_phase(e.phase(mode, src, out));
    app.set_source_wifi(src.is_none_or(|c| c.wifi));
    app.set_source_index(rang(&sources, src));
    app.set_output_index(rang(&sorties, out));
    liste!(app, get_sources, set_sources, sources.into_iter().map(libelle).collect());
    liste!(app, get_outputs, set_outputs, sorties.into_iter().map(|c| c.nom.as_str().into()).collect());
    app.set_replaces_address(mode == Mode::Cable && partage.is_none() && out.is_some_and(|c| c.ip_fixe && !c.partagee));
    if app.get_ssid() != e.ssid || app.get_password() != e.mot_de_passe {
        app.set_qr(image_qr(&texte_qr(&e.ssid, &e.mot_de_passe)));
        app.set_ssid(e.ssid.as_str().into());
        app.set_password(e.mot_de_passe.as_str().into());
    }
    app.set_band(e.bande);
    liste!(app, get_bands, set_bands, if e.bandes.is_empty() { vec![0] } else { e.bandes.clone() });
    let client = e.clients.first();
    app.set_client_name(client.and_then(|c| c.nom.as_deref()).unwrap_or_default().into());
    app.set_client_address(client.and_then(|c| c.ip).map(|i| i.to_string()).unwrap_or_default().into());
    app.set_client_count(e.clients.len() as i32);
    let ip = |c: &crate::etat::Client| c.ip.map(|i| i.to_string()).unwrap_or_default();
    app.set_client_names(e.clients.iter().map(|c| c.nom.clone().unwrap_or_else(|| ip(c))).collect::<Vec<_>>().join(", ").into());
    liste!(
        app,
        get_devices,
        set_devices,
        e.clients
            .iter()
            .map(|c| Device {
                name: c.nom.as_deref().unwrap_or_default().into(),
                address: ip(c).into(),
                mac: texte_mac(&c.mac).into(),
            })
            .collect()
    );
    app.set_resume(if mode == Mode::Wifi { e.reprise_wifi } else { e.reprise_cable });
    liste!(
        app,
        get_adapters,
        set_adapters,
        e.cartes
            .iter()
            .filter(|c| c.ethernet || c.wifi || c.guid == guid_src)
            .map(|c| Adapter {
                name: c.nom.as_str().into(),
                connected: c.branchee,
                online: c.internet || c.guid != guid_src,
                speed: quantite(c.debit as f64),
                role: if c.guid == guid_src {
                    Role::Source
                } else if mode == Mode::Cable && out.is_some_and(|o| o.guid == c.guid) {
                    Role::Output
                } else {
                    Role::None
                },
            })
            .collect()
    );
    app.set_rate(quantite(trafic.debit() as f64 * 8.0));
    app.set_received(quantite(trafic.recus as f64));
    app.set_sent(quantite(trafic.envoyes as f64));
    app.set_curve(trafic.courbe().into());

    let jours = conso.mois(*date);
    let haut = plafond(jours.iter().copied().max().unwrap_or(0));
    app.set_month(date.mois as i32);
    app.set_today(date.jour as i32);
    app.set_month_total(quantite(jours.iter().sum::<u64>() as f64));
    app.set_axis(quantite(haut));
    app.set_half_axis(quantite(haut / 2.0));
    liste!(app, get_day_values, set_day_values, jours.iter().map(|o| quantite(*o as f64)).collect());
    liste!(app, get_days, set_days, jours.iter().map(|o| (*o as f64 / haut) as f32).collect());

    let nom = |c: &crate::etat::Client| c.nom.clone().unwrap_or_else(|| ip(c));
    liste!(app, get_targets, set_targets, e.clients.iter().map(|c| nom(c).into()).collect());
    liste!(
        app,
        get_ports,
        set_ports,
        reglages
            .ports
            .iter()
            .map(|p| {
                let c = e.clients.iter().find(|c| texte_mac(&c.mac) == p.mac);
                Port {
                    name: p.nom.as_str().into(),
                    number: p.numero as i32,
                    udp: p.udp,
                    target: c.map(nom).or_else(|| reglages.noms.get(&p.mac).cloned()).unwrap_or_else(|| p.ip.to_string()).into(),
                    stale: c.is_some_and(|c| c.ip != Some(p.ip)),
                }
            })
            .collect()
    );

    let candidats = secours_possibles(e, reglages);
    let choisi = reglages.secours.as_ref().and_then(|s| candidats.iter().position(|c| c.0 == s.0)).map_or(0, |i| i as i32 + 1);
    liste!(app, get_backups, set_backups, [app.get_none_text()].into_iter().chain(candidats.iter().map(|c| c.1.as_str().into())).collect());
    app.set_backup_index(choisi);
    app.set_backup_ready(secours_pret(e, reglages, guid_src).map(|c| c.nom.as_str().into()).unwrap_or_default());
    app.set_keep_awake(reglages.veille);
    app.set_keep_hotspot(reglages.wifi_allume);
    app.set_stay_in_tray(reglages.horloge);
    app.set_notify(reglages.notifications);
    app.set_threshold(reglages.seuil_go as i32);
}

fn afficher_client(app: &App, e: &Etat, c: &VueClient) {
    let Some(carte) = e.client() else { return };
    let (m, d) = (&c.mesures, &c.dialogue);
    let ms = |v: Option<u32>| v.map_or(-1, |v| v as i32);
    // Le nom donné à l'association est sûr, celui du réseau peut manquer.
    let nom = d.vue.as_ref().map(|v| &v.nom).or(d.hote.as_ref().map(|h| &h.nom)).filter(|n| !n.is_empty()).unwrap_or(&c.hote);
    app.set_host(nom.as_str().into());
    app.set_host_address(crate::etat::PASSERELLE.to_string().into());
    app.set_my_address(carte.ip.map(|i| i.to_string()).unwrap_or_default().into());
    app.set_link_wifi(carte.wifi);
    app.set_link_speed(quantite(carte.debit as f64));
    app.set_address_fixed(carte.ip_fixe);
    app.set_dns_fixed(carte.dns_fixe.is_some());
    // Un DNS de l'hôte qui répond prouve le lien, même ping bloqué.
    app.set_link_ok(m.lien || c.verdict == diagnostic::Verdict::Ok);
    app.set_ping(ms(m.ping));
    app.set_dns(match m.dns {
        Dns::Muet => 0,
        Dns::Sans => 1,
        Dns::Ok => 2,
    });
    app.set_dns_ms(m.dns_ms as i32);
    app.set_net_ms(ms(m.internet));
    app.set_verdict(match c.verdict {
        diagnostic::Verdict::EnCours => Verdict::Checking,
        diagnostic::Verdict::Ok => Verdict::Ok,
        diagnostic::Verdict::Lien => Verdict::Link,
        diagnostic::Verdict::Hote => Verdict::Host,
        diagnostic::Verdict::Noms => Verdict::Names,
    });
    app.set_paired(d.hote.is_some());
    app.set_talking(d.en_cours);
    app.set_pair_refused(d.association == Some(Echec::Refus));
    app.set_pair_unreachable(d.association == Some(Echec::Injoignable));
    app.set_host_answers(d.vue.is_some());
    let v = d.vue.clone().unwrap_or_default();
    app.set_host_source(v.source.into());
    app.set_host_month(quantite(v.octets_mois as f64));
    app.set_host_limit(v.seuil_go as i32);
    app.set_host_backup(v.secours.unwrap_or_default().into());
    app.set_host_ports(v.ports);
    app.set_requested_port(d.demande.as_ref().map(texte_port).unwrap_or_default().into());
    app.set_request(match d.suite {
        Suite::Aucune => Request::None,
        Suite::Attente => Request::Waiting,
        Suite::Acceptee => Request::Accepted,
        Suite::Refusee => Request::Refused,
        Suite::Echec => Request::Failed,
        Suite::Occupe => Request::Busy,
    });
}

/// « 25565 TCP », vide pour une demande de secours.
fn texte_port(q: &Quoi) -> String {
    match q {
        Quoi::Port { numero, udp, .. } => format!("{numero} {}", if *udp { "UDP" } else { "TCP" }),
        Quoi::Secours => String::new(),
    }
}

fn afficher_hote(app: &App, h: &VueHote, r: &Reglages) {
    app.set_answering(r.repondre);
    app.set_code(if h.code.len() == 6 { format!("{} {}", &h.code[..3], &h.code[3..]) } else { String::new() }.into());
    liste!(app, get_paired_devices, set_paired_devices, h.appareils.iter().map(|a| a.nom.as_str().into()).collect());
    let Some(d) = &h.demande else {
        app.set_incoming(0);
        return;
    };
    let nom = h.appareils.iter().find(|a| a.id == d.de).map(|a| a.nom.as_str()).unwrap_or_default();
    app.set_incoming_from(nom.into());
    app.set_incoming_detail(match &d.quoi {
        Quoi::Port { nom, .. } if !nom.is_empty() => format!("{} ({nom})", texte_port(&d.quoi)),
        Quoi::Port { .. } => texte_port(&d.quoi),
        Quoi::Secours => r.secours.as_ref().map(|s| s.1.clone()).unwrap_or_default(),
    }.into());
    app.set_incoming(if d.quoi == Quoi::Secours { 1 } else { 2 });
}

/// Cartes proposées en secours : celles qui ont un réseau, et celle déjà choisie même absente.
pub fn secours_possibles(e: &Etat, r: &Reglages) -> Vec<(String, String)> {
    let mut l: Vec<_> = e.sources().iter().map(|c| (c.guid.clone(), c.nom.clone())).collect();
    if let Some(s) = &r.secours
        && !l.iter().any(|c| c.0 == s.0)
    {
        l.push(s.clone());
    }
    l
}

/// Carte de secours utilisable à la place de `source`.
pub fn secours_pret<'a>(e: &'a Etat, r: &Reglages, source: &str) -> Option<&'a Carte> {
    let guid = &r.secours.as_ref()?.0;
    e.sources().into_iter().find(|c| c.guid == *guid && c.guid != source && c.internet)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unites() {
        for (v, value, unit) in [(0.0, 0.0, 0), (999.0, 999.0, 0), (999.9, 1.0, 1), (1_234_000_000.0, 1.2, 3), (144e6, 144.0, 2), (5e12, 5000.0, 3)] {
            assert_eq!(quantite(v), Quantity { value, unit }, "{v}");
        }
    }

    #[test]
    fn plafonds() {
        for (v, p) in [(0, 1e6), (1_000_000, 1e6), (4_600_000_000, 5e9), (5_100_000_000, 1e10), (1_200_000, 2e6)] {
            assert_eq!(plafond(v), p, "{v}");
        }
    }

    #[test]
    fn secours() {
        let c = |g: &str, internet| Carte { guid: g.into(), nom: g.into(), branchee: true, sur_reseau: true, internet, ..Default::default() };
        let mut e = Etat { cartes: vec![c("w", false), c("tel", true)], ..Default::default() };
        let mut r = Reglages::default();
        assert!(secours_pret(&e, &r, "w").is_none());
        r.secours = Some(("tel".into(), "tel".into()));
        assert_eq!(secours_pret(&e, &r, "w").unwrap().guid, "tel");
        assert!(secours_pret(&e, &r, "tel").is_none());
        e.cartes.pop();
        assert!(secours_pret(&e, &r, "w").is_none());
        assert_eq!(secours_possibles(&e, &r).len(), 2);
    }

    #[test]
    fn trafic() {
        let mut t = Trafic::default();
        t.relever((1000, 50), 1.0);
        assert_eq!(t.relever((3000, 60), 2.0), 2010);
        assert_eq!((t.recus, t.envoyes, t.debit()), (2000, 10, 1000.0));
        t.relever((10, 0), 1.0);
        assert_eq!((t.recus, t.debit()), (0, 0.0));
        for i in 0..100 {
            t.relever((10 + i, 0), 1.0);
        }
        assert_eq!(t.debits.len(), DUREE);
        assert!(t.courbe().contains("L250.0 "));
    }
}
