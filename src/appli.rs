//! Relie la fenêtre et l'icône au fil qui relève l'état et exécute les actions.
use crate::windows::{self as systeme, Fait, Releve};
use slint::{CloseRequestResponse, ComponentHandle, LogicalSize, Weak};
use std::cell::RefCell;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::{Duration, Instant};
use ::windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
use ::windows::core::Result;
use wirelend::etat::{Mode, Retenue, texte_mac, wifi_valide};
use wirelend::memoire::{Port, charger, enregistrer};
use wirelend::suivi::{Avis, Suivi};
use wirelend::vue::{Tableau, Trafic, afficher, secours_possibles, secours_pret};
use wirelend::{App, Tray};

#[derive(Clone)]
enum Ordre {
    Mode(Mode),
    Source(usize),
    Sortie(usize),
    Demarrer,
    Arreter,
    Reprise,
    /// Passer sur la carte de secours.
    Secours,
    /// Revenir à la connexion principale.
    Principale,
    ChoisirSecours(usize),
    Veille,
    WifiAllume,
    Horloge,
    Notifications,
    Renommer(usize, String),
    Wifi(String, String, i32),
    Seuil(i32),
    OuvrirPort(String, i32, bool, usize),
    FermerPort(usize),
    RafraichirPorts,
    Quitter,
}

/// Après une ouverture de session, le réseau peut tarder : au-delà, on n'allume plus rien sans l'utilisateur.
const ATTENTE_REPRISE: Duration = Duration::from_secs(120);
const NOM_MAX: usize = 40;

thread_local! {
    static ICONE: RefCell<Option<Tray>> = const { RefCell::new(None) };
}

fn montrer(app: &App) {
    let _ = app.show();
    app.window().set_minimized(false);
}

pub fn lancer(reprise: bool) {
    let app = App::new().expect("ouverture de la fenêtre");
    let faible = app.as_weak();
    if !systeme::instance_unique(move || {
        let _ = faible.upgrade_in_event_loop(|a| montrer(&a));
    }) {
        return;
    }
    // Slint choisit la langue de Windows, mais pas la virgule décimale : la resélectionner règle les deux.
    let _ = slint::select_bundled_translation(&app.get_language());
    app.set_version(env!("CARGO_PKG_VERSION").into());
    let (tx, rx) = channel();
    relier(&app, &tx);
    let icone = Tray::new().expect("icône près de l'horloge");
    let (faible, t) = (app.as_weak(), tx.clone());
    icone.on_open(move || {
        if let Some(a) = faible.upgrade() {
            montrer(&a);
        }
    });
    icone.on_stop(move || {
        let _ = t.send(Ordre::Arreter);
    });
    let t = tx.clone();
    icone.on_quit(move || {
        let _ = t.send(Ordre::Quitter);
    });
    if reprise {
        // Lancée par Windows : pas de fenêtre, seulement l'icône.
        let _ = icone.show();
    } else {
        app.show().expect("affichage de la fenêtre");
    }
    ICONE.set(Some(icone));
    let faible = app.as_weak();
    app.window().on_close_requested(move || {
        if faible.upgrade().is_some_and(|a| a.get_active() && a.get_stay_in_tray()) {
            ICONE.with_borrow(|i| i.as_ref().map(Tray::show));
        } else {
            let _ = tx.send(Ordre::Quitter);
        }
        CloseRequestResponse::HideWindow
    });
    let faible = app.as_weak();
    std::thread::spawn(move || Travail::nouveau(faible, reprise).boucle(&rx));
    // La fenêtre suit la hauteur du contenu.
    let (faible, minuterie) = (app.as_weak(), slint::Timer::default());
    let mut hauteur = app.get_hauteur();
    minuterie.start(slint::TimerMode::Repeated, Duration::from_millis(50), move || {
        let Some(app) = faible.upgrade() else { return };
        if app.get_hauteur() != hauteur {
            hauteur = app.get_hauteur();
            app.window().set_size(LogicalSize::new(760.0, hauteur));
        }
    });
    slint::run_event_loop_until_quit().expect("boucle de la fenêtre");
    // Retire l'icône avant la fin du processus.
    ICONE.set(None);
}

fn relier(app: &App, tx: &Sender<Ordre>) {
    macro_rules! relier {
        ($($signal:ident($($a:ident),*) => $ordre:expr;)*) => {$({
            let tx = tx.clone();
            app.$signal(move |$($a),*| { let _ = tx.send($ordre); });
        })*};
    }
    relier! {
        on_choose_mode(wifi) => Ordre::Mode(if wifi { Mode::Wifi } else { Mode::Cable });
        on_choose_source(i) => Ordre::Source(i as usize);
        on_choose_output(i) => Ordre::Sortie(i as usize);
        on_start() => Ordre::Demarrer;
        on_stop() => Ordre::Arreter;
        on_use_backup() => Ordre::Secours;
        on_choose_backup(i) => Ordre::ChoisirSecours(i as usize);
        on_toggle_resume() => Ordre::Reprise;
        on_toggle_awake() => Ordre::Veille;
        on_toggle_hotspot() => Ordre::WifiAllume;
        on_toggle_tray() => Ordre::Horloge;
        on_toggle_notify() => Ordre::Notifications;
        on_rename(i, nom) => Ordre::Renommer(i as usize, nom.into());
        on_save_wifi(ssid, mdp, bande) => Ordre::Wifi(ssid.into(), mdp.into(), bande);
        on_set_threshold(go) => Ordre::Seuil(go);
        on_open_port(nom, numero, udp, cible) => Ordre::OuvrirPort(nom.into(), numero, udp, cible as usize);
        on_close_port(i) => Ordre::FermerPort(i as usize);
        on_refresh_ports() => Ordre::RafraichirPorts;
    }
}

#[derive(Clone, Default)]
struct Messages {
    erreur: String,
    wifi_invalide: bool,
    port_invalide: bool,
    ports_refuses: bool,
}

struct Travail {
    app: Weak<App>,
    t: Tableau,
    releve: Releve,
    retenue: Retenue,
    suivi: Suivi,
    messages: Messages,
    /// Connexion d'origine, quand le secours a pris le relais.
    principale: Option<String>,
    eveil: bool,
    dernier: Instant,
    enregistre: Instant,
    a_reprendre: Option<Instant>,
}

fn message(e: &::windows::core::Error) -> String {
    if e.message().is_empty() { format!("{:#010x}", e.code().0) } else { e.message() }
}

impl Travail {
    fn nouveau(app: Weak<App>, reprise: bool) -> Self {
        let d = systeme::dossier();
        let mut erreur = String::new();
        let reglages = charger(&d.join("reglages.json")).unwrap_or_else(|e| {
            erreur = e.to_string();
            Default::default()
        });
        let conso = charger(&d.join("donnees.json")).unwrap_or_else(|e| {
            erreur = e.to_string();
            Default::default()
        });
        Self {
            app,
            t: Tableau {
                etat: Default::default(),
                mode: if reprise { Mode::Wifi } else { Mode::Cable },
                source: String::new(),
                sortie: String::new(),
                trafic: Trafic::default(),
                reglages,
                conso,
                date: systeme::aujourdhui(),
            },
            releve: Releve::default(),
            retenue: Retenue::default(),
            suivi: Suivi::default(),
            messages: Messages { erreur, ..Default::default() },
            principale: None,
            eveil: false,
            dernier: Instant::now(),
            enregistre: Instant::now(),
            a_reprendre: reprise.then(Instant::now),
        }
    }

    fn boucle(mut self, ordres: &Receiver<Ordre>) {
        // Requis par les API réseau de Windows sur ce fil ; sans effet de bord si déjà fait.
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        loop {
            let automatique = self.relever();
            if !self.publier(automatique.is_some()) {
                return;
            }
            let ordre = match automatique {
                Some(o) => o,
                None => match ordres.recv_timeout(Duration::from_secs(1)) {
                    Ok(o) => o,
                    Err(RecvTimeoutError::Timeout) => continue,
                    Err(RecvTimeoutError::Disconnected) => return,
                },
            };
            if matches!(ordre, Ordre::Quitter) {
                self.noter_conso();
                let _ = slint::quit_event_loop();
                return;
            }
            self.messages = Messages::default();
            self.a_reprendre = None;
            if !matches!(ordre, Ordre::Mode(_) | Ordre::Source(_) | Ordre::Sortie(_) | Ordre::Seuil(_) | Ordre::Renommer(..)) {
                let _ = self.app.upgrade_in_event_loop(|a| {
                    a.set_error("".into());
                    a.set_busy(true);
                });
            }
            let avant = self.t.reglages.clone();
            if let Err(e) = self.executer(ordre) {
                self.messages.erreur = message(&e);
            }
            if self.t.reglages != avant
                && let Err(e) = enregistrer(&systeme::dossier().join("reglages.json"), &self.t.reglages)
            {
                self.messages.erreur = e.to_string();
            }
        }
    }

    /// Relève l'état, donne les avis, et rend l'action que l'appli décide seule.
    fn relever(&mut self) -> Option<Ordre> {
        let maintenant = Instant::now();
        let partageait = self.t.etat.partage().is_some();
        match self.releve.lire(&self.t.source, partageait) {
            Ok(e) => self.t.etat = e,
            Err(e) => self.messages.erreur = message(&e),
        }
        self.retenue.appliquer(&mut self.t.etat, maintenant);
        for c in &mut self.t.etat.clients {
            if let Some(n) = self.t.reglages.noms.get(&texte_mac(&c.mac)) {
                c.nom = Some(n.clone());
            }
        }
        self.t.date = systeme::aujourdhui();
        let partage = self.t.etat.partage();
        let mut avis = vec![];
        if let Some(m) = partage {
            self.t.mode = m;
            if self.t.source.is_empty() {
                self.t.source = self.t.etat.choisir_source("").map(|c| c.guid.clone()).unwrap_or_default();
            }
            // Câble débranché : les compteurs ne sont pas relevés.
            if self.t.etat.octets != (0, 0) {
                let nouveaux = self.t.trafic.relever(self.t.etat.octets, (maintenant - self.dernier).as_secs_f32());
                if nouveaux > 0 {
                    self.t.conso.ajouter(self.t.date, nouveaux);
                }
            }
            if self.t.conso.seuil_franchi(self.t.date, self.t.reglages.seuil_go) {
                avis.push(Avis::Seuil(self.t.reglages.seuil_go));
                self.noter_conso();
            }
        } else {
            self.t.trafic = Trafic::default();
            self.principale = None;
        }
        self.dernier = maintenant;
        if maintenant - self.enregistre > Duration::from_secs(60) || partageait && partage.is_none() {
            self.noter_conso();
        }
        let eveil = partage.is_some() && self.t.reglages.veille;
        if eveil != self.eveil {
            systeme::empecher_veille(eveil);
            self.eveil = eveil;
        }

        avis.extend(self.suivi.relever(partage.is_some(), self.t.phase(), &self.t.etat.clients, maintenant));
        let mut ordre = None;
        // Par câble, changer de source demande une autorisation : c'est à l'utilisateur de cliquer.
        if partage == Some(Mode::Wifi) {
            let secours = secours_pret(&self.t.etat, &self.t.reglages, &self.t.source).map(|c| c.nom.clone());
            if let Some(nom) = secours.filter(|_| self.suivi.en_panne(maintenant)) {
                avis.retain(|a| *a != Avis::Coupure);
                avis.push(Avis::Secours(nom));
                ordre = Some(Ordre::Secours);
            } else if let Some(p) = &self.principale {
                let ok = self.t.etat.sources().iter().any(|c| c.guid == *p && c.internet);
                if self.suivi.retour_possible(ok, maintenant) {
                    ordre = Some(Ordre::Principale);
                }
            }
        }
        if let Some(debut) = self.a_reprendre {
            if partage.is_some() || debut.elapsed() > ATTENTE_REPRISE {
                self.a_reprendre = None;
            } else if self.t.etat.wifi_possible && self.t.etat.choisir_source(&self.t.source).is_some_and(|c| c.internet) {
                self.a_reprendre = None;
                ordre = Some(Ordre::Demarrer);
            }
        }
        if self.t.reglages.notifications {
            self.notifier(avis);
        }
        ordre
    }

    fn notifier(&self, avis: Vec<Avis>) {
        for a in avis {
            let (genre, detail) = match a {
                Avis::Coupure => (0, String::new()),
                Avis::Retour => (1, String::new()),
                Avis::Appareil(n) => (2, n),
                Avis::Secours(n) => (3, n),
                Avis::Seuil(go) => (4, go.to_string()),
            };
            let _ = self.app.upgrade_in_event_loop(move |a| {
                // Fenêtre à l'écran : elle le montre déjà. Le seuil, lui, n'est annoncé qu'une fois.
                if genre == 4 || !a.window().is_visible() || a.window().is_minimized() {
                    // Notifications coupées dans Windows : rien à faire de plus.
                    let _ = systeme::notifier(&a.invoke_note_title(genre), &a.invoke_note_text(genre, detail.into()));
                }
            });
        }
    }

    fn noter_conso(&mut self) {
        self.enregistre = Instant::now();
        if let Err(e) = enregistrer(&systeme::dossier().join("donnees.json"), &self.t.conso) {
            self.messages.erreur = e.to_string();
        }
    }

    /// Faux quand la fenêtre n'existe plus.
    fn publier(&self, occupe: bool) -> bool {
        let (t, m) = (self.t.clone(), self.messages.clone());
        self.app
            .upgrade_in_event_loop(move |a| {
                afficher(&a, &t);
                a.set_error(m.erreur.into());
                a.set_wifi_invalid(m.wifi_invalide);
                a.set_port_invalid(m.port_invalide);
                a.set_ports_refused(m.ports_refuses);
                a.set_busy(occupe);
                ICONE.with_borrow(|i| {
                    let Some(i) = i else { return };
                    i.set_active(a.get_active());
                    i.set_who(a.get_client_names());
                    i.set_usage(a.get_usage_text());
                    // Fenêtre fermée, l'icône est le seul accès à l'appli.
                    let _ = if a.get_active() && a.get_stay_in_tray() || !a.window().is_visible() { i.show() } else { i.hide() };
                });
            })
            .is_ok()
    }

    fn executer(&mut self, ordre: Ordre) -> Result<()> {
        let src = self.t.etat.choisir_source(&self.t.source).map(|c| c.guid.clone()).unwrap_or_default();
        match ordre {
            Ordre::Mode(m) => self.t.mode = m,
            Ordre::Source(i) => self.t.source = self.t.etat.sources().get(i).map(|c| c.guid.clone()).unwrap_or_default(),
            Ordre::Sortie(i) => self.t.sortie = self.t.etat.sorties(&src).get(i).map(|c| c.guid.clone()).unwrap_or_default(),
            Ordre::Demarrer => self.demarrer(src)?,
            Ordre::Arreter => match self.t.etat.partage() {
                Some(Mode::Wifi) => self.releve.wifi(false)?,
                Some(Mode::Cable) => {
                    let fait = systeme::eleve("--ics-stop")?;
                    if fait != Fait::Refuse {
                        self.retenue.oublier();
                    }
                }
                None => {}
            },
            Ordre::Secours => {
                if let Some(g) = secours_pret(&self.t.etat, &self.t.reglages, &src).map(|c| c.guid.clone()) {
                    let principale = self.principale.clone().unwrap_or(src);
                    self.changer_source(g)?;
                    self.principale = Some(principale);
                }
            }
            Ordre::Principale => {
                if let Some(p) = self.principale.take() {
                    self.changer_source(p)?;
                }
            }
            Ordre::ChoisirSecours(i) => {
                let l = secours_possibles(&self.t.etat, &self.t.reglages);
                self.t.reglages.secours = i.checked_sub(1).and_then(|i| l.get(i).cloned());
            }
            Ordre::Reprise if self.t.mode == Mode::Wifi => systeme::regler_reprise_wifi(!self.t.etat.reprise_wifi)?,
            Ordre::Reprise => {
                systeme::eleve(if self.t.etat.reprise_cable { "--ics-resume 0" } else { "--ics-resume 1" })?;
            }
            Ordre::Veille => self.t.reglages.veille ^= true,
            Ordre::Horloge => self.t.reglages.horloge ^= true,
            Ordre::Notifications => self.t.reglages.notifications ^= true,
            Ordre::WifiAllume => {
                systeme::garder_wifi(!self.t.reglages.wifi_allume)?;
                self.t.reglages.wifi_allume ^= true;
            }
            Ordre::Renommer(i, nom) => {
                if let Some(c) = self.t.etat.clients.get(i) {
                    let (mac, nom) = (texte_mac(&c.mac), nom.trim().chars().take(NOM_MAX).collect::<String>());
                    // Nom vide : retour au nom donné par Windows.
                    if nom.is_empty() { self.t.reglages.noms.remove(&mac) } else { self.t.reglages.noms.insert(mac, nom) };
                }
            }
            Ordre::Wifi(ssid, mdp, bande) => {
                if wifi_valide(&ssid, &mdp) {
                    self.releve.configurer_wifi(&ssid, &mdp, bande)?;
                } else {
                    self.messages.wifi_invalide = true;
                }
            }
            Ordre::Seuil(go) => self.t.reglages.seuil_go = go.clamp(0, 1_000_000) as u32,
            Ordre::OuvrirPort(nom, numero, udp, cible) => {
                let mut l = self.t.reglages.ports.clone();
                let numero = u16::try_from(numero).ok().filter(|n| *n != 0 && !l.iter().any(|p| p.numero == *n && p.udp == udp));
                let client = self.t.etat.clients.get(cible).and_then(|c| Some((texte_mac(&c.mac), c.ip?)));
                let (Some(numero), Some((mac, ip))) = (numero, client) else {
                    self.messages.port_invalide = true;
                    return Ok(());
                };
                let nom: String = nom.trim().chars().take(NOM_MAX).collect();
                l.push(Port { nom: if nom.is_empty() { format!("Port {numero}") } else { nom }, numero, udp, mac, ip });
                self.poser_ports(l, &src)?;
            }
            Ordre::FermerPort(i) => {
                let mut l = self.t.reglages.ports.clone();
                if i < l.len() {
                    l.remove(i);
                    self.poser_ports(l, &src)?;
                }
            }
            Ordre::RafraichirPorts => {
                let mut l = self.t.reglages.ports.clone();
                for p in &mut l {
                    if let Some(ip) = self.t.etat.clients.iter().find(|c| texte_mac(&c.mac) == p.mac).and_then(|c| c.ip) {
                        p.ip = ip;
                    }
                }
                self.poser_ports(l, &src)?;
            }
            Ordre::Quitter => {}
        }
        Ok(())
    }

    fn demarrer(&mut self, src: String) -> Result<()> {
        if self.t.mode == Mode::Wifi {
            self.t.source = src;
            // Absent des anciennes versions de Windows : le point d'accès marche quand même.
            let _ = systeme::garder_wifi(self.t.reglages.wifi_allume);
            return self.releve.wifi(true);
        }
        let Some(o) = self.t.etat.choisir_sortie(&self.t.sortie, &src).map(|c| c.guid.clone()) else { return Ok(()) };
        let fait = systeme::eleve(&format!("--ics-start {src} {o}{}", systeme::texte_ports(&self.t.reglages.ports)))?;
        if fait != Fait::Refuse {
            self.t.source = src;
        }
        self.messages.ports_refuses = fait == Fait::PortsRefuses;
        Ok(())
    }

    fn changer_source(&mut self, guid: String) -> Result<()> {
        if self.t.etat.partage() == Some(Mode::Wifi) {
            self.releve.wifi(false)?;
            // Le gestionnaire de Windows est lié à une connexion : en prendre un pour la nouvelle.
            self.releve.lire(&guid, true)?;
            self.t.source = guid;
            self.releve.wifi(true)?;
        } else {
            self.demarrer(guid)?;
        }
        self.suivi.source_changee();
        Ok(())
    }

    /// Garde la nouvelle liste, après l'avoir appliquée si un partage par câble tourne.
    fn poser_ports(&mut self, l: Vec<Port>, src: &str) -> Result<()> {
        if self.t.etat.partage() == Some(Mode::Cable) {
            match systeme::eleve(&format!("--ics-ports {src}{}", systeme::texte_ports(&l)))? {
                Fait::Oui => {}
                Fait::Refuse => return Ok(()),
                Fait::PortsRefuses => {
                    self.messages.ports_refuses = true;
                    // Retirer doit rester possible même si Windows refuse les autres.
                    if l.len() >= self.t.reglages.ports.len() {
                        return Ok(());
                    }
                }
            }
        }
        self.t.reglages.ports = l;
        Ok(())
    }
}
