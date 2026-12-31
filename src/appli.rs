//! Relie la fenêtre et l'icône au fil qui relève l'état et exécute les actions.
use crate::client::Client;
use crate::garde::{self, Garde};
use crate::windows::{self as systeme, Fait, Releve};
use slint::{CloseRequestResponse, ComponentHandle, LogicalSize, Weak};
use std::cell::RefCell;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};
use ::windows::Win32::System::Com::{COINIT_MULTITHREADED, CoInitializeEx};
use ::windows::core::Result;
use wirelend::diagnostic::Verdict;
use wirelend::dialogue::Action;
use wirelend::etat::{Mode, PASSERELLE, Retenue, texte_mac, wifi_valide};
use wirelend::lien::{self, Decision, Demande, Ecoute, Hote, Quoi, ecouter};
use wirelend::memoire::{Associations, Conso, Dernier, Port, Reglages, charger, enregistrer};
use wirelend::suivi::{Avis, Suivi};
use wirelend::vue::{Tableau, Trafic, VueClient, VueHote, afficher, libelle, secours_possibles, secours_pret};
use wirelend::{App, Phase, Tray};

#[derive(Clone)]
enum Ordre {
    Mode(Mode),
    Source(usize),
    Sortie(usize),
    Demarrer,
    Arreter,
    Demarrage,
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
    // PC qui partage : appareils associés
    Repondre,
    MontrerCode,
    CacherCode,
    DissocierAppareil(usize),
    Reponse(bool),
    // PC client
    Reparer,
    Associer(String),
    Dissocier,
    DemanderSecours,
    DemanderPort(String, i32, bool),
    AnnulerDemande,
    Quitter,
}

impl Ordre {
    /// Peut durer ou ouvrir l'invite de Windows : la fenêtre montre l'attente.
    fn long(&self) -> bool {
        use Ordre::*;
        matches!(self, Demarrer | Arreter | Secours | Principale | WifiAllume | Wifi(..) | OuvrirPort(..) | FermerPort(_) | RafraichirPorts | Repondre | MontrerCode | Reponse(true) | Reparer)
    }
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
    let t = tx.clone();
    garde::ecouter_quitter(move || {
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
        if faible.upgrade().is_some_and(|a| (a.get_active() || a.get_client()) && a.get_stay_in_tray()) {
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
        on_toggle_autostart() => Ordre::Demarrage;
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
        on_toggle_answering() => Ordre::Repondre;
        on_show_code() => Ordre::MontrerCode;
        on_hide_code() => Ordre::CacherCode;
        on_unpair_device(i) => Ordre::DissocierAppareil(i as usize);
        on_answer(oui) => Ordre::Reponse(oui);
        on_repair() => Ordre::Reparer;
        on_pair(code) => Ordre::Associer(code.into());
        on_unpair() => Ordre::Dissocier;
        on_ask_backup() => Ordre::DemanderSecours;
        on_ask_port(nom, numero, udp) => Ordre::DemanderPort(nom.into(), numero, udp);
        on_cancel_request() => Ordre::AnnulerDemande;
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
    client: Option<Client>,
    conso_client: Conso,
    associations: Associations,
    hote: Arc<Mutex<Hote>>,
    ecoute: Option<Ecoute>,
    /// Dernière demande annoncée.
    annoncee: u32,
    /// Processus qui coupera le partage si l'appli ne le fait pas.
    garde: Option<Garde>,
    /// Couper a échoué une fois : quitter quand même la prochaine.
    forcer: bool,
}

fn verrou(h: &Mutex<Hote>) -> MutexGuard<'_, Hote> {
    h.lock().unwrap_or_else(|e| e.into_inner())
}

fn message(e: &::windows::core::Error) -> String {
    if e.message().is_empty() { format!("{:#010x}", e.code().0) } else { e.message() }
}

impl Travail {
    fn nouveau(app: Weak<App>, reprise: bool) -> Self {
        let d = systeme::dossier();
        let mut erreur = String::new();
        macro_rules! charge {
            ($f:expr) => {
                charger(&d.join($f)).unwrap_or_else(|e| {
                    erreur = e.to_string();
                    Default::default()
                })
            };
        }
        let (reglages, conso, conso_client): (Reglages, Conso, Conso) = (charge!("reglages.json"), charge!("donnees.json"), charge!("donnees-client.json"));
        let associations: Associations = charge!("associations.json");
        let dernier = reglages.dernier.clone().filter(|_| reprise);
        let hote = Arc::new(Mutex::new(Hote::nouveau(Default::default(), associations.appareils.clone())));
        Self {
            app,
            t: Tableau {
                etat: Default::default(),
                mode: if dernier.as_ref().is_some_and(|d| d.wifi) { Mode::Wifi } else { Mode::Cable },
                source: dernier.as_ref().map(|d| d.source.clone()).unwrap_or_default(),
                sortie: dernier.as_ref().map(|d| d.sortie.clone()).unwrap_or_default(),
                trafic: Trafic::default(),
                reglages,
                conso,
                date: systeme::aujourdhui(),
                client: None,
                hote: VueHote::default(),
            },
            releve: Releve::default(),
            retenue: Retenue::default(),
            suivi: Suivi::default(),
            messages: Messages { erreur, ..Default::default() },
            principale: None,
            eveil: false,
            dernier: Instant::now(),
            enregistre: Instant::now(),
            a_reprendre: dernier.map(|_| Instant::now()),
            client: None,
            conso_client,
            associations,
            hote,
            ecoute: None,
            annoncee: 0,
            garde: None,
            forcer: false,
        }
    }

    fn boucle(mut self, ordres: &Receiver<Ordre>) {
        // Requis par les API réseau de Windows sur ce fil ; sans effet de bord si déjà fait.
        let _ = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
        // Tenu par ce fil : quand il s'arrête, le gardien coupe le partage.
        if let Err(e) = garde::signaler_vie() {
            self.messages.erreur = message(&e);
        }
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
                let _ = self.app.upgrade_in_event_loop(|a| a.set_busy(true));
                match self.couper() {
                    Err(e) if !self.forcer => {
                        // Ne pas laisser croire que c'est coupé.
                        self.forcer = true;
                        self.messages.erreur = message(&e);
                        let _ = self.app.upgrade_in_event_loop(|a| montrer(&a));
                        continue;
                    }
                    _ => {
                        let _ = slint::quit_event_loop();
                        return;
                    }
                }
            }
            self.forcer = false;
            self.messages = Messages::default();
            self.a_reprendre = None;
            if ordre.long() {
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
        let etait_client = self.t.client.is_some();
        self.suivre_client();
        if etait_client != self.t.client.is_some() {
            self.t.trafic = Trafic::default();
            self.suivi = Suivi::default();
        }
        if self.t.client.is_some() {
            let nouveaux = self.t.trafic.relever(self.t.etat.octets, (maintenant - self.dernier).as_secs_f32());
            if nouveaux > 0 {
                self.conso_client.ajouter(self.t.date, nouveaux);
            }
            if self.conso_client.seuil_franchi(self.t.date, self.t.reglages.seuil_go) {
                avis.push(Avis::Seuil(self.t.reglages.seuil_go));
                self.noter_conso();
            }
        } else if let Some(m) = partage {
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

        let phase = match &self.t.client {
            Some(c) if matches!(c.verdict, Verdict::Ok | Verdict::EnCours) => Phase::Sharing,
            Some(_) => Phase::Broken,
            None => self.t.phase(),
        };
        avis.extend(self.suivi.relever(partage.is_some() || self.t.client.is_some(), phase, &self.t.etat.clients, maintenant));
        avis.extend(self.suivre_hote(partage, maintenant));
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
            // La même carte qu'avant, et rien d'autre : sinon c'est à l'utilisateur de choisir.
            let meme = self.t.etat.choisir_source(&self.t.source).is_some_and(|c| c.guid == self.t.source);
            if partage.is_some() || self.t.client.is_some() || debut.elapsed() > ATTENTE_REPRISE {
                self.a_reprendre = None;
            } else if meme && self.t.phase() == Phase::Ready {
                self.a_reprendre = None;
                ordre = Some(Ordre::Demarrer);
            }
        }
        if self.t.reglages.notifications {
            self.notifier(avis);
        }
        ordre
    }

    /// Mesures, dialogue et données quand ce PC est client.
    fn suivre_client(&mut self) {
        let Some(c) = self.t.etat.client() else {
            self.client = None;
            self.t.client = None;
            return;
        };
        let cle = (c.guid.clone(), c.dns_fixe);
        if self.client.as_ref().is_none_or(|c| c.cle != cle) {
            self.client = Some(Client::nouveau(cle, self.associations.hote.clone()));
        }
        let Some(client) = &self.client else { return };
        let (releve, dialogue) = (client.releve(), client.dialogue.etat());
        if !dialogue.en_cours && dialogue.hote != self.associations.hote {
            self.associations.hote = dialogue.hote.clone();
            self.noter_associations();
        }
        self.t.client = Some(VueClient { mesures: releve.mesures, verdict: releve.verdict, hote: releve.hote, dialogue, conso: self.conso_client.clone() });
    }

    /// Répond aux appareils associés tant que le partage tourne, et annonce leurs demandes.
    fn suivre_hote(&mut self, partage: Option<Mode>, maintenant: Instant) -> Option<Avis> {
        let mut h = verrou(&self.hote);
        h.perimer(maintenant);
        let src = self.t.etat.choisir_source(&self.t.source);
        h.vue = lien::Vue {
            nom: systeme::mon_nom(),
            source: src.map(|c| libelle(c).into()).unwrap_or_default(),
            internet: src.is_some_and(|c| c.internet),
            octets_mois: self.t.conso.mois(self.t.date).iter().sum(),
            seuil_go: self.t.reglages.seuil_go,
            secours: secours_pret(&self.t.etat, &self.t.reglages, src.map_or("", |c| &c.guid)).map(|c| c.nom.clone()),
            ports: partage == Some(Mode::Cable),
        };
        self.t.hote = VueHote { code: h.code().unwrap_or_default().into(), demande: h.demande.clone(), appareils: h.appareils.clone() };
        // L'adresse du partage n'existe que carte branchée.
        let utile = partage.is_some() && self.t.reglages.repondre && self.t.etat.cartes.iter().any(|c| c.partagee) && (!h.appareils.is_empty() || h.code().is_some());
        let nouvelle = h.demande.clone().filter(|d| d.id != self.annoncee);
        drop(h);
        if !utile {
            self.ecoute = None;
        } else if self.ecoute.is_none() {
            // Adresse pas encore prête : nouvel essai au relevé suivant.
            self.ecoute = ecouter(PASSERELLE, lien::PORT, self.hote.clone()).ok();
        }
        if self.t.hote.appareils != self.associations.appareils {
            self.associations.appareils = self.t.hote.appareils.clone();
            self.noter_associations();
        }
        let d = nouvelle?;
        self.annoncee = d.id;
        // Une réponse est attendue sous deux minutes : la fenêtre revient à l'écran.
        let _ = self.app.upgrade_in_event_loop(|a| montrer(&a));
        Some(Avis::Demande(self.t.hote.appareils.iter().find(|a| a.id == d.de).map(|a| a.nom.clone()).unwrap_or_default()))
    }

    fn noter_associations(&mut self) {
        if let Err(e) = enregistrer(&systeme::dossier().join("associations.json"), &self.associations) {
            self.messages.erreur = e.to_string();
        }
    }

    fn notifier(&self, avis: Vec<Avis>) {
        let client = self.t.client.is_some();
        for a in avis {
            let (genre, detail) = match a {
                Avis::Coupure if client => (5, String::new()),
                Avis::Retour if client => (6, String::new()),
                Avis::Demande(n) => (7, n),
                Avis::Coupure => (0, String::new()),
                Avis::Retour => (1, String::new()),
                Avis::Appareil(n) => (2, n),
                Avis::Secours(n) => (3, n),
                Avis::Seuil(go) => (4, go.to_string()),
            };
            let _ = self.app.upgrade_in_event_loop(move |a| {
                // Fenêtre à l'écran : elle le montre déjà. Le seuil, lui, n'est annoncé qu'une fois.
                if matches!(genre, 4 | 7) || !a.window().is_visible() || a.window().is_minimized() {
                    // Notifications coupées dans Windows : rien à faire de plus.
                    let _ = systeme::notifier(&a.invoke_note_title(genre), &a.invoke_note_text(genre, detail.into()));
                }
            });
        }
    }

    fn noter_conso(&mut self) {
        self.enregistre = Instant::now();
        for (f, c) in [("donnees.json", &self.t.conso), ("donnees-client.json", &self.conso_client)] {
            // Rien à noter : pas de fichier vide.
            if *c != Conso::default()
                && let Err(e) = enregistrer(&systeme::dossier().join(f), c)
            {
                self.messages.erreur = e.to_string();
            }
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
                    i.set_headline(a.get_tray_text());
                    i.set_usage(a.get_usage_text());
                    // Fenêtre fermée, l'icône est le seul accès à l'appli.
                    let _ = if (a.get_active() || a.get_client()) && a.get_stay_in_tray() || !a.window().is_visible() { i.show() } else { i.hide() };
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
            Ordre::Demarrer => {
                if self.demarrer(src)? {
                    let sortie = self.t.etat.choisir_sortie(&self.t.sortie, &self.t.source).map(|c| c.guid.clone()).unwrap_or_default();
                    self.t.reglages.dernier = Some(Dernier { wifi: self.t.mode == Mode::Wifi, source: self.t.source.clone(), sortie });
                }
            }
            Ordre::Arreter => {
                if self.couper()? {
                    self.t.reglages.dernier = None;
                }
            }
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
            Ordre::Demarrage => systeme::regler_demarrage(!self.t.etat.demarrage)?,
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
            Ordre::Repondre if self.t.reglages.repondre => {
                self.t.reglages.repondre = false;
                verrou(&self.hote).retirer_code();
            }
            Ordre::Repondre => self.t.reglages.repondre = self.ouvrir_pare_feu()?,
            Ordre::MontrerCode => {
                if self.ouvrir_pare_feu()? {
                    self.t.reglages.repondre = true;
                    let _ = verrou(&self.hote).proposer_code();
                }
            }
            Ordre::CacherCode => verrou(&self.hote).retirer_code(),
            Ordre::DissocierAppareil(i) => {
                let mut h = verrou(&self.hote);
                if let Some(id) = h.appareils.get(i).map(|a| a.id) {
                    h.dissocier(id);
                }
            }
            Ordre::Reponse(oui) => {
                // Celle qui est à l'écran, pas une autre arrivée entre-temps.
                let Some(d) = self.t.hote.demande.clone() else { return Ok(()) };
                // Annulée ou périmée pendant qu'on lisait : rien à faire.
                if verrou(&self.hote).demande.as_ref().is_none_or(|q| q.id != d.id) {
                    return Ok(());
                }
                let r = if oui { self.accepter(&d) } else { Ok(Decision::Refusee) };
                verrou(&self.hote).decider(d.id, *r.as_ref().unwrap_or(&Decision::Echec));
                r?;
            }
            Ordre::Reparer => {
                if let Some(g) = self.t.etat.client().map(|c| c.guid.clone())
                    && systeme::eleve(&format!("--client-repair {g}"))? == Fait::Oui
                {
                    // Mesure et dialogue repartent de zéro.
                    self.client = None;
                }
            }
            Ordre::Associer(code) => self.dire(Action::Associer(code)),
            Ordre::Dissocier => self.dire(Action::Dissocier),
            Ordre::DemanderSecours => self.dire(Action::Demander(Quoi::Secours)),
            Ordre::DemanderPort(nom, numero, udp) => {
                if let Ok(numero) = u16::try_from(numero) {
                    self.dire(Action::Demander(Quoi::Port { nom, numero, udp }));
                }
            }
            Ordre::AnnulerDemande => self.dire(Action::Annuler),
            Ordre::Quitter => {}
        }
        Ok(())
    }

    fn dire(&self, a: Action) {
        if let Some(c) = &self.client {
            c.dialogue.agir(a);
        }
    }

    /// Faux si l'utilisateur refuse l'autorisation.
    fn ouvrir_pare_feu(&self) -> Result<bool> {
        Ok(systeme::pare_feu_ouvert() || systeme::eleve("--pair 1")? == Fait::Oui)
    }

    /// Fait ce que l'appareil demande, par le même chemin qu'un clic ici.
    fn accepter(&mut self, d: &Demande) -> Result<Decision> {
        let fait = match &d.quoi {
            Quoi::Secours => {
                let avant = self.t.source.clone();
                self.executer(Ordre::Secours)?;
                self.t.source != avant
            }
            Quoi::Port { nom, numero, udp } => {
                let Some(i) = self.t.etat.clients.iter().position(|c| c.ip == Some(d.ip)) else { return Ok(Decision::Echec) };
                let avant = self.t.reglages.ports.len();
                self.executer(Ordre::OuvrirPort(nom.clone(), i32::from(*numero), *udp, i))?;
                self.t.reglages.ports.len() > avant
            }
        };
        Ok(if fait { Decision::Acceptee } else { Decision::Echec })
    }

    /// Arrête le partage en cours, quel qu'en soit l'auteur. Faux si l'utilisateur refuse l'autorisation.
    fn couper(&mut self) -> Result<bool> {
        let garde = self.garde.take().filter(Garde::vit);
        match (self.t.etat.partage(), garde) {
            (Some(Mode::Wifi), garde) => {
                // En cas d'échec, le gardien réessaiera quand l'appli s'arrêtera.
                if let Err(e) = self.releve.wifi(false) {
                    self.garde = garde;
                    return Err(e);
                }
                if let Some(g) = garde {
                    g.laisser();
                }
            }
            (_, Some(g)) => g.couper()?,
            // Démarré ailleurs, ou par une version précédente.
            (Some(Mode::Cable), None) if systeme::eleve("--ics-stop")? == Fait::Refuse => return Ok(false),
            _ => {}
        }
        self.retenue.oublier();
        Ok(true)
    }

    /// Le nouveau gardien prend la suite de l'ancien, qui ne doit plus rien couper.
    fn confier(&mut self, g: Option<Garde>) {
        if let Some(g) = g
            && let Some(ancien) = self.garde.replace(g)
        {
            ancien.laisser();
        }
    }

    /// Faux si le partage n'a pas démarré, faute de carte ou d'autorisation.
    fn demarrer(&mut self, src: String) -> Result<bool> {
        if self.t.mode == Mode::Wifi {
            self.t.source = src;
            // Absent des anciennes versions de Windows : le point d'accès marche quand même.
            let _ = systeme::garder_wifi(self.t.reglages.wifi_allume);
            self.releve.wifi(true)?;
            let g = Garde::wifi()?;
            self.confier(g);
            return Ok(true);
        }
        let Some(o) = self.t.etat.choisir_sortie(&self.t.sortie, &src).map(|c| c.guid.clone()) else { return Ok(false) };
        let (fait, g) = Garde::cable(&src, &o, &systeme::texte_ports(&self.t.reglages.ports))?;
        self.confier(g);
        if fait != Fait::Refuse {
            self.t.source = src;
        }
        self.messages.ports_refuses = fait == Fait::PortsRefuses;
        Ok(fait != Fait::Refuse)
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
