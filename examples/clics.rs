//! Essai de l'interface par de vrais clics et frappes, avec un relevé au milieu de la saisie. Écran X requis.
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition};
use std::{cell::RefCell, rc::Rc};
use wirelend::App;
use wirelend::diagnostic::Verdict;
use wirelend::etat::{Carte, Client, Etat, Mode, PASSERELLE};
use wirelend::lien::{Appareil, Demande, Quoi};
use wirelend::memoire::{Conso, Date, Reglages};
use wirelend::vue::{Tableau, Trafic, VueClient, VueHote, afficher};

fn main() {
    let app = App::new().unwrap();
    slint::select_bundled_translation("fr").unwrap();
    app.set_details(true);
    let wifi = Carte { guid: "w".into(), nom: "Wi-Fi".into(), wifi: true, branchee: true, sur_reseau: true, internet: true, ..Default::default() };
    let eth = Carte { guid: "e".into(), nom: "Ethernet".into(), ethernet: true, branchee: true, partagee: true, ..Default::default() };
    let client = |nom: &str, n| Client { nom: Some(nom.into()), ip: Some([192, 168, 137, n].into()), mac: vec![n], ..Default::default() };
    let mut t = Tableau {
        etat: Etat { cartes: vec![wifi, eth], service_actif: true, clients: vec![client("A", 2), client("B", 3)], ..Default::default() },
        mode: Mode::Cable,
        source: "w".into(),
        sortie: String::new(),
        trafic: Trafic::default(),
        reglages: Reglages::default(),
        conso: Conso::default(),
        date: Date { annee: 2026, mois: 12, jour: 28 },
        client: None,
        hote: Default::default(),
    };
    afficher(&app, &t);
    app.show().unwrap();
    let vus = Rc::new(RefCell::new(Vec::<String>::new()));
    macro_rules! noter {
        ($($s:ident |$($a:ident),*|;)*) => {$({ let v = vus.clone(); app.$s(move |$($a),*| v.borrow_mut().push([stringify!($s).to_string() $(, $a.to_string())*].join(" "))); })*};
    }
    noter! { on_rename |i, nom|; on_open_port |nom, numero, udp, cible|; on_set_threshold |go|; on_toggle_awake | |; on_stop | |; on_answer |oui|; on_pair |code|; on_repair | |; on_start | |; }
    let (faible, mut etape) = (app.as_weak(), 0);
    let minuterie = slint::Timer::default();
    minuterie.start(slint::TimerMode::Repeated, std::time::Duration::from_millis(150), move || {
        let app = faible.unwrap();
        let clic = |x, y| {
            let (position, button) = (LogicalPosition::new(x, y), PointerEventButton::Left);
            for e in [WindowEvent::PointerMoved { position }, WindowEvent::PointerPressed { position, button }, WindowEvent::PointerReleased { position, button }] {
                app.window().dispatch_event(e);
            }
        };
        let taper = |s: &str| {
            for c in s.chars() {
                app.window().dispatch_event(WindowEvent::KeyPressed { text: c.into() });
                app.window().dispatch_event(WindowEvent::KeyReleased { text: c.into() });
            }
        };
        let entree = char::from(Key::Return).to_string();
        match etape {
            // Renommer le second appareil, un troisième arrivant pendant la saisie.
            0 => clic(700.0, 343.0 + 44.0 + 28.0 + 36.0 + 18.0),
            1 => taper("Sal"),
            2 => {
                t.etat.clients.push(client("C", 4));
                afficher(&app, &t);
            }
            3 => taper("on"),
            4 => taper(&entree),
            // Onglet Ports : numéro puis bouton.
            5 => app.set_tab(3),
            6 => clic(250.0, 343.0 + 44.0 + 28.0 + 12.0 + 16.0),
            7 => taper("8000"),
            8 => clic(690.0, 343.0 + 44.0 + 28.0 + 12.0 + 16.0),
            // Données : seuil.
            9 => app.set_tab(2),
            10 => clic(650.0, 343.0 + 44.0 + 24.0),
            11 => taper("5"),
            // Réglages : l'interrupteur, et rien ne traverse vers « Arrêter le partage ».
            12 => app.set_settings(true),
            13 => clic(708.0, 230.0),
            14 => clic(600.0, 300.0),
            // Demande reçue : Autoriser, par-dessus tout le reste.
            15 => {
                app.set_settings(false);
                let a = Appareil::default();
                t.hote = VueHote { demande: Some(Demande::nouvelle(1, &a, [192, 168, 137, 2].into(), Quoi::Secours)), appareils: vec![a], ..Default::default() };
                afficher(&app, &t);
            }
            16 => {
                let (x, y) = ((760.0 + 470.0) / 2.0 - 60.0, (app.get_hauteur() - 230.0) / 2.0 + 190.0);
                clic(x, y);
            }
            // Ce PC devient client : saisir le code, un relevé au milieu, puis réparer.
            17 => {
                t.hote = VueHote::default();
                let c = &mut t.etat.cartes[1];
                (c.partagee, c.index, c.passerelle, c.ip) = (false, 7, Some(PASSERELLE), Some([192, 168, 137, 24].into()));
                t.etat.sortie_index = 7;
                t.client = Some(VueClient { verdict: Verdict::Ok, ..Default::default() });
                app.set_client_tab(2);
                afficher(&app, &t);
            }
            18 => clic(100.0, 343.0 + 44.0 + 52.0 + 16.0),
            19 => taper("481"),
            20 => afficher(&app, &t),
            21 => taper("926"),
            22 => clic(230.0, 343.0 + 44.0 + 52.0 + 16.0),
            23 => app.set_client_tab(0),
            24 => clic(660.0, 343.0 + 44.0 + 154.0 + 16.0),
            // À la place du bouton « Arrêter le partage », absent chez un client.
            25 => clic(660.0, 300.0),
            26 => {
                assert_eq!(*vus.borrow(), ["on_rename 1 Salon", "on_open_port  8000 false 0", "on_set_threshold 5", "on_toggle_awake", "on_answer true", "on_pair 481926", "on_repair"]);
                println!("clics : ok");
                slint::quit_event_loop().unwrap();
            }
            _ => {}
        }
        etape += 1;
    });
    app.run().unwrap();
}
