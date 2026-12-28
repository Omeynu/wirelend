//! Essai de l'interface par de vrais clics et frappes, avec un relevé au milieu de la saisie. Écran X requis.
use slint::platform::{Key, PointerEventButton, WindowEvent};
use slint::{ComponentHandle, LogicalPosition};
use std::{cell::RefCell, rc::Rc};
use wirelend::App;
use wirelend::etat::{Carte, Client, Etat, Mode};
use wirelend::memoire::{Conso, Date, Reglages};
use wirelend::vue::{Tableau, Trafic, afficher};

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
    };
    afficher(&app, &t);
    app.show().unwrap();
    let vus = Rc::new(RefCell::new(Vec::<String>::new()));
    macro_rules! noter {
        ($($s:ident |$($a:ident),*|;)*) => {$({ let v = vus.clone(); app.$s(move |$($a),*| v.borrow_mut().push([stringify!($s).to_string() $(, $a.to_string())*].join(" "))); })*};
    }
    noter! { on_rename |i, nom|; on_open_port |nom, numero, udp, cible|; on_set_threshold |go|; on_toggle_awake | |; on_stop | |; }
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
            15 => {
                assert_eq!(*vus.borrow(), ["on_rename 1 Salon", "on_open_port  8000 false 0", "on_set_threshold 5", "on_toggle_awake"]);
                println!("clics : ok");
                slint::quit_event_loop().unwrap();
            }
            _ => {}
        }
        etape += 1;
    });
    app.run().unwrap();
}
