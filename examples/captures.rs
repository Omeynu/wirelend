//! Captures de l'interface avec des données d'exemple : `xvfb-run cargo run --example captures -- <dossier>`.
use slint::ComponentHandle;
use wirelend::App;
use wirelend::diagnostic::{Dns, Mesures, Verdict};
use wirelend::dialogue::Suite;
use wirelend::etat::{Carte, Client, Etat, Mode, PASSERELLE};
use wirelend::lien::{Appareil, Demande, Quoi, Vue};
use wirelend::memoire::{Conso, Date, Port, Reglages};
use wirelend::vue::{Tableau, Trafic, VueClient, VueHote, afficher};

fn main() {
    let dossier = std::env::args().nth(1).expect("dossier de sortie");
    let app = App::new().unwrap();
    app.show().unwrap();
    let wifi = Carte { guid: "w".into(), nom: "Wi-Fi".into(), reseau: "Maison".into(), wifi: true, branchee: true, sur_reseau: true, internet: true, debit: 144_000_000, ..Default::default() };
    let eth = Carte { guid: "e".into(), nom: "Ethernet".into(), ethernet: true, branchee: true, debit: 2_500_000_000, ..Default::default() };
    let pret = Etat { cartes: vec![wifi, eth], wifi_possible: true, ssid: "PC-BUREAU".into(), mot_de_passe: "tilleul-4827".into(), ..Default::default() };
    let mut debranche = pret.clone();
    debranche.cartes[1].branchee = false;
    let mut actif = pret.clone();
    actif.service_actif = true;
    actif.cartes[1].partagee = true;
    actif.clients = vec![Client { nom: Some("PC-ATELIER".into()), ip: Some([192, 168, 137, 24].into()), mac: vec![0x3c, 0x52, 0x82, 0x0a, 0x1b, 0x2c], ..Default::default() }];
    let mut point = actif.clone();
    (point.cartes[1].partagee, point.cartes[1].branchee, point.wifi_actif, point.reprise_wifi) = (false, false, true, true);
    let mut deux = actif.clone();
    deux.clients.push(Client { ip: Some([192, 168, 137, 80].into()), mac: vec![0x02, 0x42, 0x82, 0x0a, 0x1b, 0x2d], ..Default::default() });
    let mut panne = actif.clone();
    panne.cartes[0].internet = false;
    let mut trafic = Trafic::default();
    let mut total = 0;
    for i in 0..60u64 {
        total += 3_000_000 + (i * 7919 % 23) * 110_000;
        trafic.relever((total, total / 14), 1.0);
    }
    let date = Date { annee: 2026, mois: 12, jour: 28 };
    let mut conso = Conso::default();
    for (i, d) in [12, 8, 21, 34, 6, 0, 19, 22, 11, 9, 46, 31, 7, 13, 20, 16, 4, 28, 39, 12, 9, 17, 24, 30, 11, 3, 26, 12u64].into_iter().enumerate() {
        conso.ajouter(Date { jour: i as u16 + 1, ..date }, d * 100_000_000);
    }
    let tel = Carte { guid: "t".into(), nom: "Téléphone USB".into(), branchee: true, sur_reseau: true, internet: true, debit: 425_000_000, ..Default::default() };
    let reglages = Reglages {
        secours: Some(("t".into(), "Téléphone USB".into())),
        seuil_go: 60,
        ports: vec![Port { nom: "Minecraft".into(), numero: 25565, udp: false, mac: "3C-52-82-0A-1B-2C".into(), ip: [192, 168, 137, 24].into() }],
        ..Default::default()
    };
    panne.cartes.push(tel);
    let mut coupe = pret.clone();
    coupe.cartes[1].branchee = false;
    coupe.cartes[1].retenue = true;
    let mut arret = pret.clone();
    arret.bandes = vec![0, 1, 2];
    let mut vues = vec![];
    for (langue, nuit) in [("fr", false), ("fr", true), ("en", false), ("en", true)] {
        for (nom, e, m, d) in [("pret", &pret, Mode::Cable, -1), ("debranche", &debranche, Mode::Cable, -1), ("coupe", &coupe, Mode::Cable, -1), ("panne", &panne, Mode::Cable, -1), ("appareils", &deux, Mode::Cable, 1), ("donnees", &actif, Mode::Cable, 2), ("ports", &actif, Mode::Cable, 3), ("cartes", &actif, Mode::Cable, 4), ("rejoindre", &point, Mode::Wifi, 0), ("modifier", &arret, Mode::Wifi, 0), ("reglages", &panne, Mode::Cable, 14)] {
            let (mut e, mut r) = (e.clone(), reglages.clone());
            if langue == "en" {
                e.ssid = "DESK-PC".into();
                e.mot_de_passe = "linden-4827".into();
                e.cartes.iter_mut().for_each(|c| {
                    c.reseau = c.reseau.replace("Maison", "Home");
                    c.nom = c.nom.replace("Téléphone USB", "USB phone");
                });
                e.clients.iter_mut().filter(|c| c.nom.is_some()).for_each(|c| c.nom = Some("WORKSHOP-PC".into()));
                r.secours = Some(("t".into(), "USB phone".into()));
            }
            vues.push((langue, nuit, nom, e, r, m, d, None, VueHote::default()));
        }
        // Ce PC est client.
        let fr = langue == "fr";
        let hote = if fr { "PC-BUREAU" } else { "DESK-PC" };
        let mut e = Etat { cartes: vec![pret.cartes[1].clone()], sortie_index: 7, ..Default::default() };
        (e.cartes[0].index, e.cartes[0].passerelle, e.cartes[0].ip) = (7, Some(PASSERELLE), Some([192, 168, 137, 24].into()));
        let bon = Mesures { lien: true, ping: Some(1), dns: Dns::Ok, dns_ms: 12, internet: Some(18) };
        let seul = VueClient { mesures: bon, verdict: Verdict::Ok, hote: hote.into(), conso: conso.clone(), ..Default::default() };
        let mut coupe = seul.clone();
        (coupe.mesures, coupe.verdict) = (Mesures { dns: Dns::Sans, internet: None, ..bon }, Verdict::Hote);
        let vue = Vue { nom: hote.into(), source: if fr { "Wi-Fi (Maison)" } else { "Wi-Fi (Home)" }.into(), internet: true, octets_mois: 49_000_000_000, seuil_go: 60, secours: Some(if fr { "Téléphone USB" } else { "USB phone" }.into()), ports: true };
        let mut associe = seul.clone();
        (associe.dialogue.hote, associe.dialogue.vue) = (Some(Appareil::default()), Some(vue));
        coupe.dialogue = associe.dialogue.clone();
        let mut noms = seul.clone();
        (noms.mesures, noms.verdict) = (Mesures { dns: Dns::Muet, ..bon }, Verdict::Noms);
        let port = Quoi::Port { nom: "Minecraft".into(), numero: 25565, udp: false };
        let mut attente = associe.clone();
        (attente.dialogue.demande, attente.dialogue.suite) = (Some(port.clone()), Suite::Attente);
        for (nom, c, d) in [("client", &seul, 20), ("client-hote", &coupe, 20), ("client-noms", &noms, 20), ("client-associer", &seul, 22), ("client-associe", &associe, 22), ("client-attente", &attente, -1), ("client-donnees", &seul, 21), ("client-reglages", &seul, 14)] {
            let mut e = e.clone();
            e.cartes[0].dns_fixe = (nom == "client-noms").then(|| [10, 0, 0, 1].into());
            vues.push((langue, nuit, nom, e, reglages.clone(), Mode::Cable, d, Some(c.clone()), VueHote::default()));
        }
        let mut atelier = Appareil::default();
        atelier.nom = if fr { "PC atelier" } else { "Workshop PC" }.into();
        let h = VueHote { appareils: vec![atelier.clone()], ..Default::default() };
        let r = Reglages { repondre: true, ..reglages.clone() };
        let demande = Some(Demande::nouvelle(1, &atelier, [192, 168, 137, 24].into(), port));
        for (nom, h, d) in [("hote-code", VueHote { code: "481926".into(), ..h.clone() }, -1), ("hote-demande", VueHote { demande, ..h.clone() }, -1), ("hote-reglages", h, 14)] {
            vues.push((langue, nuit, nom, actif.clone(), r.clone(), Mode::Cable, d, None, h));
        }
    }
    let (faible, mut i, mut pose) = (app.as_weak(), 0, false);
    let minuterie = slint::Timer::default();
    minuterie.start(slint::TimerMode::Repeated, std::time::Duration::from_millis(120), move || {
        let app = faible.unwrap();
        let Some((langue, nuit, nom, e, r, m, d, c, h)) = vues.get(i) else { return slint::quit_event_loop().unwrap() };
        if !pose {
            slint::select_bundled_translation(langue).unwrap();
            assert_eq!(app.get_language(), *langue);
            app.set_dark(*nuit);
            app.set_details(*d >= 0);
            app.set_client_tab(if *d >= 20 { *d - 20 } else { 0 });
            app.set_tab(if *d < 0 { 1 } else { *d % 10 });
            app.set_settings(*d == 14);
            app.set_version(env!("CARGO_PKG_VERSION").into());
            afficher(&app, &Tableau { etat: e.clone(), mode: *m, source: "w".into(), sortie: String::new(), trafic: trafic.clone(), reglages: r.clone(), conso: conso.clone(), date, client: c.clone(), hote: h.clone() });
            app.window().set_size(slint::LogicalSize::new(760.0, app.get_hauteur()));
        } else {
            let p = app.window().take_snapshot().unwrap();
            let mut f = format!("P6 {} {} 255\n", p.width(), p.height()).into_bytes();
            p.as_slice().iter().for_each(|c| f.extend([c.r, c.g, c.b]));
            std::fs::write(format!("{dossier}/{langue}-{}-{nom}.ppm", if *nuit { "sombre" } else { "clair" }), f).unwrap();
            i += 1;
        }
        pose = !pose;
    });
    app.run().unwrap();
}
