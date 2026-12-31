//! Appels à Windows : relevé du réseau, partage par câble (ICS) et point d'accès mobile.
//! L'appli tourne sans droits élevés ; seules les actions ICS passent par `eleve`, qui relance l'exe avec l'invite UAC.
use crate::garde::{self, Poste};
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;
use windows::Data::Xml::Dom::XmlDocument;
use windows::Networking::Connectivity::{ConnectionProfile, NetworkConnectivityLevel, NetworkInformation};
use windows::Networking::NetworkOperators::{
    NetworkOperatorTetheringManager as Tethering, NetworkOperatorTetheringOperationResult, TetheringCapability, TetheringOperationStatus, TetheringOperationalState,
    TetheringWiFiBand,
};
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager, ToastTemplateType};
use windows::Win32::Foundation::*;
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::NetworkManagement::WindowsFirewall::*;
use windows::Win32::Networking::WinSock::*;
use windows::Win32::System::Com::*;
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Power::{ES_CONTINUOUS, ES_SYSTEM_REQUIRED, SetThreadExecutionState};
use windows::Win32::System::Registry::*;
use windows::Win32::System::Services::*;
use windows::Win32::System::SystemInformation::{GetLocalTime, GetSystemDirectoryW};
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, CreateEventW, GetExitCodeProcess, INFINITE, SetEvent, WaitForSingleObject};
use windows::Win32::System::Variant::{VARIANT, VT_DISPATCH};
use windows::Win32::UI::Shell::{SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW, ShellExecuteExW};
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SW_HIDE, SetForegroundWindow};
use windows::core::{BSTR, Error, GUID, HRESULT, HSTRING, IUnknown, Interface, PCWSTR, Result, w};
use wirelend::etat::{Carte, Client, Etat, PASSERELLE, est_client, lire_port, noms_ics, sans_doublons};
use wirelend::lien::PORT;
use wirelend::memoire::{Date, Port};

const CLE_ICS: PCWSTR = w!("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\SharedAccess");
const VALEUR_ICS: PCWSTR = w!("EnableRebootPersistConnection");
const CLE_RUN: PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const VALEUR_RUN: PCWSTR = w!("Wirelend");
const CLE_AVIS: PCWSTR = w!("Software\\Classes\\AppUserModelId\\Wirelend");
/// Début du nom des ouvertures de port posées par l'appli : elle ne touche jamais aux autres.
const MARQUE: &str = "Wirelend ";
/// Règle du pare-feu pour les appareils associés.
const REGLE: &str = "Wirelend (paired devices)";
/// Code de sortie du processus élevé : partage fait, ports refusés.
pub const PORTS_REFUSES: HRESULT = HRESULT(1);

fn texte_guid(g: &GUID) -> String {
    format!("{{{g:?}}}").to_uppercase()
}

pub fn lire_guid(s: &str) -> Option<GUID> {
    let hexa: String = s.trim_matches(['{', '}']).split('-').collect();
    (hexa.len() == 32).then(|| u128::from_str_radix(&hexa, 16).ok()).flatten().map(GUID::from_u128)
}

// ---------- Relevé ----------

unsafe fn ipv4(a: &SOCKET_ADDRESS) -> Option<Ipv4Addr> {
    unsafe {
        let s = a.lpSockaddr.as_ref()?;
        (s.sa_family == AF_INET).then(|| Ipv4Addr::from(u32::from_be((*(a.lpSockaddr as *const SOCKADDR_IN)).sin_addr.S_un.S_addr)))
    }
}

fn cartes() -> Result<Vec<Carte>> {
    let mut taille = 32 * 1024u32;
    // u64 : aligné pour les structures de Windows.
    let mut tampon: Vec<u64>;
    loop {
        tampon = vec![0; taille as usize / 8 + 1];
        let drapeaux = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        match WIN32_ERROR(unsafe { GetAdaptersAddresses(AF_UNSPEC.0 as u32, drapeaux, None, Some(tampon.as_mut_ptr().cast()), &mut taille) }) {
            ERROR_SUCCESS => break,
            ERROR_BUFFER_OVERFLOW => taille += 4096,
            ERROR_NO_DATA => return Ok(vec![]),
            e => return Err(e.into()),
        }
    }
    let mut liste = vec![];
    let mut p = tampon.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    // Liste chaînée écrite par Windows dans `tampon`, qui vit jusqu'à la fin de la fonction.
    while let Some(a) = unsafe { p.as_ref() } {
        p = a.Next;
        if a.IfType == IF_TYPE_SOFTWARE_LOOPBACK {
            continue;
        }
        unsafe {
            let mut ips = vec![];
            let mut u = a.FirstUnicastAddress;
            while let Some(x) = u.as_ref() {
                ips.extend(ipv4(&x.Address));
                u = x.Next;
            }
            let mut passerelle = None;
            let mut g = a.FirstGatewayAddress;
            while let Some(x) = g.as_ref() {
                passerelle = passerelle.or(ipv4(&x.Address));
                g = x.Next;
            }
            let guid = a.AdapterName.to_string().unwrap_or_default().to_uppercase();
            let mut ligne = MIB_IF_ROW2 { InterfaceLuid: a.Luid, ..Default::default() };
            let materiel = GetIfEntry2(&mut ligne) == NO_ERROR && ligne.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
            let dhcp = a.Anonymous2.Flags & 4 != 0;
            let partagee = ips.contains(&PASSERELLE);
            let branchee = a.OperStatus == IfOperStatusUp;
            liste.push(Carte {
                ip: ips.iter().copied().find(|i| !i.is_link_local()),
                passerelle,
                dns_fixe: if branchee { dns_fixe(&guid) } else { None },
                guid,
                nom: a.FriendlyName.to_string().unwrap_or_default(),
                reseau: String::new(),
                index: a.Anonymous1.Anonymous.IfIndex,
                wifi: a.IfType == IF_TYPE_IEEE80211 && materiel,
                ethernet: a.IfType == IF_TYPE_ETHERNET_CSMACD && materiel,
                branchee,
                sur_reseau: branchee && !partagee && (!a.FirstGatewayAddress.is_null() || dhcp && ips.iter().any(|i| !i.is_link_local())),
                internet: false,
                partagee,
                retenue: false,
                ip_fixe: !dhcp && !ips.is_empty(),
                // Une carte débranchée annonce u64::MAX.
                debit: if branchee && a.ReceiveLinkSpeed != u64::MAX { a.ReceiveLinkSpeed } else { 0 },
            });
        }
    }
    Ok(liste)
}

/// DNS IPv4 réglé à la main sur une carte.
fn dns_fixe(guid: &str) -> Option<Ipv4Addr> {
    let cle = HSTRING::from(format!("SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\{guid}"));
    let mut b = [0u16; 256];
    let mut t = size_of_val(&b) as u32;
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, &cle, w!("NameServer"), RRF_RT_REG_SZ, None, Some(b.as_mut_ptr().cast()), Some(&mut t)) };
    // Liste séparée par des virgules ou des espaces ; vide en automatique.
    (r == ERROR_SUCCESS).then(|| String::from_utf16_lossy(&b)).and_then(|s| s.split([',', ' ', '\0']).find_map(|x| x.parse().ok()))
}

/// Carte que Windows choisit pour sortir. Aucun paquet n'est envoyé.
fn carte_de_sortie() -> u32 {
    let mut i = 0;
    if unsafe { GetBestInterface(u32::from_ne_bytes([1, 1, 1, 1]), &mut i) } == 0 { i } else { 0 }
}

/// Profils connectés. Windows liste aussi les Wi-Fi enregistrés, rattachés à la même carte, au niveau `None`.
fn profils() -> Vec<(String, ConnectionProfile)> {
    let Ok(v) = NetworkInformation::GetConnectionProfiles() else { return vec![] };
    v.into_iter()
        .filter(|p| p.GetNetworkConnectivityLevel().is_ok_and(|n| n != NetworkConnectivityLevel::None))
        .filter_map(|p| Some((texte_guid(&p.NetworkAdapter().ok()?.NetworkAdapterId().ok()?), p)))
        .collect()
}

fn clients(index: u32) -> Vec<Client> {
    // Absent tant qu'ICS n'a servi personne.
    let racine = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
    let octets = std::fs::read(format!("{racine}\\System32\\drivers\\etc\\hosts.ics")).unwrap_or_default();
    let noms = noms_ics(&String::from_utf8_lossy(&octets));
    let mut table = std::ptr::null_mut();
    if unsafe { GetIpNetTable2(AF_INET, &mut table) } != NO_ERROR {
        return vec![];
    }
    let mut liste = vec![];
    unsafe {
        let lignes = std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize);
        for l in lignes.iter().filter(|l| l.InterfaceIndex == index) {
            let ip = Ipv4Addr::from(u32::from_be(l.Address.Ipv4.sin_addr.S_un.S_addr));
            // ICS inscrit les PC qu'il sert en « permanent ».
            let vu = [NlnsPermanent, NlnsReachable, NlnsStale, NlnsDelay, NlnsProbe].contains(&l.State);
            let mac = l.PhysicalAddress.get(..l.PhysicalAddressLength as usize).unwrap_or_default();
            if vu && est_client(ip, mac, PASSERELLE) {
                let connu = noms.iter().find(|n| n.0 == ip);
                liste.push(Client {
                    nom: connu.map(|n| n.1.clone()),
                    ip: Some(ip),
                    mac: mac.to_vec(),
                    vivant: l.State != NlnsPermanent,
                    bail: connu.map(|n| n.2.clone()).unwrap_or_default(),
                });
            }
        }
        FreeMibTable(table.cast());
    }
    sans_doublons(liste)
}

/// Relève l'état et garde le gestionnaire du point d'accès : sans Internet, Windows n'en fournit plus.
#[derive(Default)]
pub struct Releve {
    point_acces: Option<Tethering>,
    bandes: Vec<i32>,
}

impl Releve {
    /// `figee` : un partage tourne, ne pas se rabattre sur une autre source que la sienne.
    pub fn lire(&mut self, source: &str, figee: bool) -> Result<Etat> {
        let mut e = Etat { cartes: cartes()?, service_actif: service_actif(), sortie_index: carte_de_sortie(), ..Default::default() };
        let profils = profils();
        for c in &mut e.cartes {
            for (_, p) in profils.iter().filter(|(g, _)| *g == c.guid) {
                c.internet |= p.GetNetworkConnectivityLevel() == Ok(NetworkConnectivityLevel::InternetAccess);
                c.reseau = p.ProfileName().map(|n| n.to_string()).unwrap_or_default();
            }
        }
        let guid = if figee && !source.is_empty() { source.to_string() } else { e.choisir_source(source).map(|c| c.guid.clone()).unwrap_or_default() };
        let profil = profils.into_iter().find(|(g, _)| *g == guid).map(|(_, p)| p);
        if let Some(p) = &profil {
            e.wifi_possible = Tethering::GetTetheringCapabilityFromConnectionProfile(p) == Ok(TetheringCapability::Enabled);
            if let Ok(m) = Tethering::CreateFromConnectionProfile(p) {
                self.point_acces = Some(m);
            }
        }
        if let Some(m) = &self.point_acces {
            e.wifi_actif = matches!(m.TetheringOperationalState(), Ok(TetheringOperationalState::On));
            if let Ok(c) = m.GetCurrentAccessPointConfiguration() {
                e.ssid = c.Ssid().map(|s| s.to_string()).unwrap_or_default();
                e.mot_de_passe = c.Passphrase().map(|s| s.to_string()).unwrap_or_default();
                // Absent des Windows 10 d'avant 2020 : seulement « Automatique ».
                e.bande = c.Band().map_or(0, |b| b.0);
                if self.bandes.is_empty() {
                    self.bandes = [0, 1, 2, 3].into_iter().filter(|b| *b == 0 || c.IsBandSupported(TetheringWiFiBand(*b)).unwrap_or(false)).collect();
                }
                e.bandes = self.bandes.clone();
            }
        }
        if e.partage().is_some()
            && let Some(c) = e.cartes.iter().find(|c| c.partagee)
        {
            e.clients = clients(c.index);
            let mut ligne = MIB_IF_ROW2 { InterfaceIndex: c.index, ..Default::default() };
            if unsafe { GetIfEntry2(&mut ligne) } == NO_ERROR {
                // Ce que cette carte émet est ce que l'autre PC reçoit.
                e.octets = (ligne.OutOctets, ligne.InOctets);
            }
        }
        if let Some(index) = e.client().map(|c| c.index) {
            let mut ligne = MIB_IF_ROW2 { InterfaceIndex: index, ..Default::default() };
            if unsafe { GetIfEntry2(&mut ligne) } == NO_ERROR {
                e.octets = (ligne.InOctets, ligne.OutOctets);
            }
        }
        e.demarrage = demarrage();
        Ok(e)
    }

    pub fn wifi(&self, allumer: bool) -> Result<()> {
        let m = self.point_acces.as_ref().ok_or_else(|| Error::from(ERROR_NOT_SUPPORTED))?;
        let r: NetworkOperatorTetheringOperationResult = if allumer { m.StartTetheringAsync()? } else { m.StopTetheringAsync()? }.join()?;
        match r.Status()? {
            TetheringOperationStatus::Success => Ok(()),
            s => {
                let detail = r.AdditionalErrorMessage().map(|m| m.to_string()).unwrap_or_default();
                Err(Error::new(E_FAIL, if detail.is_empty() { format!("Hotspot: error {}", s.0) } else { detail }))
            }
        }
    }
}

impl Releve {
    /// Le partage doit être arrêté.
    pub fn configurer_wifi(&self, ssid: &str, mot_de_passe: &str, bande: i32) -> Result<()> {
        let m = self.point_acces.as_ref().ok_or_else(|| Error::from(ERROR_NOT_SUPPORTED))?;
        let c = m.GetCurrentAccessPointConfiguration()?;
        c.SetSsid(&ssid.into())?;
        c.SetPassphrase(&mot_de_passe.into())?;
        if self.bandes.len() > 1 {
            c.SetBand(TetheringWiFiBand(bande))?;
        }
        m.ConfigureAccessPointAsync(&c)?.join()
    }
}

/// Réglage de Windows « éteindre le point d'accès sans appareil ». Absent des versions anciennes, qui n'ont pas d'autre choix.
pub fn garder_wifi(oui: bool) -> Result<()> {
    if oui { Tethering::DisableNoConnectionsTimeoutAsync()?.join() } else { Tethering::EnableNoConnectionsTimeoutAsync()?.join() }
}

// ---------- Système ----------

/// Vaut pour le fil appelant, tant qu'il vit : Windows l'oublie si l'appli s'arrête.
pub fn empecher_veille(oui: bool) {
    unsafe { SetThreadExecutionState(if oui { ES_CONTINUOUS | ES_SYSTEM_REQUIRED } else { ES_CONTINUOUS }) };
}

pub fn aujourdhui() -> Date {
    let d = unsafe { GetLocalTime() };
    Date { annee: d.wYear, mois: d.wMonth, jour: d.wDay }
}

/// Version portable : réglages à côté de l'exe, dans « Wirelend-data ». Reconnue à son nom, ou à ce dossier si l'exe est renommé.
fn dossier_portable() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let d = exe.parent()?.join("Wirelend-data");
    (exe.file_stem()?.to_string_lossy().to_lowercase().contains("portable") || d.is_dir()).then_some(d)
}

pub fn dossier() -> PathBuf {
    if let Some(d) = dossier_portable() {
        return d;
    }
    std::env::var_os("APPDATA").map_or_else(std::env::temp_dir, PathBuf::from).join("Wirelend")
}

pub fn notifier(titre: &str, texte: &str) -> Result<()> {
    // Sans installateur, c'est cette clé qui donne à Windows le nom à afficher.
    let nom: Vec<u16> = "Wirelend\0".encode_utf16().collect();
    unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, CLE_AVIS, w!("DisplayName"), REG_SZ.0, Some(nom.as_ptr().cast()), nom.len() as u32 * 2) }.ok()?;
    let xml: XmlDocument = ToastNotificationManager::GetTemplateContent(ToastTemplateType::ToastText02)?;
    let lignes = xml.GetElementsByTagName(&"text".into())?;
    // Nœuds de texte : un nom d'appareil ne peut pas injecter de XML.
    for (i, t) in [titre, texte].into_iter().enumerate() {
        lignes.Item(i as u32)?.AppendChild(&xml.CreateTextNode(&t.into())?)?;
    }
    ToastNotificationManager::CreateToastNotifierWithId(&"Wirelend".into())?.Show(&ToastNotification::CreateToastNotification(&xml)?)
}

/// Faux si l'appli tourne déjà : elle est alors ramenée à l'écran. Sinon, `ouvrir` sera appelé à chaque nouveau lancement.
pub fn instance_unique(ouvrir: impl Fn() + Send + 'static) -> bool {
    unsafe {
        // En cas d'échec, mieux vaut deux fenêtres qu'aucune.
        let Ok(e) = CreateEventW(Some(&garde::securite()), false, false, garde::OUVRIR) else { return true };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = SetEvent(e);
            std::thread::sleep(Duration::from_millis(400));
            if let Ok(f) = FindWindowW(None, w!("Wirelend")) {
                let _ = SetForegroundWindow(f);
            }
            return false;
        }
        let e = e.0 as usize;
        std::thread::spawn(move || {
            while WaitForSingleObject(HANDLE(e as *mut _), INFINITE) == WAIT_OBJECT_0 {
                ouvrir();
            }
        });
        true
    }
}

// ---------- Client ----------

pub fn mon_nom() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// L'hôte répond-il ? Son pare-feu peut bloquer le ping : la résolution de son adresse matérielle suffit alors.
pub fn joindre(ip: Ipv4Addr) -> (bool, Option<u32>) {
    let dest = u32::from_ne_bytes(ip.octets());
    unsafe {
        if let Ok(h) = IcmpCreateFile() {
            let envoi = [0u8; 32];
            // u64 : aligné pour ICMP_ECHO_REPLY.
            let mut b = [0u64; 32];
            let n = IcmpSendEcho(h, dest, envoi.as_ptr().cast(), 32, None, b.as_mut_ptr().cast(), size_of_val(&b) as u32, 1000);
            let _ = IcmpCloseHandle(h);
            let r = &*(b.as_ptr() as *const ICMP_ECHO_REPLY);
            if n > 0 && r.Status == 0 {
                return (true, Some(r.RoundTripTime));
            }
        }
        let (mut mac, mut t) = ([0u8; 8], 8u32);
        (SendARP(dest, 0, mac.as_mut_ptr().cast(), &mut t) == 0 && t > 0, None)
    }
}

/// Nom que l'hôte donne pour son adresse, sans le domaine d'ICS.
pub fn nom_de(ip: Ipv4Addr) -> Option<String> {
    let mut a = SOCKADDR_IN { sin_family: AF_INET, ..Default::default() };
    a.sin_addr.S_un.S_addr = u32::from_ne_bytes(ip.octets());
    let mut b = [0u16; 256];
    let r = unsafe { GetNameInfoW((&raw const a).cast(), socklen_t(size_of::<SOCKADDR_IN>() as i32), Some(&mut b), None, NI_NAMEREQD as i32) };
    let nom = String::from_utf16_lossy(&b[..b.iter().position(|c| *c == 0)?]);
    (r == 0).then(|| nom.split('.').next().unwrap_or_default().chars().filter(|c| !c.is_control()).take(40).collect::<String>()).filter(|n| !n.is_empty())
}

/// Lance un outil de Windows, toujours celui de System32.
fn outil(nom: &str, args: &[&str]) -> Result<()> {
    use std::os::windows::process::CommandExt;
    let mut b = [0u16; 260];
    let n = unsafe { GetSystemDirectoryW(Some(&mut b)) } as usize;
    let d = PathBuf::from(String::from_utf16_lossy(b.get(..n).unwrap_or_default()));
    let echec = |m: String| Error::new(E_FAIL, format!("{nom}: {m}"));
    let s = std::process::Command::new(d.join(nom)).args(args).creation_flags(CREATE_NO_WINDOW.0).status().map_err(|e| echec(e.to_string()))?;
    if s.success() { Ok(()) } else { Err(echec(s.to_string())) }
}

/// Remet l'adresse et le DNS de la carte en automatique, redemande une adresse et vide le cache des noms.
fn reparer(guid: GUID) -> Result<()> {
    let guid = texte_guid(&guid);
    let c = cartes()?.into_iter().find(|c| c.guid == guid).ok_or_else(|| Error::from(ERROR_NOT_FOUND))?;
    let carte = format!("name={}", c.index);
    if c.dns_fixe.is_some() {
        outil("netsh.exe", &["interface", "ipv4", "set", "dnsservers", &carte, "source=dhcp"])?;
        // IPv6 peut être coupé sur cette carte.
        let _ = outil("netsh.exe", &["interface", "ipv6", "set", "dnsservers", &carte, "source=dhcp"]);
    }
    if c.ip_fixe {
        outil("netsh.exe", &["interface", "ipv4", "set", "address", &carte, "source=dhcp"])?;
    } else {
        // Échoue s'il n'y a pas d'adresse à rendre : sans importance.
        let _ = outil("ipconfig.exe", &["/release", &c.nom]);
        outil("ipconfig.exe", &["/renew", &c.nom])?;
    }
    outil("ipconfig.exe", &["/flushdns"])
}

// ---------- Pare-feu ----------

fn regles() -> Result<INetFwRules> {
    unsafe { CoCreateInstance::<_, INetFwPolicy2>(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)?.Rules() }
}

/// La règle existe et vise cet exe : déplacé, il en faut une nouvelle.
pub fn pare_feu_ouvert() -> bool {
    let exe = std::env::current_exe().map(|e| e.to_string_lossy().to_lowercase()).unwrap_or_default();
    unsafe { regles().and_then(|r| r.Item(&BSTR::from(REGLE))?.ApplicationName()) }.is_ok_and(|a| a.to_string().to_lowercase() == exe)
}

/// Autorise, ou non, les appareils du réseau partagé à joindre cette appli, et eux seuls.
fn regler_pare_feu(ouvrir: bool) -> Result<()> {
    let regles = regles()?;
    unsafe {
        // Absente : rien à retirer.
        let _ = regles.Remove(&BSTR::from(REGLE));
        if ouvrir {
            let exe = std::env::current_exe().map_err(|e| Error::new(E_FAIL, e.to_string()))?;
            let [a, b, c, _] = PASSERELLE.octets();
            let r: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)?;
            r.SetName(&BSTR::from(REGLE))?;
            r.SetApplicationName(&BSTR::from(exe.to_string_lossy().as_ref()))?;
            r.SetProtocol(6)?;
            r.SetLocalPorts(&BSTR::from(PORT.to_string()))?;
            r.SetLocalAddresses(&BSTR::from(PASSERELLE.to_string()))?;
            r.SetRemoteAddresses(&BSTR::from(format!("{a}.{b}.{c}.0/255.255.255.0")))?;
            r.SetDirection(NET_FW_RULE_DIR_IN)?;
            r.SetAction(NET_FW_ACTION_ALLOW)?;
            r.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            r.SetEnabled(VARIANT_TRUE)?;
            regles.Add(&r)?;
        }
    }
    Ok(())
}

// ---------- Registre et service ----------

/// Le partage est réglé pour survivre à un redémarrage : option des versions 0.1 à 0.3, ou réglage fait à la main.
fn ics_persiste() -> bool {
    let (mut v, mut t) = (0u32, 4u32);
    let r = unsafe { RegGetValueW(HKEY_LOCAL_MACHINE, CLE_ICS, VALEUR_ICS, RRF_RT_REG_DWORD, None, Some((&raw mut v).cast()), Some(&mut t)) };
    r == ERROR_SUCCESS && v == 1
}

fn demarrage() -> bool {
    unsafe { RegGetValueW(HKEY_CURRENT_USER, CLE_RUN, VALEUR_RUN, RRF_RT_REG_SZ, None, None, None) == ERROR_SUCCESS }
}

fn effacer(racine: HKEY, cle: PCWSTR, valeur: PCWSTR) -> Result<()> {
    match unsafe { RegDeleteKeyValueW(racine, cle, valeur) } {
        ERROR_FILE_NOT_FOUND => Ok(()),
        r => r.ok(),
    }
}

/// Lancement à l'ouverture de session, sans fenêtre.
pub fn regler_demarrage(oui: bool) -> Result<()> {
    if !oui {
        return effacer(HKEY_CURRENT_USER, CLE_RUN, VALEUR_RUN);
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(E_FAIL, e.to_string()))?;
    let v: Vec<u16> = format!("\"{}\" --resume\0", exe.display()).encode_utf16().collect();
    unsafe { RegSetKeyValueW(HKEY_CURRENT_USER, CLE_RUN, VALEUR_RUN, REG_SZ.0, Some(v.as_ptr().cast()), v.len() as u32 * 2) }.ok()
}

fn avec_service<T>(acces: u32, f: impl FnOnce(SC_HANDLE) -> Result<T>) -> Result<T> {
    unsafe {
        let scm = OpenSCManagerW(None, None, SC_MANAGER_CONNECT)?;
        let r = OpenServiceW(scm, w!("SharedAccess"), acces).and_then(|s| {
            let r = f(s);
            let _ = CloseServiceHandle(s);
            r
        });
        let _ = CloseServiceHandle(scm);
        r
    }
}

fn service_actif() -> bool {
    avec_service(SERVICE_QUERY_STATUS, |s| {
        let mut st = SERVICE_STATUS::default();
        unsafe { QueryServiceStatus(s, &mut st)? };
        Ok(st.dwCurrentState == SERVICE_RUNNING)
    })
    .unwrap_or(false)
}

// ---------- Actions élevées ----------

/// Même si l'extinction coupe court, le partage ne doit pas revenir seul au démarrage (réglage de la KB4055559 de Microsoft).
fn ics_oublier_au_demarrage() -> Result<()> {
    if !ics_persiste() {
        return Ok(());
    }
    effacer(HKEY_LOCAL_MACHINE, CLE_ICS, VALEUR_ICS)?;
    avec_service(SERVICE_CHANGE_CONFIG, |s| unsafe {
        ChangeServiceConfigW(s, ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE), SERVICE_DEMAND_START, SERVICE_ERROR(SERVICE_NO_CHANGE), None, None, None, None, None, None, None)
    })
}

/// Éléments d'une collection COM, livrés en IUnknown ou en IDispatch selon la collection.
fn elements(e: IUnknown) -> Result<Vec<IUnknown>> {
    let e: IEnumVARIANT = e.cast()?;
    let mut liste = vec![];
    loop {
        let (mut v, mut n) = ([VARIANT::default()], 0);
        unsafe {
            if e.Next(&mut v, &mut n) != S_OK || n == 0 {
                return Ok(liste);
            }
            let d = &v[0].Anonymous.Anonymous;
            liste.push(if d.vt == VT_DISPATCH { d.Anonymous.pdispVal.as_ref().ok_or_else(|| Error::from(E_POINTER))?.cast()? } else { IUnknown::try_from(&v[0])? });
        }
    }
}

fn connexions() -> Result<Vec<(GUID, INetSharingConfiguration)>> {
    unsafe {
        let m: INetSharingManager = CoCreateInstance(&NetSharingManager, None, CLSCTX_ALL)?;
        let mut liste = vec![];
        for c in elements(m.EnumEveryConnection()?._NewEnum()?)? {
            let c: INetConnection = c.cast()?;
            // Une connexion illisible ne doit pas empêcher de partager les autres.
            let Ok(p) = m.get_NetConnectionProps(&c) else { continue };
            if let (Some(g), Ok(conf)) = (lire_guid(&p.Guid()?.to_string()), m.get_INetSharingConfigurationForINetConnection(&c)) {
                liste.push((g, conf));
            }
        }
        Ok(liste)
    }
}

/// Remplace les ouvertures de port de l'appli sur cette connexion par celles de la liste.
/// Un port refusé n'empêche pas les autres : l'erreur est rendue à la fin.
fn poser_ports(c: &INetSharingConfiguration, ports: &[(bool, u16, Ipv4Addr)]) -> Result<()> {
    let mut fait = Ok(());
    unsafe {
        for p in elements(c.get_EnumPortMappings(ICSSC_DEFAULT)?._NewEnum()?)? {
            let p: INetSharingPortMapping = p.cast()?;
            if p.Properties()?.Name()?.to_string().starts_with(MARQUE) {
                c.RemovePortMapping(&p)?;
            }
        }
        for (udp, numero, ip) in ports {
            let nom = format!("{MARQUE}{} {numero}", if *udp { "UDP" } else { "TCP" });
            let r = c.AddPortMapping(&BSTR::from(nom), if *udp { 17 } else { 6 }, *numero, *numero, 0, &BSTR::from(ip.to_string()), ICSTT_IPADDRESS);
            fait = fait.and(r.and_then(|p| {
                p.Enable().inspect_err(|_| {
                    let _ = c.RemovePortMapping(&p);
                })
            }));
        }
    }
    fait
}

fn ics_ports(source: GUID, ports: &[(bool, u16, Ipv4Addr)]) -> Result<()> {
    let l = connexions()?;
    let c = l.iter().find(|(g, _)| *g == source).map(|(_, c)| c).ok_or_else(|| Error::from(ERROR_NOT_FOUND))?;
    poser_ports(c, ports)
}

fn ics_arreter(l: &[(GUID, INetSharingConfiguration)]) -> Result<()> {
    for (_, c) in l {
        unsafe {
            if c.SharingEnabled()?.as_bool() {
                // Aucun port ne reste ouvert après le partage. Sans effet sur la carte de sortie, qui n'en a pas.
                let _ = poser_ports(c, &[]);
                c.DisableSharing()?;
            }
        }
    }
    Ok(())
}

/// Vrai si le partage est fait et les ports ouverts, faux si seuls les ports ont été refusés.
fn ics_demarrer(source: GUID, sortie: GUID, ports: &[(bool, u16, Ipv4Addr)]) -> Result<bool> {
    let l = connexions()?;
    let trouver = |g| l.iter().find(|(x, _)| *x == g).map(|(_, c)| c).ok_or_else(|| Error::from(ERROR_NOT_FOUND));
    let (s, o) = (trouver(source)?, trouver(sortie)?);
    ics_oublier_au_demarrage()?;
    // ICS n'accepte qu'un partage à la fois.
    ics_arreter(&l)?;
    let r = unsafe { s.EnableSharing(ICSSHARINGTYPE_PUBLIC).and_then(|()| o.EnableSharing(ICSSHARINGTYPE_PRIVATE)) };
    if r.is_err() {
        let _ = ics_arreter(&l);
    }
    r?;
    Ok(ports.is_empty() || ics_ports(source, ports).is_ok())
}

/// Coupe le partage par câble. Appelée par le gardien, dans un fil à elle.
fn couper_ics() -> Result<()> {
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok()?;
    ics_arreter(&connexions()?)
}

/// Éteint le point d'accès. L'appli a disparu : il faut retrouver un gestionnaire, n'importe quelle connexion en donne un.
fn couper_wifi() -> Result<()> {
    unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) }.ok()?;
    let m = NetworkInformation::GetConnectionProfiles()?.into_iter().find_map(|p| Tethering::CreateFromConnectionProfile(&p).ok()).ok_or_else(|| Error::from(ERROR_NOT_SUPPORTED))?;
    if m.TetheringOperationalState()? == TetheringOperationalState::On {
        m.StopTetheringAsync()?.join()?;
    }
    Ok(())
}

/// Point d'entrée du processus élevé. `None` : ce ne sont pas des arguments d'action.
/// Une seule entrée mal formée et rien n'est fait.
pub fn action(args: &[String]) -> Option<i32> {
    let lire_ports = |l: &[&str]| l.iter().map(|p| lire_port(p, PASSERELLE)).collect::<Option<Vec<_>>>();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let f: Box<dyn FnOnce() -> Result<bool>> = match args[..] {
        ["--guard", id, s, o, ref p @ ..] => {
            let (id, s, o, p) = (id.to_string(), lire_guid(s)?, lire_guid(o)?, lire_ports(p)?);
            Box::new(move || {
                let poste = Poste::prendre(&id)?;
                let ports = ics_demarrer(s, o, &p)?;
                poste.veiller(ports, couper_ics).map(|()| true)
            })
        }
        ["--guard-wifi", id] => {
            let id = id.to_string();
            Box::new(move || Poste::prendre(&id)?.veiller(true, couper_wifi).map(|()| true))
        }
        ["--quit"] => Box::new(garde::faire_quitter),
        ["--ics-ports", s, ref p @ ..] => {
            let (s, p) = (lire_guid(s)?, lire_ports(p)?);
            Box::new(move || Ok(ics_ports(s, &p).is_ok()))
        }
        ["--ics-stop"] => Box::new(|| ics_arreter(&connexions()?).map(|()| true)),
        ["--client-repair", g] => {
            let g = lire_guid(g)?;
            Box::new(move || reparer(g).map(|()| true))
        }
        ["--pair", v @ ("0" | "1")] => {
            let oui = v == "1";
            Box::new(move || regler_pare_feu(oui).map(|()| true))
        }
        _ => return None,
    };
    // Le code de sortie porte le résultat jusqu'à la fenêtre.
    Some(match unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }.ok().and_then(|()| f()) {
        Ok(ports) => garde::code(ports),
        Err(e) => e.code().0,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fait {
    Oui,
    /// L'utilisateur a refusé l'invite.
    Refuse,
    PortsRefuses,
}

pub fn texte_ports(l: &[Port]) -> String {
    l.iter().map(|p| format!(" {}:{}:{}", if p.udp { "udp" } else { "tcp" }, p.numero, p.ip)).collect()
}

/// Relance l'exe avec les droits d'administrateur. `None` : l'utilisateur a refusé l'invite.
pub fn lancer_eleve(arguments: &str) -> Result<Option<HANDLE>> {
    let exe = std::env::current_exe().map_err(|e| Error::new(E_FAIL, e.to_string()))?;
    let (exe, arguments) = (HSTRING::from(exe.as_path()), HSTRING::from(arguments));
    let mut i = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(arguments.as_ptr()),
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    match unsafe { ShellExecuteExW(&mut i) } {
        Err(e) if e.code() == ERROR_CANCELLED.to_hresult() => Ok(None),
        r => r.map(|()| Some(i.hProcess)),
    }
}

/// Fait une action avec les droits d'administrateur et attend sa fin.
pub fn eleve(arguments: &str) -> Result<Fait> {
    let Some(p) = lancer_eleve(arguments)? else { return Ok(Fait::Refuse) };
    unsafe {
        let mut code = 0u32;
        WaitForSingleObject(p, INFINITE);
        let r = GetExitCodeProcess(p, &mut code);
        let _ = CloseHandle(p);
        r?;
        let code = HRESULT(code as i32);
        code.ok().map(|()| if code == PORTS_REFUSES { Fait::PortsRefuses } else { Fait::Oui })
    }
}
