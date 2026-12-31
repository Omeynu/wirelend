//! Gardien d'un partage : second processus, qui coupe le partage quand l'appli s'arrête, plante, ou quand Windows s'éteint.
//!
//! Par câble, couper demande des droits d'administrateur et Windows ne peut pas afficher d'invite pendant l'extinction. Le
//! processus autorisé au démarrage du partage reste donc là, sans fenêtre, jusqu'à la fin. Il ne reçoit que deux signaux :
//! couper, ou s'en aller. Aucun des deux ne donne de pouvoir à un autre programme.
use crate::windows::{self as systeme, Fait, PORTS_REFUSES};
use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use windows::Win32::Foundation::*;
use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
use windows::Win32::System::Shutdown::ShutdownBlockReasonCreate;
use windows::Win32::System::Threading::*;
use windows::Win32::UI::WindowsAndMessaging::*;
use windows::core::{Error, HRESULT, HSTRING, PCWSTR, Result, w};

type Couper = fn() -> Result<()>;

/// Laisse à Windows le temps de défaire un partage.
const DELAI: Duration = Duration::from_secs(30);
const GARDIEN: PCWSTR = w!("Local\\Wirelend.Gardien");
const QUITTER: PCWSTR = w!("Local\\Wirelend.Quitter");
pub const OUVRIR: PCWSTR = w!("Local\\Wirelend.Ouvrir");

/// Accès pour l'utilisateur qui crée l'objet, les administrateurs et Windows : l'invite a pu être validée avec un autre compte.
pub fn securite() -> SECURITY_ATTRIBUTES {
    static DESCRIPTEUR: OnceLock<usize> = OnceLock::new();
    let d = DESCRIPTEUR.get_or_init(|| {
        let mut d = PSECURITY_DESCRIPTOR::default();
        // En cas d'échec, descripteur nul : accès par défaut.
        let _ = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(w!("D:(A;;GA;;;OW)(A;;GA;;;BA)(A;;GA;;;SY)"), SDDL_REVISION_1, &mut d, None) };
        d.0 as usize
    });
    SECURITY_ATTRIBUTES { nLength: size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: *d as *mut _, bInheritHandle: false.into() }
}

fn nom(id: &str, quoi: &str) -> HSTRING {
    HSTRING::from(format!("Local\\Wirelend.{id}.{quoi}"))
}

fn evenement(id: &str, quoi: &str) -> Result<HANDLE> {
    unsafe { CreateEventW(Some(&securite()), true, false, &nom(id, quoi)) }
}

// ---------- Côté appli ----------

/// Mutex tenu par le fil appelant tant que l'appli vit : Windows le libère quoi qu'il arrive.
pub fn signaler_vie() -> Result<()> {
    unsafe { CreateMutexW(Some(&securite()), true, &nom(&std::process::id().to_string(), "vivant")) }.map(|_| ())
}

pub struct Garde {
    processus: HANDLE,
    couper: HANDLE,
    partir: HANDLE,
}

// Des identifiants d'objets du noyau, valables dans tous les fils.
unsafe impl Send for Garde {}

impl Garde {
    fn nouveau(lancer: impl FnOnce(&str) -> Result<Option<HANDLE>>) -> Result<(Fait, Option<Self>)> {
        static NUMERO: AtomicU32 = AtomicU32::new(0);
        let id = format!("{}.{}", std::process::id(), NUMERO.fetch_add(1, Ordering::Relaxed));
        let (couper, partir) = (evenement(&id, "couper")?, evenement(&id, "partir")?);
        let (pret, sans_ports) = (evenement(&id, "pret")?, evenement(&id, "sans-ports")?);
        let fermer = |l: &[HANDLE]| l.iter().for_each(|h| drop(unsafe { CloseHandle(*h) }));
        let processus = match lancer(&id) {
            Ok(Some(p)) => p,
            r => {
                fermer(&[couper, partir, pret, sans_ports]);
                return r.map(|_| (Fait::Refuse, None));
            }
        };
        let e = unsafe { WaitForMultipleObjects(&[processus, pret, sans_ports], false, INFINITE) };
        fermer(&[pret, sans_ports]);
        let g = Self { processus, couper, partir };
        match e.0 - WAIT_OBJECT_0.0 {
            1 => Ok((Fait::Oui, Some(g))),
            2 => Ok((Fait::PortsRefuses, Some(g))),
            // Terminé sans être prêt : le partage n'a pas démarré.
            _ => Err(match g.code() {
                Err(e) => e,
                Ok(()) => Error::from(E_FAIL),
            }),
        }
    }

    /// Démarre un partage par câble, avec l'invite de Windows. Pas de gardien si elle est refusée.
    pub fn cable(source: &str, sortie: &str, ports: &str) -> Result<(Fait, Option<Self>)> {
        Self::nouveau(|id| systeme::lancer_eleve(&format!("--guard {id} {source} {sortie}{ports}")))
    }

    /// Veille sur un point d'accès déjà allumé, sans droits particuliers.
    pub fn wifi() -> Result<Option<Self>> {
        use std::os::windows::io::IntoRawHandle;
        let echec = |e: std::io::Error| Error::new(E_FAIL, e.to_string());
        Self::nouveau(|id| {
            let exe = std::env::current_exe().map_err(echec)?;
            let p = std::process::Command::new(exe).args(["--guard-wifi", id]).spawn().map_err(echec)?;
            Ok(Some(HANDLE(p.into_raw_handle())))
        })
        .map(|(_, g)| g)
    }

    fn code(&self) -> Result<()> {
        let mut c = 0;
        unsafe { GetExitCodeProcess(self.processus, &mut c) }?;
        HRESULT(c as i32).ok()
    }

    pub fn vit(&self) -> bool {
        unsafe { WaitForSingleObject(self.processus, 0) == WAIT_TIMEOUT }
    }

    /// Coupe le partage et attend que ce soit fait.
    pub fn couper(&self) -> Result<()> {
        unsafe {
            SetEvent(self.couper)?;
            if WaitForSingleObject(self.processus, DELAI.as_millis() as u32) != WAIT_OBJECT_0 {
                return Err(Error::from(ERROR_TIMEOUT));
            }
        }
        self.code()
    }

    /// Le partage est déjà arrêté, ou un autre gardien a pris la suite.
    pub fn laisser(&self) {
        let _ = unsafe { SetEvent(self.partir) };
    }
}

impl Drop for Garde {
    fn drop(&mut self) {
        for h in [self.processus, self.couper, self.partir] {
            let _ = unsafe { CloseHandle(h) };
        }
    }
}

/// Appelle `quitter` quand l'installateur demande à l'appli de se fermer.
pub fn ecouter_quitter(quitter: impl Fn() + Send + 'static) {
    let Ok(e) = (unsafe { CreateEventW(Some(&securite()), false, false, QUITTER) }) else { return };
    let e = e.0 as usize;
    std::thread::spawn(move || {
        while unsafe { WaitForSingleObject(HANDLE(e as *mut _), INFINITE) } == WAIT_OBJECT_0 {
            quitter();
        }
    });
}

/// Demande à l'appli ouverte de se fermer, et attend la fin de son gardien.
pub fn faire_quitter() -> Result<bool> {
    unsafe {
        let Ok(e) = OpenEventW(EVENT_MODIFY_STATE, false, QUITTER) else { return Ok(true) };
        SetEvent(e)?;
        let _ = CloseHandle(e);
        let existe = |h: Result<HANDLE>| h.is_ok_and(|h| CloseHandle(h).is_ok());
        let debut = Instant::now();
        while existe(OpenEventW(SYNCHRONIZATION_SYNCHRONIZE, false, OUVRIR)) || existe(OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, GARDIEN)) {
            if debut.elapsed() > DELAI + Duration::from_secs(10) {
                return Err(Error::from(ERROR_TIMEOUT));
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }
    Ok(true)
}

// ---------- Côté gardien ----------

/// Signaux de l'appli, ouverts avant de toucher à quoi que ce soit.
pub struct Poste {
    attente: [HANDLE; 3],
    pret: HANDLE,
    sans_ports: HANDLE,
}

impl Poste {
    /// `id` : « numéro de processus.rang », rien d'autre.
    pub fn prendre(id: &str) -> Result<Self> {
        let invalide = || Error::from(E_INVALIDARG);
        let (pid, rang) = id.split_once('.').ok_or_else(invalide)?;
        pid.parse::<u32>().and(rang.parse::<u32>()).map_err(|_| invalide())?;
        unsafe {
            let ouvrir = |quoi, acces| OpenEventW(acces, false, &nom(id, quoi));
            // Gardé ouvert jusqu'à la fin du processus : l'installateur sait ainsi qu'un gardien travaille.
            let _ = CreateMutexW(Some(&securite()), false, GARDIEN);
            Ok(Self {
                attente: [OpenMutexW(SYNCHRONIZATION_SYNCHRONIZE, false, &nom(pid, "vivant"))?, ouvrir("couper", SYNCHRONIZATION_SYNCHRONIZE)?, ouvrir("partir", SYNCHRONIZATION_SYNCHRONIZE)?],
                pret: ouvrir("pret", EVENT_MODIFY_STATE)?,
                sans_ports: ouvrir("sans-ports", EVENT_MODIFY_STATE)?,
            })
        }
    }

    /// Prévient l'appli que le partage tourne, puis veille jusqu'à sa fin.
    pub fn veiller(&self, ports_ouverts: bool, couper: Couper) -> Result<()> {
        let v = Veille { couper, fait: Cell::new(None) };
        unsafe {
            // Prévenu avant les autres programmes à l'extinction.
            let _ = SetProcessShutdownParameters(0x3ff, 0);
            let f = fenetre(&v)?;
            SetEvent(if ports_ouverts { self.pret } else { self.sans_ports })?;
            let r = loop {
                let e = MsgWaitForMultipleObjects(Some(&self.attente), false, INFINITE, QS_ALLINPUT);
                match e.0 {
                    // L'appli est partie, proprement ou non, ou demande de couper.
                    0 | 1 | 0x80 => break v.couper(),
                    2 => break Ok(()),
                    3 => {
                        let mut m = MSG::default();
                        while PeekMessageW(&mut m, None, 0, 0, PM_REMOVE).as_bool() {
                            DispatchMessageW(&m);
                        }
                        // Windows s'éteint et le partage est coupé.
                        if let Some(r) = v.fait.take() {
                            break r;
                        }
                    }
                    _ => break Err(Error::from_thread()),
                }
            };
            let _ = DestroyWindow(f);
            r
        }
    }
}

struct Veille {
    couper: Couper,
    fait: Cell<Option<Result<()>>>,
}

impl Veille {
    /// Dans un autre fil : COM refuse de travailler pendant le message d'extinction.
    fn couper(&self) -> Result<()> {
        std::thread::spawn(self.couper).join().unwrap_or_else(|_| Err(Error::from(E_UNEXPECTED)))
    }
}

/// Fenêtre jamais montrée : c'est par elle que Windows annonce l'extinction ou la fermeture de session.
unsafe fn fenetre(v: &Veille) -> Result<HWND> {
    const CLASSE: PCWSTR = w!("WirelendGardien");
    unsafe {
        // Déjà enregistrée : sans importance.
        RegisterClassW(&WNDCLASSW { lpfnWndProc: Some(message), lpszClassName: CLASSE, ..Default::default() });
        let f = CreateWindowExW(WINDOW_EX_STYLE(0), CLASSE, w!("Wirelend guard"), WS_OVERLAPPED, 0, 0, 0, 0, None, None, None, None)?;
        SetWindowLongPtrW(f, GWLP_USERDATA, &raw const *v as isize);
        Ok(f)
    }
}

unsafe extern "system" fn message(f: HWND, m: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    unsafe {
        match m {
            WM_QUERYENDSESSION => {
                let _ = ShutdownBlockReasonCreate(f, w!("Wirelend: sharing is being turned off"));
                LRESULT(1)
            }
            // wParam nul : l'extinction est annulée.
            WM_ENDSESSION if w.0 != 0 => {
                // Posé par `fenetre`, et valable tant que `veiller` tourne.
                if let Some(v) = (GetWindowLongPtrW(f, GWLP_USERDATA) as *const Veille).as_ref() {
                    v.fait.set(Some(v.couper()));
                }
                LRESULT(0)
            }
            _ => DefWindowProcW(f, m, w, l),
        }
    }
}

/// Code de sortie d'une action qui réussit en tout ou en partie.
pub fn code(ports_ouverts: bool) -> i32 {
    if ports_ouverts { 0 } else { PORTS_REFUSES.0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    static COUPES: AtomicU32 = AtomicU32::new(0);

    fn couper() -> Result<()> {
        COUPES.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    /// Un gardien dans un fil, et le nombre de coupures après `fin`.
    fn essai(id: &str, fin: impl FnOnce(&dyn Fn(&str))) -> u32 {
        let avant = COUPES.load(Ordering::SeqCst);
        let objets: Vec<_> = ["couper", "partir", "pret", "sans-ports"].iter().map(|q| (*q, evenement(id, q).unwrap())).collect();
        let trouver = |q: &str| objets.iter().find(|o| o.0 == q).unwrap().1;
        let poste = id.to_string();
        let t = std::thread::spawn(move || Poste::prendre(&poste).unwrap().veiller(true, couper));
        assert_eq!(unsafe { WaitForSingleObject(trouver("pret"), 5000) }, WAIT_OBJECT_0);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(COUPES.load(Ordering::SeqCst), avant, "coupé trop tôt");
        fin(&|q| unsafe { SetEvent(trouver(q)).unwrap() });
        t.join().unwrap().unwrap();
        COUPES.load(Ordering::SeqCst) - avant
    }

    // Un seul test : le compteur et la fenêtre sont communs.
    #[test]
    fn quatre_fins() {
        let vie = |id: &str| unsafe { CreateMutexW(None, true, &nom(id, "vivant")) }.unwrap();
        let pid = std::process::id();
        let _tenu = vie(&pid.to_string());
        assert_eq!(essai(&format!("{pid}.1"), |s| s("couper")), 1);
        assert_eq!(essai(&format!("{pid}.2"), |s| s("partir")), 0);
        // Extinction annulée, puis confirmée.
        let n = essai(&format!("{pid}.3"), |_| unsafe {
            let f = FindWindowW(w!("WirelendGardien"), None).unwrap();
            let avant = COUPES.load(Ordering::SeqCst);
            assert_eq!(SendMessageW(f, WM_QUERYENDSESSION, None, None).0, 1);
            SendMessageW(f, WM_ENDSESSION, Some(WPARAM(0)), None);
            assert_eq!(COUPES.load(Ordering::SeqCst), avant);
            SendMessageW(f, WM_ENDSESSION, Some(WPARAM(1)), None);
        });
        assert_eq!(n, 1);
        // Appli disparue : le fil qui tient le mutex s'arrête sans le rendre.
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        let (pret, attendre) = std::sync::mpsc::channel();
        let autre = pid.wrapping_add(1_000_000);
        let t = std::thread::spawn(move || {
            unsafe { CreateMutexW(None, true, &nom(&autre.to_string(), "vivant")) }.unwrap();
            pret.send(()).unwrap();
            let _ = rx.recv();
        });
        attendre.recv().unwrap();
        assert_eq!(essai(&format!("{autre}.4"), |_| drop(tx)), 1);
        t.join().unwrap();
        // Identifiant qui n'en est pas un, ou appli inconnue.
        for id in ["", "1", "a.1", "1.b", "1.2.3", "..\\x.1", "4294967295.1"] {
            assert!(Poste::prendre(id).is_err(), "{id}");
        }
    }
}
