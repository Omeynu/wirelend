#![windows_subsystem = "windows"]
#[cfg(windows)]
mod appli;
#[cfg(windows)]
mod client;
#[cfg(windows)]
mod garde;
#[cfg(windows)]
mod windows;

#[cfg(windows)]
fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(code) = windows::action(&args) {
        std::process::exit(code);
    }
    // Action mal formée : ne pas ouvrir une fenêtre avec des droits élevés.
    if args.iter().any(|a| a.starts_with("--") && a != "--resume") {
        std::process::exit(0x8007_0057_u32 as i32); // E_INVALIDARG
    }
    appli::lancer(args.iter().any(|a| a == "--resume"));
}

#[cfg(not(windows))]
fn main() {
    eprintln!("Wirelend runs on Windows only.");
    std::process::exit(1);
}
