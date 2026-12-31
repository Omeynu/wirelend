# Building from source

## On Windows

Install [Rust](https://rustup.rs), the Visual Studio C++ build tools and [LLVM](https://releases.llvm.org) (`llvm-rc` must be
in your `PATH`), then:

```sh
cargo build --release
```

The program is `target\release\wirelend.exe`.

## From Linux

`./construire.sh` builds the portable version and the installer into `sortie/`. It needs `nsis`, `cargo-xwin`, `clang`, `lld`, `llvm-rc` and the
`x86_64-pc-windows-msvc` target. `cargo-xwin` downloads the Windows SDK, under Microsoft's license terms.

## Tests

```sh
cargo test --lib                        # logic
cargo run --example clics               # clicks and typing in the real interface
cargo run --example captures -- folder  # screenshots with sample data
```

They also run on Linux, where the last two need an X display.

## Code layout

| File | Role |
|---|---|
| `src/etat.rs` | network state and what to say about it |
| `src/suivi.rs` | outages, new devices, backup source |
| `src/memoire.rs` | saved settings and data usage |
| `src/garde.rs` | second process that turns sharing off when the app ends |
| `src/lien.rs`, `src/dialogue.rs` | pairing and requests between two PCs |
| `src/diagnostic.rs`, `src/client.rs` | checks on a client PC |
| `paquets/wirelend.nsi` | installer (NSIS) |
| `src/vue.rs` | passes the state to the window |
| `src/windows.rs` | every call to Windows |
| `src/appli.rs` | window, tray icon and worker thread |
| `ui/app.slint` | interface, with translations in `lang/` |

The app runs without administrator rights. For actions that need them, it restarts itself elevated with one action (`--guard`,
`--ics-ports`, `--ics-stop`, `--client-repair` or `--pair`), whose arguments are checked before anything is done.
