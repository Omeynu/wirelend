#!/bin/sh
# Version portable et installateur dans sortie/. Prérequis : rustup (cible x86_64-pc-windows-msvc), cargo-xwin, clang, lld, llvm-rc, nsis.
set -eu
cd "$(dirname "$0")"
# Debian nomme llvm-ar avec sa version.
export PATH="/usr/lib/llvm-19/bin:$PATH"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
cargo xwin build --release --locked --target x86_64-pc-windows-msvc
mkdir -p sortie
cp target/x86_64-pc-windows-msvc/release/wirelend.exe sortie/wirelend-portable.exe
makensis -V2 -INPUTCHARSET UTF8 -DVERSION="$version" -DEXE="$PWD/sortie/wirelend-portable.exe" -DICONE="$PWD/ui/logo/wirelend.ico" -DSORTIE="$PWD/sortie/wirelend-setup.exe" paquets/wirelend.nsi
ls -l sortie
