#!/bin/sh
# Exe Windows autonome dans sortie/. Prérequis : rustup (cible x86_64-pc-windows-msvc), cargo-xwin, clang, lld, llvm-rc.
set -eu
cd "$(dirname "$0")"
# Debian nomme llvm-ar avec sa version.
export PATH="/usr/lib/llvm-19/bin:$PATH"
cargo xwin build --release --locked --target x86_64-pc-windows-msvc
mkdir -p sortie
cp target/x86_64-pc-windows-msvc/release/wirelend.exe sortie/
ls -l sortie
