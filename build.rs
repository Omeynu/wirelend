fn main() {
    let config = slint_build::CompilerConfiguration::new()
        .with_bundled_translations("lang")
        .with_default_translation_context(slint_build::DefaultTranslationContext::None);
    slint_build::compile_with_config("ui/app.slint", config).expect("compilation de l'interface Slint");
    println!("cargo:rerun-if-changed=lang");
    // Icône de l'exe : ressource compilée par llvm-rc, que lld-link prend telle quelle.
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=ui/logo/wirelend.ico");
        let out = std::path::PathBuf::from(std::env::var("OUT_DIR").unwrap());
        let (rc, res) = (out.join("wirelend.rc"), out.join("wirelend.res"));
        let ico = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("ui/logo/wirelend.ico");
        std::fs::write(&rc, format!("1 ICON \"{}\"\n", ico.display().to_string().replace('\\', "/"))).unwrap();
        let ok = std::process::Command::new("llvm-rc").arg("/fo").arg(&res).arg(&rc).status().is_ok_and(|s| s.success());
        assert!(ok, "llvm-rc introuvable ou en échec : nécessaire pour l'icône de l'exe Windows");
        println!("cargo:rustc-link-arg-bins={}", res.display());
    }
}
