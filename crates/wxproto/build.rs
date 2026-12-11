//! Build the vendored SILK codec (Tencent's SILK SDK) and its bridge.
//!
//! Only used for voice notes. The SDK is C, so this needs a C compiler: on
//! Linux `cc` finds `cc`/`gcc` normally; on Windows-`gnu` it needs a
//! mingw-w64 `gcc` on `PATH` (the rustup toolchain's own `gcc` is enough).

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var_os("CARGO_FEATURE_VOICE_SILK").is_none() {
        return;
    }
    let src = std::path::Path::new("vendor/silk/src");
    let mut build = cc::Build::new();
    build
        .include("vendor/silk/interface")
        .include("vendor/silk/src")
        .warnings(false)
        .flag_if_supported("-fwrapv")
        .flag_if_supported("-fno-strict-aliasing");
    let mut files: Vec<_> = std::fs::read_dir(src)
        .expect("vendored SILK sources")
        .map(|entry| entry.expect("source entry").path())
        .filter(|path| path.extension().is_some_and(|e| e == "c"))
        .collect();
    files.sort();
    for file in &files {
        println!("cargo:rerun-if-changed={}", file.display());
        build.file(file);
    }
    build.file("src/aw_silk.c").compile("wxproto_silk");
    println!("cargo:rerun-if-changed=src/aw_silk.c");
    println!("cargo:rerun-if-changed=vendor/silk/interface");
    println!("cargo:rerun-if-changed=vendor/silk/src");
}
