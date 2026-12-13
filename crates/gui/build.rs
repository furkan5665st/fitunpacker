use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_x86)");
    println!("cargo::rustc-check-cfg=cfg(has_embedded_x64)");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let repo_root = manifest_dir.join("..").join("..");
    let root_embedded = repo_root.join("embedded");

    let x86_path = std::env::var_os("FITUNPACKER_WORKER_X86")
        .map(PathBuf::from)
        .unwrap_or_else(|| root_embedded.join("fitunpacker-worker-x86.exe"));
    let x64_path = std::env::var_os("FITUNPACKER_WORKER_X64")
        .map(PathBuf::from)
        .unwrap_or_else(|| root_embedded.join("fitunpacker-worker-x64.exe"));

    println!("cargo::rerun-if-env-changed=FITUNPACKER_WORKER_X86");
    println!("cargo::rerun-if-env-changed=FITUNPACKER_WORKER_X64");

    if let Ok(meta) = std::fs::metadata(&x86_path) {
        if meta.is_file() && meta.len() > 0 {
            let abs = std::fs::canonicalize(&x86_path).unwrap_or(x86_path);
            println!("cargo::rustc-cfg=has_embedded_x86");
            println!("cargo::rustc-env=FITUNPACKER_WORKER_X86_PATH={}", abs.display());
            println!("cargo::rerun-if-changed={}", abs.display());
        }
    }

    if let Ok(meta) = std::fs::metadata(&x64_path) {
        if meta.is_file() && meta.len() > 0 {
            let abs = std::fs::canonicalize(&x64_path).unwrap_or(x64_path);
            println!("cargo::rustc-cfg=has_embedded_x64");
            println!("cargo::rustc-env=FITUNPACKER_WORKER_X64_PATH={}", abs.display());
            println!("cargo::rerun-if-changed={}", abs.display());
        }
    }

    let ico_path = repo_root.join("assets").join("icon.ico");
    println!("cargo::rerun-if-changed={}", ico_path.display());
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") && ico_path.is_file() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon(ico_path.to_str().unwrap());
        res.set("ProductName", "FitUnpacker");
        res.set("FileDescription", "FitUnpacker — Compact Rust Unpacker");
        if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu") {
            res.set_windres_path("windres");
        }
        res.compile().expect("Failed to compile Windows icon resource");
    }
}
