use std::path::PathBuf;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(has_embedded_x86)");
    println!("cargo::rustc-check-cfg=cfg(has_embedded_x64)");

    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let root_embedded = manifest_dir.join("..").join("..").join("embedded");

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
}
