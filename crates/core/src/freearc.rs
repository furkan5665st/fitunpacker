use anyhow::{Context, Result};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X86,
    X64,
    Unknown,
}

/// Checks whether a file begins with the FreeArc magic header `ArC\x01`.
pub fn is_freearc_archive(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut magic = [0u8; 4];
    if f.read_exact(&mut magic).is_err() {
        return false;
    }
    &magic == b"ArC\x01"
}

/// Detects whether a Windows PE executable or DLL is 32-bit (x86) or 64-bit (x64).
pub fn detect_pe_arch(path: &Path) -> Result<PeArch> {
    let mut f =
        File::open(path).with_context(|| format!("Failed to open PE file: {}", path.display()))?;
    let mut dos = [0u8; 64];
    if f.read_exact(&mut dos).is_err() || &dos[0..2] != b"MZ" {
        return Ok(PeArch::Unknown);
    }
    let pe_off = u32::from_le_bytes(dos[60..64].try_into()?) as usize;
    let mut buf = vec![0u8; pe_off + 6];
    let mut f2 = File::open(path)?;
    if f2.read_exact(&mut buf).is_err() {
        return Ok(PeArch::Unknown);
    }
    if &buf[pe_off..pe_off + 4] != b"PE\0\0" {
        return Ok(PeArch::Unknown);
    }
    let machine = u16::from_le_bytes(buf[pe_off + 4..pe_off + 6].try_into()?);
    match machine {
        0x014C => Ok(PeArch::X86),
        0x8664 => Ok(PeArch::X64),
        _ => Ok(PeArch::Unknown),
    }
}

/// Scans `dir` for any FreeArc archive (`ArC\x01` magic), regardless of extension (`.bin`, `.arc`, `.doi`, `.bf`, etc.).
pub fn discover_freearc_archives(dir: &Path) -> Result<Vec<PathBuf>> {
    let mut archives = Vec::new();
    for entry in fs::read_dir(dir)
        .with_context(|| format!("Failed to read archive directory: {}", dir.display()))?
    {
        let entry = entry?;
        let path = entry.path();
        if path.is_file() && is_freearc_archive(&path) {
            archives.push(path);
        }
    }

    archives.sort_by(|a, b| {
        let na = a.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
        let nb = b.file_name().unwrap().to_string_lossy().to_ascii_lowercase();
        let rank = |s: &str| {
            if s.contains("selective") {
                2
            } else if s.contains("optional") {
                3
            } else if s.starts_with("fg-") || s.starts_with("data") || s.contains("part") {
                1
            } else {
                0
            }
        };
        rank(&na).cmp(&rank(&nb)).then_with(|| na.cmp(&nb))
    });

    Ok(archives)
}
