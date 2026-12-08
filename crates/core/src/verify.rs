use anyhow::{Context, Result};
use crc32fast::Hasher as Crc32Hasher;
use md5::{Digest, Md5};
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Clone)]
pub struct VerifyProgress {
    pub checked: usize,
    pub total: usize,
    pub ok: usize,
    pub missing: usize,
    pub mismatch: usize,
    pub current_file: String,
    pub status: FileVerifyStatus,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileVerifyStatus {
    Ok,
    Missing,
    Mismatch,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ManifestKind {
    Md5,
    Sfv,
}

/// Verifies either `.md5` (`<32hex> *<relpath>`) or `.sfv` (`<relpath> <8hex>`) manifests in pure Rust.
pub fn verify_manifest(
    manifest_path: &Path,
    dest_dir: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(VerifyProgress),
) -> Result<(usize, usize, usize)> {
    let content = std::fs::read_to_string(manifest_path)
        .with_context(|| format!("Doğrulama dosyası okunamadı: {}", manifest_path.display()))?;

    let is_sfv = manifest_path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("sfv"));

    let mut entries: Vec<(ManifestKind, String, String)> = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(';') || trimmed.starts_with('#') {
            continue;
        }
        if is_sfv {
            if let Some((path_part, crc_part)) = trimmed.rsplit_once(' ') {
                let expected = crc_part.trim().to_ascii_lowercase();
                let rel = normalize_rel_path(path_part.trim());
                if expected.len() == 8
                    && expected.chars().all(|c| c.is_ascii_hexdigit())
                    && !rel.is_empty()
                {
                    entries.push((ManifestKind::Sfv, expected, rel));
                }
            }
        } else if let Some((hash_part, path_part)) = trimmed.split_once(' ') {
            let expected = hash_part.trim().to_ascii_lowercase();
            let rel = normalize_rel_path(path_part.trim().trim_start_matches('*'));
            if expected.len() == 32
                && expected.chars().all(|c| c.is_ascii_hexdigit())
                && !rel.is_empty()
            {
                entries.push((ManifestKind::Md5, expected, rel));
            }
        }
    }

    let total = entries.len();
    let mut ok = 0usize;
    let mut missing = 0usize;
    let mut mismatch = 0usize;
    let mut buf = vec![0u8; 1024 * 1024];

    for (idx, (kind, expected, rel)) in entries.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }

        let full_path = resolve_target_path(dest_dir, rel);
        let status = if !full_path.exists() {
            missing += 1;
            FileVerifyStatus::Missing
        } else {
            let file = File::open(&full_path)?;
            let mut reader = BufReader::new(file);
            let actual = match kind {
                ManifestKind::Md5 => {
                    let mut hasher = Md5::new();
                    loop {
                        let n = reader.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    format!("{:032x}", hasher.finalize())
                }
                ManifestKind::Sfv => {
                    let mut hasher = Crc32Hasher::new();
                    loop {
                        let n = reader.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        hasher.update(&buf[..n]);
                    }
                    format!("{:08x}", hasher.finalize())
                }
            };

            if actual == *expected {
                ok += 1;
                FileVerifyStatus::Ok
            } else {
                mismatch += 1;
                FileVerifyStatus::Mismatch
            }
        };

        on_progress(VerifyProgress {
            checked: idx + 1,
            total,
            ok,
            missing,
            mismatch,
            current_file: rel.clone(),
            status,
        });
    }

    Ok((ok, missing, mismatch))
}

fn normalize_rel_path(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_prefix("..\\") {
        s = stripped;
    } else if let Some(stripped) = s.strip_prefix("../") {
        s = stripped;
    }
    s.replace('\\', std::path::MAIN_SEPARATOR_STR)
        .replace('/', std::path::MAIN_SEPARATOR_STR)
}

fn resolve_target_path(dest_dir: &Path, rel: &str) -> std::path::PathBuf {
    let direct = dest_dir.join(rel);
    if direct.exists() {
        return direct;
    }
    // Fallback: if user pointed at `<dest>\game` instead of `<dest>`, strip leading `game\`
    if let Some(rest) = rel.strip_prefix(&format!("game{}", std::path::MAIN_SEPARATOR)) {
        let alt = dest_dir.join(rest);
        if alt.exists() {
            return alt;
        }
    }
    direct
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("crimson_verify_{tag}_{nanos}"));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_verify_md5_and_sfv() {
        let d = temp_dir("both");
        let payload = b"crimson-unpacker-payload";
        fs::write(d.join("data.bin"), payload).unwrap();

        let md5_hex = format!("{:032x}", Md5::digest(payload));
        let md5_file = d.join("test.md5");
        fs::write(&md5_file, format!("{md5_hex} *..\\data.bin\n")).unwrap();

        let cancel = AtomicBool::new(false);
        let (ok, missing, mismatch) = verify_manifest(&md5_file, &d, &cancel, |_| {}).unwrap();
        assert_eq!((ok, missing, mismatch), (1, 0, 0));

        let crc_hex = format!("{:08x}", crc32fast::hash(payload));
        let sfv_file = d.join("test.sfv");
        fs::write(&sfv_file, format!("data.bin {crc_hex}\n")).unwrap();
        let (ok2, missing2, mismatch2) = verify_manifest(&sfv_file, &d, &cancel, |_| {}).unwrap();
        assert_eq!((ok2, missing2, mismatch2), (1, 0, 0));

        let _ = fs::remove_dir_all(&d);
    }
}
