use anyhow::{anyhow, bail, Context, Result};
use flate2::read::ZlibDecoder;
use lzma_rust2::{Lzma2Reader, LzmaReader};
use sha1::{Digest, Sha1};
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtractTarget {
    RuntimeDir,
    DestRoot,
    DestSubdir(String),
}

#[derive(Debug, Clone)]
pub struct ArchivePlanItem {
    pub filename: String,
    pub target: ExtractTarget,
}

#[derive(Debug, Clone)]
pub struct SetupMetadata {
    pub version_sig: String,
    pub plan: Vec<ArchivePlanItem>,
    pub embedded_count: usize,
}

#[derive(Debug)]
pub struct ExtractedSetup {
    pub version_sig: String,
    pub files: HashMap<String, PathBuf>,
    pub plan: Vec<ArchivePlanItem>,
    pub verified_count: usize,
    pub total_count: usize,
    pub patched_cls_files: usize,
}

#[derive(Debug, Clone)]
pub struct SetupLdrOffsets {
    pub offset_header: usize,
    pub offset_data: usize,
}

#[derive(Debug, Clone)]
struct FileLocationEntry {
    start_offset: u64,
    sub_offset: u64,
    orig_size: u64,
    comp_size: u64,
    sha1: [u8; 20],
    flags: u16,
}

/// Locate the `rDlPtS` TSetupLdrOffsetTable inside setup.exe (resource ID 11111),
/// with a fallback scan for `Inno Setup Setup Data (` and `zlb\x1a` for non-standard stubs.
pub fn find_offset_table(exe_bytes: &[u8]) -> Result<SetupLdrOffsets> {
    let magic = b"rDlPtS";
    let search_len = exe_bytes.len().min(2 * 1024 * 1024);
    if let Some(pos) = exe_bytes[..search_len]
        .windows(magic.len())
        .position(|w| w == magic)
    {
        if pos + 44 <= exe_bytes.len() {
            let t = &exe_bytes[pos..pos + 44];
            let offset_header = u32::from_le_bytes(t[32..36].try_into()?) as usize;
            let offset_data = u32::from_le_bytes(t[36..40].try_into()?) as usize;
            if offset_header + 64 <= exe_bytes.len()
                && exe_bytes[offset_header..offset_header + 64]
                    .starts_with(b"Inno Setup Setup Data")
            {
                return Ok(SetupLdrOffsets {
                    offset_header,
                    offset_data,
                });
            }
        }
    }

    // Fallback scan across the binary
    let hdr_magic = b"Inno Setup Setup Data (";
    let offset_header = exe_bytes
        .windows(hdr_magic.len())
        .position(|w| w == hdr_magic)
        .ok_or_else(|| anyhow!("Inno Setup header not found in setup.exe"))?;

    let offset_data = exe_bytes
        .windows(4)
        .position(|w| w == b"zlb\x1a")
        .unwrap_or(0);

    Ok(SetupLdrOffsets {
        offset_header,
        offset_data,
    })
}

/// Read an Inno Setup TCompressedBlockReader stream (4KB CRC32 chunks + raw LZMA1 or zlib).
fn read_compressed_block<R: Read>(r: &mut R) -> Result<Vec<u8>> {
    let mut hdr = [0u8; 9];
    r.read_exact(&mut hdr)?;
    let _header_crc = u32::from_le_bytes(hdr[0..4].try_into()?);
    let stored_size = u32::from_le_bytes(hdr[4..8].try_into()?) as usize;
    let compressed = hdr[8] != 0;

    let mut raw = Vec::with_capacity(stored_size);
    let mut rem = stored_size;
    while rem > 0 {
        let mut crc_buf = [0u8; 4];
        r.read_exact(&mut crc_buf)?;
        let expected_crc = u32::from_le_bytes(crc_buf);
        rem = rem.saturating_sub(4);

        let chunk_len = rem.min(4096);
        let mut chunk = vec![0u8; chunk_len];
        r.read_exact(&mut chunk)?;

        let actual_crc = crc32fast::hash(&chunk);
        if actual_crc != expected_crc {
            bail!(
                "Inno Setup header CRC32 mismatch (expected {expected_crc:#x}, got {actual_crc:#x})"
            );
        }
        raw.extend_from_slice(&chunk);
        rem -= chunk_len;
    }

    if !compressed {
        return Ok(raw);
    }

    if raw.len() < 5 {
        bail!("Compressed Inno Setup header block is truncated");
    }

    // Zlib header detection (0x78 0x01 / 0x5E / 0x9C / 0xDA)
    if raw[0] == 0x78 && matches!(raw[1], 0x01 | 0x5E | 0x9C | 0xDA) {
        let mut dec = ZlibDecoder::new(Cursor::new(&raw));
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Ok(out);
        }
    }

    // Raw LZMA1 (5-byte props: 1 byte lc/lp/pb + 4 byte dict_size)
    let props = raw[0];
    let dict_size = u32::from_le_bytes(raw[1..5].try_into()?);
    let mut reader =
        LzmaReader::new_with_props(Cursor::new(&raw[5..]), u64::MAX, props, dict_size, None)
            .map_err(|e| anyhow!("Failed to initialize LZMA1 decoder: {e}"))?;
    let mut out = Vec::new();
    reader
        .read_to_end(&mut out)
        .context("Failed to decompress Inno Setup LZMA1 header")?;
    Ok(out)
}

fn parse_file_locations(header2: &[u8]) -> Result<Vec<FileLocationEntry>> {
    // Inno Setup 5.5.x - 6.2.x uses 74-byte TSetupFileLocationEntry records
    let rec_size = if header2.len() % 74 == 0 {
        74usize
    } else if header2.len() % 78 == 0 {
        78usize
    } else {
        bail!(
            "Unsupported TSetupFileLocationEntry size (header2={} bytes)",
            header2.len()
        );
    };

    let count = header2.len() / rec_size;
    let mut locs = Vec::with_capacity(count);
    for idx in 0..count {
        let rec = &header2[idx * rec_size..(idx + 1) * rec_size];
        let start_offset = u32::from_le_bytes(rec[8..12].try_into()?) as u64;
        let sub_offset = u64::from_le_bytes(rec[12..20].try_into()?);
        let orig_size = u64::from_le_bytes(rec[20..28].try_into()?);
        let comp_size = u64::from_le_bytes(rec[28..36].try_into()?);
        let mut sha1 = [0u8; 20];
        sha1.copy_from_slice(&rec[36..56]);
        let flags = u16::from_le_bytes(rec[rec_size - 2..rec_size].try_into()?);
        locs.push(FileLocationEntry {
            start_offset,
            sub_offset,
            orig_size,
            comp_size,
            sha1,
            flags,
        });
    }
    Ok(locs)
}

/// Extract `{tmp}\...` and `{app}\...` filenames from header1 in exact record order.
/// Supports both Unicode `(u)` (UTF-16LE) and ANSI (8-bit) Inno Setup builds.
fn extract_embedded_filenames(header1: &[u8], is_unicode: bool) -> Vec<String> {
    let mut names = Vec::new();

    if is_unicode {
        let mut i = 4usize;
        while i + 12 <= header1.len() {
            let is_tmp = &header1[i..i + 12] == b"{\0t\0m\0p\0}\0\\\0";
            let is_app = &header1[i..i + 12] == b"{\0a\0p\0p\0}\0\\\0";
            if is_tmp || is_app {
                let byte_len = u32::from_le_bytes([
                    header1[i - 4],
                    header1[i - 3],
                    header1[i - 2],
                    header1[i - 1],
                ]) as usize;
                if byte_len >= 14
                    && byte_len <= 520
                    && byte_len % 2 == 0
                    && i + byte_len <= header1.len()
                {
                    let slice = &header1[i + 12..i + byte_len];
                    let mut valid = true;
                    let mut s = String::with_capacity(slice.len() / 2);
                    for ch in slice.chunks_exact(2) {
                        let u = u16::from_le_bytes([ch[0], ch[1]]);
                        if u < 0x20 || u > 0x7E {
                            valid = false;
                            break;
                        }
                        s.push(u as u8 as char);
                    }
                    if valid
                        && !s.is_empty()
                        && s.contains('.')
                        && !s.contains(' ')
                        && !s.contains('"')
                    {
                        let basename = Path::new(&s)
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or(&s)
                            .to_string();
                        if !names.contains(&basename) {
                            names.push(basename);
                        }
                        i += byte_len;
                        continue;
                    }
                }
            }
            i += 1;
        }
    } else {
        let mut i = 4usize;
        while i + 6 <= header1.len() {
            let is_tmp = &header1[i..i + 6] == b"{tmp}\\";
            let is_app = &header1[i..i + 6] == b"{app}\\";
            if is_tmp || is_app {
                let byte_len = u32::from_le_bytes([
                    header1[i - 4],
                    header1[i - 3],
                    header1[i - 2],
                    header1[i - 1],
                ]) as usize;
                if byte_len >= 7 && byte_len <= 260 && i + byte_len <= header1.len() {
                    let slice = &header1[i + 6..i + byte_len];
                    if slice.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                        let s = String::from_utf8_lossy(slice);
                        if !s.is_empty()
                            && s.contains('.')
                            && !s.contains(' ')
                            && !s.contains('"')
                        {
                            let basename = Path::new(s.as_ref())
                                .file_name()
                                .and_then(|n| n.to_str())
                                .unwrap_or(s.as_ref())
                                .to_string();
                            if !names.contains(&basename) {
                                names.push(basename);
                            }
                            i += byte_len;
                            continue;
                        }
                    }
                }
            }
            i += 1;
        }
    }

    names
}

/// Inno Setup 5.3.9+ TransformCallInstructions (Decode mode, 24-bit signed offset reversal).
pub fn decode_call_instructions(buf: &mut [u8]) {
    if buf.len() < 5 {
        return;
    }
    let mut i = 0usize;
    let limit = buf.len() - 5;
    while i <= limit {
        let op = buf[i];
        if op == 0xE8 || op == 0xE9 {
            let b4 = buf[i + 4];
            if b4 == 0x00 || b4 == 0xFF {
                let addr = (i + 5) as u32;
                let v24 = (buf[i + 1] as u32)
                    | ((buf[i + 2] as u32) << 8)
                    | ((buf[i + 3] as u32) << 16);
                let rel24 = v24.wrapping_sub(addr) & 0x00FF_FFFF;
                let top = if (rel24 & 0x0080_0000) != 0 {
                    b4 ^ 0xFF
                } else {
                    b4
                };
                let rel = rel24 | ((top as u32) << 24);
                buf[i + 1..i + 5].copy_from_slice(&rel.to_le_bytes());
            }
            i += 5;
        } else {
            i += 1;
        }
    }
}

/// Parse `{src}\<archive>` extraction targets from Inno Setup's compiled Pascal Script section.
pub fn parse_archive_plan(header1: &[u8]) -> Vec<ArchivePlanItem> {
    let mut plan: Vec<ArchivePlanItem> = Vec::new();
    let needle = b"{src}\\";
    let mut pos = 0usize;
    while pos + needle.len() < header1.len() {
        if let Some(rel) = header1[pos..].windows(needle.len()).position(|w| w == needle) {
            let start = pos + rel + needle.len();
            let mut end = start;
            while end < header1.len() && (0x21..=0x7E).contains(&header1[end]) {
                end += 1;
            }
            let fname = String::from_utf8_lossy(&header1[start..end]).to_string();
            let lower = fname.to_ascii_lowercase();
            if (lower.ends_with(".bin") || lower.ends_with(".arc") || lower.ends_with(".doi"))
                && !fname.contains('*')
                && !fname.contains('?')
            {
                let look_start = (pos + rel).saturating_sub(96);
                let before = &header1[look_start..pos + rel];
                let target = if before.windows(6).rposition(|w| w == b"{tmp}\\").is_some() {
                    ExtractTarget::RuntimeDir
                } else if let Some(idx) = before.windows(6).rposition(|w| w == b"{app}\\") {
                    let s_start = idx + 6;
                    let mut s_end = s_start;
                    while s_end < before.len() && (0x21..=0x7E).contains(&before[s_end]) {
                        s_end += 1;
                    }
                    let sub = String::from_utf8_lossy(&before[s_start..s_end])
                        .trim_matches('\\')
                        .to_string();
                    if sub.is_empty() {
                        ExtractTarget::DestRoot
                    } else {
                        ExtractTarget::DestSubdir(sub)
                    }
                } else {
                    ExtractTarget::DestRoot
                };

                if !plan
                    .iter()
                    .any(|p| p.filename.eq_ignore_ascii_case(&fname))
                {
                    plan.push(ArchivePlanItem {
                        filename: fname,
                        target,
                    });
                }
            }
            pos = end;
        } else {
            break;
        }
    }
    plan
}

fn decompress_solid_chunk(comp_slice: &[u8], flags: u16) -> Result<Vec<u8>> {
    // Check if chunk is marked uncompressed
    if (flags & 0x80) == 0 && comp_slice.get(0..4) == Some(b"MZ\x90\x00".as_slice()) {
        return Ok(comp_slice.to_vec());
    }

    // 1. Try LZMA2 (1-byte dict prop 0..=40)
    if let Some(&prop) = comp_slice.first() {
        if prop <= 40 {
            let dict_size = (2u32 | ((prop & 1) as u32)) << ((prop / 2) as u32 + 11);
            let mut lzma2 = Lzma2Reader::new(Cursor::new(&comp_slice[1..]), dict_size, None);
            let mut out = Vec::new();
            if lzma2.read_to_end(&mut out).is_ok() && !out.is_empty() {
                return Ok(out);
            }
        }
    }

    // 2. Try raw LZMA1 (5-byte props)
    if comp_slice.len() >= 5 {
        let props = comp_slice[0];
        let dict_size = u32::from_le_bytes(comp_slice[1..5].try_into()?);
        if let Ok(mut lzma1) =
            LzmaReader::new_with_props(Cursor::new(&comp_slice[5..]), u64::MAX, props, dict_size, None)
        {
            let mut out = Vec::new();
            if lzma1.read_to_end(&mut out).is_ok() && !out.is_empty() {
                return Ok(out);
            }
        }
    }

    // 3. Try zlib
    if comp_slice.len() >= 2 && comp_slice[0] == 0x78 {
        let mut dec = ZlibDecoder::new(Cursor::new(comp_slice));
        let mut out = Vec::new();
        if dec.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Ok(out);
        }
    }

    bail!("Failed to decompress Inno Setup solid stream (LZMA2/LZMA1/zlib)")
}

/// Inspect `setup.exe` headers without writing any files to disk (fast preview for GUI).
pub fn inspect_setup_metadata(setup_exe: &Path) -> Result<SetupMetadata> {
    let exe_bytes = fs::read(setup_exe)
        .with_context(|| format!("Failed to read setup.exe: {}", setup_exe.display()))?;
    let offsets = find_offset_table(&exe_bytes)?;

    let mut cursor = Cursor::new(&exe_bytes);
    cursor.seek(SeekFrom::Start(offsets.offset_header as u64))?;
    let mut sig = [0u8; 64];
    cursor.read_exact(&mut sig)?;
    let version_sig = String::from_utf8_lossy(&sig)
        .trim_end_matches('\0')
        .trim()
        .to_string();

    let header1 = read_compressed_block(&mut cursor)?;
    let header2 = read_compressed_block(&mut cursor)?;
    let locs = parse_file_locations(&header2)?;
    let plan = parse_archive_plan(&header1);

    Ok(SetupMetadata {
        version_sig,
        plan,
        embedded_count: locs.len(),
    })
}

/// Extract runtime files from `setup.exe` into `out_dir`, verify SHA-1 for every file,
/// skip bloat (music, Delphi skins, hosts modifier), and optionally patch `Global\` -> `Local\`.
pub fn extract_runtime_from_setup(
    setup_exe: &Path,
    out_dir: &Path,
    apply_global_patch: bool,
) -> Result<ExtractedSetup> {
    let exe_bytes = fs::read(setup_exe)
        .with_context(|| format!("Failed to read setup.exe: {}", setup_exe.display()))?;
    let offsets = find_offset_table(&exe_bytes)?;

    let mut cursor = Cursor::new(&exe_bytes);
    cursor.seek(SeekFrom::Start(offsets.offset_header as u64))?;
    let mut sig = [0u8; 64];
    cursor.read_exact(&mut sig)?;
    let version_sig = String::from_utf8_lossy(&sig)
        .trim_end_matches('\0')
        .trim()
        .to_string();
    let is_unicode = version_sig.contains("(u)") || version_sig.contains("(6.");

    let header1 = read_compressed_block(&mut cursor)?;
    let header2 = read_compressed_block(&mut cursor)?;
    let locs = parse_file_locations(&header2)?;
    let names = extract_embedded_filenames(&header1, is_unicode);
    let plan = parse_archive_plan(&header1);

    let data_start = offsets.offset_data;
    if data_start + 5 > exe_bytes.len() || &exe_bytes[data_start..data_start + 4] != b"zlb\x1a" {
        bail!("Inno Setup solid data block (zlb\\x1a) not found");
    }

    // Group entries by start_offset so multi-chunk setups also extract cleanly
    let mut chunk_cache: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
    for loc in &locs {
        if !chunk_cache.contains_key(&loc.start_offset) {
            let chunk_begin = data_start + 4 + (loc.start_offset as usize);
            let chunk_end = chunk_begin
                .checked_add(loc.comp_size as usize)
                .ok_or_else(|| anyhow!("Chunk size overflow"))?;
            if chunk_end > exe_bytes.len() {
                bail!("Inno Setup compressed data chunk exceeds file bounds");
            }
            let solid = decompress_solid_chunk(&exe_bytes[chunk_begin..chunk_end], loc.flags)?;
            chunk_cache.insert(loc.start_offset, solid);
        }
    }

    fs::create_dir_all(out_dir)?;

    let skip_list = [
        "idp.dll",
        "bass.dll",
        "botva2.dll",
        "callbackctrl.dll",
        "musicbutton.png",
        "music.mp3",
        "wintb.dll",
        "innocallback.dll",
        "english.ini",
        "host.cmd",
        "hosts.exe",
        "isdone.dll",
        "dxwebsetup.exe",
        "quicksfv.exe",
        "quicksfv.ini",
    ];

    let mut extracted = HashMap::new();
    let mut verified_count = 0usize;
    let mut patched_cls_files = 0usize;

    for (idx, loc) in locs.iter().enumerate() {
        let name = names
            .get(idx)
            .cloned()
            .unwrap_or_else(|| format!("embedded_{idx:02}.bin"));
        let solid = &chunk_cache[&loc.start_offset];
        let start = loc.sub_offset as usize;
        let end = start + loc.orig_size as usize;
        if end > solid.len() {
            bail!(
                "Embedded file out of bounds: {name} ({start}..{end} > {})",
                solid.len()
            );
        }

        let raw_slice = &solid[start..end];
        let mut data = raw_slice.to_vec();
        if (loc.flags & 0x10) != 0 {
            decode_call_instructions(&mut data);
            if Sha1::digest(&data).as_slice() != loc.sha1 {
                // Fallback: verify raw if this chunk wasn't call-transformed
                if Sha1::digest(raw_slice).as_slice() == loc.sha1 {
                    data = raw_slice.to_vec();
                } else {
                    bail!("SHA-1 verification failed: {name}");
                }
            }
        } else if Sha1::digest(&data).as_slice() != loc.sha1 {
            bail!("SHA-1 verification failed: {name}");
        }
        verified_count += 1;

        let lower = name.to_ascii_lowercase();
        if skip_list.contains(&lower.as_str()) {
            continue;
        }

        if apply_global_patch
            && lower.starts_with("cls-")
            && (lower.ends_with(".dll") || lower.ends_with(".exe"))
            && patch_global_to_local_bytes(&mut data) > 0
        {
            patched_cls_files += 1;
        }

        let dest_path = out_dir.join(&name);
        fs::write(&dest_path, &data).with_context(|| {
            format!(
                "Failed to write extracted runtime file: {}",
                dest_path.display()
            )
        })?;
        extracted.insert(lower, dest_path);
    }

    Ok(ExtractedSetup {
        version_sig,
        files: extracted,
        plan,
        verified_count,
        total_count: locs.len(),
        patched_cls_files,
    })
}

/// Replace null-terminated `Global\` (`47 6C 6F 62 61 6C 5C 00`) with `Local\\0\0`
/// so CLS plugins create shared memory mappings without requiring SeCreateGlobalPrivilege.
pub fn patch_global_to_local_bytes(buf: &mut [u8]) -> usize {
    let needle = b"Global\\\0";
    let replacement = b"Local\\\0\0";
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + needle.len() <= buf.len() {
        if &buf[i..i + needle.len()] == needle {
            buf[i..i + needle.len()].copy_from_slice(replacement);
            hits += 1;
            i += needle.len();
        } else {
            i += 1;
        }
    }
    hits
}

/// Scans `dir` (recursively) and patches `Global\` -> `Local\` in any CLS binary
/// (e.g. tools extracted from `fg-06.bin` or user-supplied direct runtime directories).
pub fn patch_runtime_dir_cls_namespaces(dir: &Path) -> Result<usize> {
    let mut patched_files = 0usize;
    if !dir.exists() {
        return Ok(0);
    }
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            patched_files += patch_runtime_dir_cls_namespaces(&path)?;
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".dll") || lower.ends_with(".exe")) {
            continue;
        }
        let Ok(mut bytes) = fs::read(&path) else {
            continue;
        };
        let looks_like_cls = lower.starts_with("cls")
            || bytes.windows(13).any(|w| w == b"Read_MapFile_")
            || bytes.windows(14).any(|w| w == b"Write_MapFile_");
        if looks_like_cls && patch_global_to_local_bytes(&mut bytes) > 0 {
            fs::write(&path, &bytes)?;
            patched_files += 1;
        }
    }
    Ok(patched_files)
}

/// Patch `CLS.ini` so `{app}` points to `temp_dir`, plus optional RAM & CPU thread limits.
pub fn patch_cls_ini(
    cls_ini_path: &Path,
    temp_dir: &Path,
    ram_limit_mb: Option<u32>,
    cpu_percent: Option<u32>,
) -> Result<()> {
    let raw = fs::read_to_string(cls_ini_path)
        .with_context(|| format!("Failed to read CLS.ini: {}", cls_ini_path.display()))?;
    let temp_str = temp_dir.to_string_lossy();
    let replaced = raw.replace("{app}", &temp_str);

    let mut lines = Vec::new();
    for line in replaced.lines() {
        let trimmed = line.trim();
        let mut updated = line.to_string();

        if let Some(limit_mb) = ram_limit_mb {
            if trimmed.starts_with("Memory=") {
                updated = format!("Memory={limit_mb}m");
            } else if trimmed.starts_with("MaxMemoryUsage=") {
                updated = format!("MaxMemoryUsage={limit_mb}m");
            } else if trimmed.starts_with("ldmfMaxMemoryUsage=") {
                updated = format!("ldmfMaxMemoryUsage={}m", (limit_mb / 2).max(256));
            }
        }

        if let Some(pct) = cpu_percent {
            if pct < 100 {
                if trimmed.starts_with("MaxThreadsUsage=") {
                    updated = format!("MaxThreadsUsage={pct}%");
                } else if trimmed.starts_with("Threads=") {
                    updated = format!("Threads={pct}p");
                }
            }
        }

        lines.push(updated);
    }

    fs::write(cls_ini_path, lines.join("\r\n"))?;
    Ok(())
}

/// Patch `arc.ini` memory flags (`-m4g`, `-m2g`) and CPU percentage (`-t100p`) when requested.
pub fn patch_arc_ini(
    arc_ini_path: &Path,
    ram_limit_mb: Option<u32>,
    cpu_percent: Option<u32>,
) -> Result<()> {
    let mut text = fs::read_to_string(arc_ini_path)
        .with_context(|| format!("Failed to read arc.ini: {}", arc_ini_path.display()))?;
    let mut changed = false;

    if let Some(limit_mb) = ram_limit_mb {
        let m4 = format!("-m{}m", limit_mb.min(4096));
        let m2 = format!("-m{}m", limit_mb.min(2048));
        if text.contains("-m4g") || text.contains("-m2g") {
            text = text.replace("-m4g", &m4).replace("-m2g", &m2);
            changed = true;
        }
    }

    if let Some(pct) = cpu_percent {
        if pct < 100 && text.contains("-t100p") {
            text = text.replace("-t100p", &format!("-t{pct}p"));
            changed = true;
        }
    }

    if changed {
        fs::write(arc_ini_path, text)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_test_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("crimson_test_{tag}_{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_patch_global_to_local_bytes_preserves_len() {
        let mut buf = b"foo\0Global\\\0Read_MapFile_\0bar\0Global\\\0Write_MapFile_".to_vec();
        let orig_len = buf.len();
        let count = patch_global_to_local_bytes(&mut buf);
        assert_eq!(count, 2);
        assert_eq!(buf.len(), orig_len);
        assert!(buf.windows(8).all(|w| w != b"Global\\\0"));
        assert!(buf.windows(8).any(|w| w == b"Local\\\0\0"));
    }

    #[test]
    fn test_decode_call_instructions_roundtrip() {
        // Construct a synthetic E8 call at offset 0 whose original relative offset is +0x1234
        let orig_rel: i32 = 0x1234;
        let addr: i32 = 5;
        let enc = (orig_rel + addr) as u32;
        let mut buf = vec![0xE8, 0, 0, 0, 0, 0x90, 0x90];
        buf[1..5].copy_from_slice(&enc.to_le_bytes());

        decode_call_instructions(&mut buf);
        let decoded = i32::from_le_bytes(buf[1..5].try_into().unwrap());
        assert_eq!(decoded, orig_rel);
    }

    #[test]
    fn test_patch_cls_and_arc_ini() {
        let dir = temp_test_dir("ini");
        let cls = dir.join("CLS.ini");
        fs::write(
            &cls,
            "[Srep]\r\nMemory=60%-2048m\r\nTempPath={app}\r\n[magic2]\r\nMaxThreadsUsage=100%\r\nMaxMemoryUsage=75%-10m\r\n",
        )
        .unwrap();
        patch_cls_ini(&cls, Path::new(r"D:\Tmp"), Some(2048), Some(75)).unwrap();
        let cls_out = fs::read_to_string(&cls).unwrap();
        assert!(cls_out.contains(r"TempPath=D:\Tmp"));
        assert!(cls_out.contains("Memory=2048m"));
        assert!(cls_out.contains("MaxMemoryUsage=2048m"));
        assert!(cls_out.contains("MaxThreadsUsage=75%"));

        let arc = dir.join("arc.ini");
        fs::write(&arc, "unpackcmd = rpf.exe -t100p -m4g <stdin> <stdout>\r\n").unwrap();
        patch_arc_ini(&arc, Some(2048), Some(50)).unwrap();
        let arc_out = fs::read_to_string(&arc).unwrap();
        assert!(arc_out.contains("-t50p"));
        assert!(arc_out.contains("-m2048m"));

        let _ = fs::remove_dir_all(&dir);
    }
}
