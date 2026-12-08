use crate::job::JobGuard;
use anyhow::{anyhow, bail, Context, Result};
use crimson_core::errors::explain_unarc_error;
use crimson_core::freearc::{detect_pe_arch, discover_freearc_archives, PeArch};
use crimson_core::inno::{
    extract_runtime_from_setup, inspect_setup_metadata, patch_arc_ini, patch_cls_ini,
    patch_runtime_dir_cls_namespaces, ArchivePlanItem, ExtractTarget,
};
use crimson_core::verify::{verify_manifest, FileVerifyStatus};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[cfg(has_embedded_x86)]
const EMBEDDED_WORKER_X86: &[u8] = include_bytes!(env!("CRIMSON_WORKER_X86_PATH"));
#[cfg(not(has_embedded_x86))]
const EMBEDDED_WORKER_X86: &[u8] = &[];

#[cfg(has_embedded_x64)]
const EMBEDDED_WORKER_X64: &[u8] = include_bytes!(env!("CRIMSON_WORKER_X64_PATH"));
#[cfg(not(has_embedded_x64))]
const EMBEDDED_WORKER_X64: &[u8] = &[];

#[derive(Debug, Clone)]
pub struct DiscoveredArchive {
    pub path: PathBuf,
    pub filename: String,
    pub size_bytes: u64,
    pub target: ExtractTarget,
    pub enabled: bool,
}

#[derive(Debug, Clone)]
pub struct ScanReport {
    pub setup_version: Option<String>,
    pub archives: Vec<DiscoveredArchive>,
    pub has_unarc_in_bins: bool,
    pub manifest_file: Option<PathBuf>,
}

#[derive(Debug, Clone)]
pub struct ExtractRequest {
    pub setup_exe: Option<PathBuf>,
    pub bins_dir: PathBuf,
    pub dest_dir: PathBuf,
    pub archives: Vec<DiscoveredArchive>,
    pub ram_limit_mb: Option<u32>,
    pub cpu_percent: u32,
    pub verify_after: bool,
    pub apply_global_patch: bool,
    pub password: String,
}

#[derive(Debug, Clone)]
pub enum UiEvent {
    Log(String),
    Stage {
        step: usize,
        total_steps: usize,
        archive_name: String,
    },
    Progress {
        percent: Option<f32>,
        current_file: String,
    },
    Finished {
        ok: bool,
        message: String,
    },
}

pub fn strip_verbatim_prefix(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\") {
        PathBuf::from(stripped)
    } else {
        p.to_path_buf()
    }
}

/// Scans `setup.exe` (if present) and `bins_dir` to prepare the GUI queue.
pub fn scan_sources(setup_exe: Option<&Path>, bins_dir: &Path) -> Result<ScanReport> {
    let mut setup_version = None;
    let mut plan: Vec<ArchivePlanItem> = Vec::new();

    if let Some(setup) = setup_exe {
        if setup.is_file() {
            if let Ok(meta) = inspect_setup_metadata(setup) {
                setup_version = Some(meta.version_sig);
                plan = meta.plan;
            }
        }
    }

    let mut archives = Vec::new();
    let discovered = discover_freearc_archives(bins_dir)?;

    // First insert archives matching the compiled Pascal Script plan in exact order
    for item in &plan {
        let candidate = bins_dir.join(&item.filename);
        if candidate.is_file() {
            let size_bytes = fs::metadata(&candidate).map(|m| m.len()).unwrap_or(0);
            archives.push(DiscoveredArchive {
                path: candidate,
                filename: item.filename.clone(),
                size_bytes,
                target: item.target.clone(),
                enabled: true,
            });
        }
    }

    // Then append any remaining FreeArc archives found in bins_dir
    for p in discovered {
        if !archives.iter().any(|a| a.path == p) {
            let fname = p
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let size_bytes = fs::metadata(&p).map(|m| m.len()).unwrap_or(0);
            archives.push(DiscoveredArchive {
                path: p,
                filename: fname,
                size_bytes,
                target: ExtractTarget::DestRoot,
                enabled: true,
            });
        }
    }

    let has_unarc_in_bins = bins_dir.join("unarc.dll").is_file();
    let manifest_file = find_manifest_near(bins_dir);

    Ok(ScanReport {
        setup_version,
        archives,
        has_unarc_in_bins,
        manifest_file,
    })
}

fn find_manifest_near(dir: &Path) -> Option<PathBuf> {
    for candidate_dir in [dir.to_path_buf(), dir.join("MD5"), dir.join("_Redist")] {
        if let Ok(rd) = fs::read_dir(&candidate_dir) {
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() {
                    if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
                        if ext.eq_ignore_ascii_case("md5") || ext.eq_ignore_ascii_case("sfv") {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

fn resolve_worker_executable(arch: PeArch, runtime_dir: &Path) -> Result<PathBuf> {
    let (bytes, filename) = match arch {
        PeArch::X64 => (EMBEDDED_WORKER_X64, "crimson-worker-x64.exe"),
        PeArch::X86 | PeArch::Unknown => (EMBEDDED_WORKER_X86, "crimson-worker-x86.exe"),
    };

    if !bytes.is_empty() {
        let out = runtime_dir.join(filename);
        fs::write(&out, bytes)
            .with_context(|| format!("Gömülü worker yazılamadı: {}", out.display()))?;
        return Ok(out);
    }

    // Fallback: look next to current executable
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let beside = parent.join(filename);
            if beside.is_file() {
                return Ok(beside);
            }
            let generic = parent.join("crimson-worker.exe");
            if generic.is_file() {
                return Ok(generic);
            }
        }
    }

    bail!("Uygun mimari için {filename} bulunamadı")
}

pub fn run_extraction(
    req: ExtractRequest,
    cancel: Arc<AtomicBool>,
    active_job: Arc<Mutex<Option<Arc<JobGuard>>>>,
    tx: Sender<UiEvent>,
) {
    let res = run_extraction_inner(req, &cancel, &active_job, &tx);
    if let Ok(mut guard) = active_job.lock() {
        *guard = None;
    }
    match res {
        Ok(msg) => {
            let _ = tx.send(UiEvent::Finished { ok: true, message: msg });
        }
        Err(err) => {
            let canceled = cancel.load(Ordering::Relaxed);
            let msg = if canceled {
                "İşlem kullanıcı tarafından durduruldu.".to_string()
            } else {
                format!("{err:#}")
            };
            let _ = tx.send(UiEvent::Log(format!("[HATA] {msg}")));
            let _ = tx.send(UiEvent::Finished { ok: false, message: msg });
        }
    }
}

fn run_extraction_inner(
    req: ExtractRequest,
    cancel: &AtomicBool,
    active_job: &Mutex<Option<Arc<JobGuard>>>,
    tx: &Sender<UiEvent>,
) -> Result<String> {
    fs::create_dir_all(&req.dest_dir)
        .with_context(|| format!("Hedef klasör oluşturulamadı: {}", req.dest_dir.display()))?;
    let dest_dir = strip_verbatim_prefix(&fs::canonicalize(&req.dest_dir)?);

    if !dest_dir.to_string_lossy().is_ascii() {
        let _ = tx.send(UiEvent::Log(format!(
            "[UYARI] Hedef yol ASCII dışı karakterler içeriyor ({}). Bazı eski CLS araçları bundan etkilenebilir.",
            dest_dir.display()
        )));
    }

    let runtime_dir = dest_dir.join("_crimson_rt");
    let work_dir = dest_dir.join("_crimson_tmp");
    fs::create_dir_all(&runtime_dir)?;
    fs::create_dir_all(&work_dir)?;

    let mut embedded_md5: Option<PathBuf> = None;

    if let Some(setup) = &req.setup_exe {
        let setup_canon = strip_verbatim_prefix(&fs::canonicalize(setup)?);
        let _ = tx.send(UiEvent::Log(format!(
            "[Inno] {} ayrıştırılıyor...",
            setup_canon.display()
        )));
        let info = extract_runtime_from_setup(&setup_canon, &runtime_dir, req.apply_global_patch)?;
        let _ = tx.send(UiEvent::Log(format!(
            "[Inno] {} | {}/{} dosya SHA-1 ile doğrulandı | {} motor dosyası çıkarıldı | {} CLS yamalandı.",
            info.version_sig,
            info.verified_count,
            info.total_count,
            info.files.len(),
            info.patched_cls_files
        )));
        embedded_md5 = info.files.get("fitgirl.md5").cloned();
    } else {
        // Direct FreeArc Mode: copy unarc.dll, ini, and cls* from bins_dir to runtime_dir
        let _ = tx.send(UiEvent::Log(format!(
            "[FreeArc] setup.exe olmadan doğrudan motor dosyaları hazırlanıyor ({})...",
            req.bins_dir.display()
        )));
        copy_direct_runtime(&req.bins_dir, &runtime_dir)?;
        if req.apply_global_patch {
            let patched = patch_runtime_dir_cls_namespaces(&runtime_dir)?;
            if patched > 0 {
                let _ = tx.send(UiEvent::Log(format!(
                    "[CLS] {patched} dosyada Global\\ -> Local\\ yaması uygulandı."
                )));
            }
        }
    }

    let cls_ini = runtime_dir.join("CLS.ini");
    if cls_ini.is_file() {
        patch_cls_ini(&cls_ini, &work_dir, req.ram_limit_mb, Some(req.cpu_percent))?;
        let _ = tx.send(UiEvent::Log(format!(
            "[Ayar] CLS.ini güncellendi (Temp={}, RAM={}, CPU=%{}).",
            work_dir.display(),
            req.ram_limit_mb
                .map(|m| format!("{m} MB"))
                .unwrap_or_else(|| "Oto".into()),
            req.cpu_percent
        )));
    }

    let arc_ini = runtime_dir.join("arc.ini");
    if arc_ini.is_file() {
        patch_arc_ini(&arc_ini, req.ram_limit_mb, Some(req.cpu_percent))?;
    }

    let unarc_path = runtime_dir.join("unarc.dll");
    if !unarc_path.is_file() {
        bail!("unarc.dll bulunamadı. Lütfen geçerli bir setup.exe veya unarc.dll içeren klasör seçin.");
    }
    let arch = detect_pe_arch(&unarc_path)?;
    let worker_exe = resolve_worker_executable(arch, &runtime_dir)?;
    let _ = tx.send(UiEvent::Log(format!(
        "[Worker] unarc.dll mimarisi: {:?} -> {}",
        arch,
        worker_exe.file_name().unwrap().to_string_lossy()
    )));

    let selected: Vec<&DiscoveredArchive> = req.archives.iter().filter(|a| a.enabled).collect();
    if selected.is_empty() {
        bail!("Açılacak en az bir arşiv seçilmelidir.");
    }

    let total_steps = selected.len();
    for (idx, item) in selected.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            bail!("Kullanıcı tarafından iptal edildi");
        }

        let target_dir = match &item.target {
            ExtractTarget::RuntimeDir => runtime_dir.clone(),
            ExtractTarget::DestRoot => dest_dir.clone(),
            ExtractTarget::DestSubdir(sub) => {
                let d = dest_dir.join(sub);
                fs::create_dir_all(&d)?;
                d
            }
        };

        let _ = tx.send(UiEvent::Stage {
            step: idx + 1,
            total_steps,
            archive_name: item.filename.clone(),
        });
        let _ = tx.send(UiEvent::Log(format!(
            "[{}/{}] Açılıyor: {} -> {}",
            idx + 1,
            total_steps,
            item.filename,
            target_dir.display()
        )));

        run_worker_for_archive(
            &worker_exe,
            &runtime_dir,
            &item.path,
            &target_dir,
            &work_dir,
            &arc_ini,
            &req.password,
            cancel,
            active_job,
            tx,
        )?;

        if req.apply_global_patch && matches!(item.target, ExtractTarget::RuntimeDir) {
            let patched = patch_runtime_dir_cls_namespaces(&runtime_dir)?;
            if patched > 0 {
                let _ = tx.send(UiEvent::Log(format!(
                    "[CLS] Yeni çıkarılan araçlarda {patched} adet Global\\ -> Local\\ yaması yapıldı."
                )));
            }
        }
    }

    if req.verify_after && !cancel.load(Ordering::Relaxed) {
        if let Some(manifest) = embedded_md5.or_else(|| find_manifest_near(&req.bins_dir)) {
            let _ = tx.send(UiEvent::Log(format!(
                "[Doğrulama] {} kontrol ediliyor...",
                manifest.file_name().unwrap().to_string_lossy()
            )));
            let (ok, missing, mismatch) = verify_manifest(&manifest, &dest_dir, cancel, |p| {
                let pct = if p.total > 0 {
                    Some((p.checked as f32) / (p.total as f32))
                } else {
                    None
                };
                if p.status != FileVerifyStatus::Ok {
                    let tag = if p.status == FileVerifyStatus::Missing {
                        "EKSİK"
                    } else {
                        "BOZUK"
                    };
                    let _ = tx.send(UiEvent::Log(format!("  [{tag}] {}", p.current_file)));
                }
                let _ = tx.send(UiEvent::Progress {
                    percent: pct,
                    current_file: p.current_file,
                });
            })?;
            let _ = tx.send(UiEvent::Log(format!(
                "[Doğrulama] Sonuç: {ok} sağlam, {missing} eksik, {mismatch} bozuk."
            )));
            if mismatch > 0 {
                bail!("{mismatch} adet dosya bütünlük doğrulamasından geçemedi!");
            }
        }
    }

    let _ = fs::remove_dir_all(&work_dir);
    let _ = fs::remove_dir_all(&runtime_dir);

    Ok("Tüm arşivler sorunsuz şekilde çıkartıldı!".to_string())
}

fn copy_direct_runtime(src_dir: &Path, runtime_dir: &Path) -> Result<()> {
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let name = p
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let lower = name.to_ascii_lowercase();
        let needed = lower == "unarc.dll"
            || lower == "arc.ini"
            || lower == "cls.ini"
            || lower == "facompress.dll"
            || lower.starts_with("cls-")
            || lower.starts_with("xtool")
            || lower.starts_with("rz");
        if needed {
            fs::copy(&p, runtime_dir.join(&name))?;
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn run_worker_for_archive(
    worker_exe: &Path,
    runtime_dir: &Path,
    archive: &Path,
    dest_dir: &Path,
    work_dir: &Path,
    arc_ini: &Path,
    password: &str,
    cancel: &AtomicBool,
    active_job: &Mutex<Option<Arc<JobGuard>>>,
    tx: &Sender<UiEvent>,
) -> Result<()> {
    let job = Arc::new(JobGuard::new()?);

    let mut cmd = Command::new(worker_exe);
    cmd.arg("--runtime")
        .arg(runtime_dir)
        .arg("--archive")
        .arg(archive)
        .arg("--dest")
        .arg(dest_dir)
        .arg("--work")
        .arg(work_dir)
        .arg("--arc-ini")
        .arg(arc_ini);
    if !password.is_empty() {
        cmd.arg("--password").arg(password);
    }
    cmd.creation_flags(CREATE_NO_WINDOW)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .with_context(|| format!("Worker başlatılamadı: {}", worker_exe.display()))?;
    job.assign(&child)?;

    if let Ok(mut guard) = active_job.lock() {
        *guard = Some(job.clone());
    }

    let stdout = child.stdout.take().ok_or_else(|| anyhow!("Worker stdout alınamadı"))?;
    let stderr = child.stderr.take();

    let tx_err = tx.clone();
    let err_thread = stderr.map(|se| {
        std::thread::spawn(move || {
            let reader = BufReader::new(se);
            for line in reader.lines().map_while(Result::ok) {
                if !line.trim().is_empty() {
                    let _ = tx_err.send(UiEvent::Log(format!("[worker-err] {line}")));
                }
            }
        })
    });

    let mut total_bytes: u64 = 0;
    let mut written_bytes: u64 = 0;
    let mut current_file = String::new();
    let mut last_pct_int: i32 = -1;
    let mut done_code: Option<i32> = None;

    let reader = BufReader::new(stdout);
    for line in reader.lines().map_while(Result::ok) {
        if cancel.load(Ordering::Relaxed) {
            job.terminate();
            break;
        }
        if let Some(rest) = line.strip_prefix("@@ORIGSIZE:") {
            total_bytes = rest.trim().parse::<u64>().unwrap_or(0);
            last_pct_int = -1;
            let _ = tx.send(UiEvent::Progress {
                percent: if total_bytes > 0 { Some(0.0) } else { None },
                current_file: current_file.clone(),
            });
        } else if let Some(rest) = line.strip_prefix("@@WRITE:") {
            written_bytes = rest.trim().parse::<u64>().unwrap_or(0);
            let pct = if total_bytes > 0 {
                Some(((written_bytes as f64) / (total_bytes as f64)).clamp(0.0, 1.0) as f32)
            } else {
                None
            };
            let pct_int = pct.map(|p| (p * 100.0) as i32).unwrap_or(-1);
            if pct_int != last_pct_int || pct_int < 0 {
                last_pct_int = pct_int;
                let _ = tx.send(UiEvent::Progress {
                    percent: pct,
                    current_file: current_file.clone(),
                });
            }
        } else if let Some(rest) = line.strip_prefix("@@FILE:") {
            current_file = rest.trim().to_string();
            let _ = tx.send(UiEvent::Log(format!("    -> {current_file}")));
            let pct = if total_bytes > 0 {
                Some(((written_bytes as f64) / (total_bytes as f64)).clamp(0.0, 1.0) as f32)
            } else {
                None
            };
            let _ = tx.send(UiEvent::Progress {
                percent: pct,
                current_file: current_file.clone(),
            });
        } else if let Some(rest) = line.strip_prefix("@@ERROR:") {
            let _ = tx.send(UiEvent::Log(format!("[unarc HATA] {rest}")));
        } else if let Some(rest) = line.strip_prefix("@@DONE:") {
            done_code = rest.trim().parse::<i32>().ok();
        } else if !line.trim().is_empty() {
            let _ = tx.send(UiEvent::Log(line));
        }
    }

    let status = child.wait()?;
    if let Some(t) = err_thread {
        let _ = t.join();
    }

    if cancel.load(Ordering::Relaxed) {
        bail!("İşlem iptal edildi");
    }

    let rc = done_code.or_else(|| status.code()).unwrap_or(-1);
    if rc != 0 {
        bail!(
            "{} açılırken hata oluştu (kod {}): {}",
            archive.display(),
            rc,
            explain_unarc_error(rc)
        );
    }

    Ok(())
}

/// Runs standalone MD5/SFV verification in background for the GUI "Doğrula" button.
pub fn run_verify_only(
    manifest: PathBuf,
    dest_dir: PathBuf,
    cancel: Arc<AtomicBool>,
    tx: Sender<UiEvent>,
) {
    let _ = tx.send(UiEvent::Log(format!(
        "[Doğrulama] {} başlatıldı...",
        manifest.display()
    )));
    match verify_manifest(&manifest, &dest_dir, &cancel, |p| {
        if p.status != FileVerifyStatus::Ok {
            let tag = if p.status == FileVerifyStatus::Missing {
                "EKSİK"
            } else {
                "BOZUK"
            };
            let _ = tx.send(UiEvent::Log(format!("  [{tag}] {}", p.current_file)));
        }
        let pct = if p.total > 0 {
            Some((p.checked as f32) / (p.total as f32))
        } else {
            None
        };
        let _ = tx.send(UiEvent::Progress {
            percent: pct,
            current_file: p.current_file,
        });
    }) {
        Ok((ok, missing, mismatch)) => {
            let summary = format!("Doğrulama tamamlandı: {ok} sağlam, {missing} eksik, {mismatch} bozuk.");
            let _ = tx.send(UiEvent::Log(format!("[Doğrulama] {summary}")));
            let _ = tx.send(UiEvent::Finished {
                ok: mismatch == 0 && !cancel.load(Ordering::Relaxed),
                message: summary,
            });
        }
        Err(e) => {
            let msg = format!("Doğrulama hatası: {e:#}");
            let _ = tx.send(UiEvent::Log(format!("[HATA] {msg}")));
            let _ = tx.send(UiEvent::Finished { ok: false, message: msg });
        }
    }
}
