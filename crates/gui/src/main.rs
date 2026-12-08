#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod job;
mod runner;

use crate::app::CrimsonApp;
use crate::job::JobGuard;
use crate::runner::{run_extraction, scan_sources, ExtractRequest, UiEvent};
use anyhow::{bail, Context, Result};
use eframe::egui;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{mpsc, Arc, Mutex};
use windows_sys::Win32::System::Console::{AttachConsole, ATTACH_PARENT_PROCESS};

fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.iter().any(|a| a == "--cli" || a == "-h" || a == "--help") {
        unsafe {
            AttachConsole(ATTACH_PARENT_PROCESS);
        }
        if let Err(e) = run_cli(&raw_args[1..]) {
            eprintln!("[HATA] {e:#}");
            std::process::exit(1);
        }
        return;
    }

    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Crimson Unpacker")
            .with_inner_size([840.0, 620.0])
            .with_min_inner_size([720.0, 520.0]),
        ..Default::default()
    };

    if let Err(e) = eframe::run_native(
        "Crimson Unpacker",
        options,
        Box::new(|cc| Ok(Box::new(CrimsonApp::new(cc)))),
    ) {
        eprintln!("GUI başlatılamadı: {e}");
        std::process::exit(1);
    }
}

fn run_cli(args: &[String]) -> Result<()> {
    let mut setup: Option<PathBuf> = None;
    let mut bins: Option<PathBuf> = None;
    let mut dest: Option<PathBuf> = None;
    let mut ram_limit: Option<u32> = None;
    let mut cpu_percent: u32 = 100;
    let mut verify_after = true;
    let mut apply_global_patch = true;
    let mut password = String::new();

    let mut it = args.iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--cli" => {}
            "-h" | "--help" => {
                println!(
                    "Crimson Unpacker CLI\n  crimson-unpacker.exe --cli --setup <setup.exe> --bins <klasör> --dest <hedef> [--ram-limit 2048] [--cpu 100] [--skip-verify]"
                );
                return Ok(());
            }
            "-s" | "--setup" => {
                setup = Some(PathBuf::from(it.next().context("--setup değeri eksik")?));
            }
            "-b" | "--bins" => {
                bins = Some(PathBuf::from(it.next().context("--bins değeri eksik")?));
            }
            "-d" | "--dest" => {
                dest = Some(PathBuf::from(it.next().context("--dest değeri eksik")?));
            }
            "--ram-limit" => {
                ram_limit = Some(it.next().context("--ram-limit değeri eksik")?.parse()?);
            }
            "--cpu" => {
                cpu_percent = it.next().context("--cpu değeri eksik")?.parse()?;
            }
            "--password" => {
                password = it.next().context("--password değeri eksik")?.clone();
            }
            "--skip-verify" => verify_after = false,
            "--no-cls-patch" => apply_global_patch = false,
            other => bail!("Bilinmeyen parametre: {other}"),
        }
    }

    let dest_dir = dest.context("--dest parametresi zorunludur")?;
    let bins_dir = match bins {
        Some(b) => b,
        None => setup
            .as_ref()
            .and_then(|s| s.parent().map(|p| p.to_path_buf()))
            .context("--bins veya --setup belirtilmelidir")?,
    };

    let report = scan_sources(setup.as_deref(), &bins_dir)?;
    if report.archives.is_empty() {
        bail!("{} içinde açılacak arşiv bulunamadı", bins_dir.display());
    }

    let req = ExtractRequest {
        setup_exe: setup,
        bins_dir,
        dest_dir,
        archives: report.archives,
        ram_limit_mb: ram_limit,
        cpu_percent,
        verify_after,
        apply_global_patch,
        password,
    };

    let (tx, rx) = mpsc::channel();
    let cancel = Arc::new(AtomicBool::new(false));
    let active_job: Arc<Mutex<Option<Arc<JobGuard>>>> = Arc::new(Mutex::new(None));
    let handle = std::thread::spawn(move || {
        run_extraction(req, cancel, active_job, tx);
    });

    let mut final_ok = false;
    while let Ok(ev) = rx.recv() {
        match ev {
            UiEvent::Log(line) => println!("{line}"),
            UiEvent::Stage {
                step,
                total_steps,
                archive_name,
            } => println!("=== [{step}/{total_steps}] {archive_name} ==="),
            UiEvent::Progress { .. } => {}
            UiEvent::Finished { ok, message } => {
                println!("{message}");
                final_ok = ok;
                break;
            }
        }
    }

    let _ = handle.join();
    if !final_ok {
        std::process::exit(1);
    }
    Ok(())
}
