#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod job;
mod runner;

use crate::app::FitUnpackerApp;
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
            eprintln!("[error] {e:#}");
            std::process::exit(1);
        }
        return;
    }

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("FitUnpacker")
        .with_inner_size([420.0, 420.0])
        .with_resizable(false)
        .with_maximize_button(false);
    if let Some(icon) = load_window_icon() {
        viewport = viewport.with_icon(Arc::new(icon));
    }

    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };

    if let Err(e) = eframe::run_native(
        "FitUnpacker",
        options,
        Box::new(|cc| Ok(Box::new(FitUnpackerApp::new(cc)))),
    ) {
        eprintln!("Failed to launch GUI: {e}");
        std::process::exit(1);
    }
}

fn load_window_icon() -> Option<egui::IconData> {
    let bytes = include_bytes!("../../../assets/icon.png");
    let img = image::load_from_memory(bytes).ok()?.into_rgba8();
    let (width, height) = img.dimensions();
    Some(egui::IconData {
        rgba: img.into_raw(),
        width,
        height,
    })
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
                    "FitUnpacker CLI\n  fitunpacker.exe --cli --setup <setup.exe> --bins <dir> --dest <output> [--ram-limit 2048] [--cpu 100] [--skip-verify]"
                );
                return Ok(());
            }
            "-s" | "--setup" => {
                setup = Some(PathBuf::from(it.next().context("Missing --setup value")?));
            }
            "-b" | "--bins" => {
                bins = Some(PathBuf::from(it.next().context("Missing --bins value")?));
            }
            "-d" | "--dest" => {
                dest = Some(PathBuf::from(it.next().context("Missing --dest value")?));
            }
            "--ram-limit" => {
                ram_limit = Some(it.next().context("Missing --ram-limit value")?.parse()?);
            }
            "--cpu" => {
                cpu_percent = it.next().context("Missing --cpu value")?.parse()?;
            }
            "--password" => {
                password = it.next().context("Missing --password value")?.clone();
            }
            "--skip-verify" => verify_after = false,
            "--no-cls-patch" => apply_global_patch = false,
            other => bail!("Unknown argument: {other}"),
        }
    }

    let dest_dir = dest.context("--dest is required")?;
    let bins_dir = match bins {
        Some(b) => b,
        None => setup
            .as_ref()
            .and_then(|s| s.parent().map(|p| p.to_path_buf()))
            .context("--bins or --setup is required")?,
    };

    let report = scan_sources(setup.as_deref(), &bins_dir)?;
    if report.archives.is_empty() {
        bail!("No archives found in {}", bins_dir.display());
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
