use crate::job::{free_disk_space_bytes, JobGuard};
use crate::runner::{
    run_extraction, run_verify_only, scan_sources, DiscoveredArchive, ExtractRequest, UiEvent,
};
use crimson_core::inno::ExtractTarget;
use eframe::egui::{self, Color32, FontData, FontDefinitions, FontFamily, RichText, Rounding, Stroke};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

// Black & Crimson Red palette
const BG_WINDOW: Color32 = Color32::from_rgb(10, 10, 13); // #0A0A0D
const BG_PANEL: Color32 = Color32::from_rgb(18, 18, 23);  // #121217
const BG_INPUT: Color32 = Color32::from_rgb(24, 24, 30);  // #18181E
const BG_LOG: Color32 = Color32::from_rgb(8, 8, 10);      // #08080A
const BORDER_SUBTLE: Color32 = Color32::from_rgb(44, 22, 26);
const CRIMSON: Color32 = Color32::from_rgb(220, 38, 38);  // #DC2626
const CRIMSON_HOVER: Color32 = Color32::from_rgb(239, 68, 68);
const CRIMSON_DIM: Color32 = Color32::from_rgb(127, 29, 29);
const TEXT_PRIMARY: Color32 = Color32::from_rgb(242, 242, 245);
const TEXT_MUTED: Color32 = Color32::from_rgb(156, 163, 175);
const SUCCESS_GREEN: Color32 = Color32::from_rgb(34, 197, 94);
const WARN_AMBER: Color32 = Color32::from_rgb(245, 158, 11);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RamChoice {
    Auto,
    Mb2048,
    Mb3072,
    Mb4096,
    Mb6144,
    Mb8192,
}

impl RamChoice {
    fn label(self) -> &'static str {
        match self {
            RamChoice::Auto => "Otomatik",
            RamChoice::Mb2048 => "2 GB",
            RamChoice::Mb3072 => "3 GB",
            RamChoice::Mb4096 => "4 GB",
            RamChoice::Mb6144 => "6 GB",
            RamChoice::Mb8192 => "8 GB",
        }
    }

    fn mb(self) -> Option<u32> {
        match self {
            RamChoice::Auto => None,
            RamChoice::Mb2048 => Some(2048),
            RamChoice::Mb3072 => Some(3072),
            RamChoice::Mb4096 => Some(4096),
            RamChoice::Mb6144 => Some(6144),
            RamChoice::Mb8192 => Some(8192),
        }
    }
}

pub struct CrimsonApp {
    setup_path: String,
    bins_dir: String,
    dest_dir: String,
    password: String,
    ram_choice: RamChoice,
    cpu_percent: u32,
    verify_after: bool,
    apply_global_patch: bool,

    setup_version: Option<String>,
    manifest_file: Option<PathBuf>,
    archives: Vec<DiscoveredArchive>,

    running: bool,
    started_at: Option<Instant>,
    stage_text: String,
    current_file: String,
    progress_pct: Option<f32>,
    status_banner: Option<(bool, String)>,
    logs: Vec<String>,

    cancel_flag: Arc<AtomicBool>,
    active_job: Arc<Mutex<Option<Arc<JobGuard>>>>,
    rx: Option<Receiver<UiEvent>>,
}

impl CrimsonApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts_and_theme(&cc.egui_ctx);
        Self {
            setup_path: String::new(),
            bins_dir: String::new(),
            dest_dir: String::new(),
            password: String::new(),
            ram_choice: RamChoice::Auto,
            cpu_percent: 100,
            verify_after: true,
            apply_global_patch: true,
            setup_version: None,
            manifest_file: None,
            archives: Vec::new(),
            running: false,
            started_at: None,
            stage_text: "Hazır".to_string(),
            current_file: String::new(),
            progress_pct: None,
            status_banner: None,
            logs: vec![
                "Crimson Unpacker hazır. setup.exe veya sıkıştırılmış oyun klasörünü sürükleyip bırakabilirsiniz."
                    .to_string(),
            ],
            cancel_flag: Arc::new(AtomicBool::new(false)),
            active_job: Arc::new(Mutex::new(None)),
            rx: None,
        }
    }

    fn push_log(&mut self, line: String) {
        self.logs.push(line);
        if self.logs.len() > 2000 {
            let drain = self.logs.len() - 2000;
            self.logs.drain(0..drain);
        }
    }

    fn rescan(&mut self) {
        let setup = if self.setup_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.setup_path.trim()))
        };
        let bins = if self.bins_dir.trim().is_empty() {
            setup
                .as_ref()
                .and_then(|s| s.parent().map(|p| p.to_path_buf()))
        } else {
            Some(PathBuf::from(self.bins_dir.trim()))
        };

        let Some(bins_path) = bins else {
            return;
        };
        if self.bins_dir.trim().is_empty() {
            self.bins_dir = bins_path.to_string_lossy().to_string();
        }
        if !bins_path.is_dir() {
            self.push_log(format!("[UYARI] Klasör bulunamadı: {}", bins_path.display()));
            return;
        }

        match scan_sources(setup.as_deref(), &bins_path) {
            Ok(report) => {
                self.setup_version = report.setup_version.clone();
                self.manifest_file = report.manifest_file.clone();
                self.archives = report.archives;
                let total_gb: f64 = self
                    .archives
                    .iter()
                    .map(|a| a.size_bytes as f64)
                    .sum::<f64>()
                    / (1024.0 * 1024.0 * 1024.0);
                self.push_log(format!(
                    "[Tarama] {} | {} arşiv bulundu (Toplam {:.2} GB){}",
                    self.setup_version
                        .as_deref()
                        .unwrap_or("Doğrudan FreeArc Modu"),
                    self.archives.len(),
                    total_gb,
                    if report.has_unarc_in_bins && self.setup_version.is_none() {
                        " [unarc.dll mevcut]"
                    } else {
                        ""
                    }
                ));
            }
            Err(e) => {
                self.push_log(format!("[UYARI] Tarama hatası: {e:#}"));
            }
        }
    }

    fn handle_dropped_path(&mut self, path: &Path) {
        if path.is_dir() {
            self.bins_dir = path.to_string_lossy().to_string();
            let candidate_setup = path.join("setup.exe");
            if candidate_setup.is_file() {
                self.setup_path = candidate_setup.to_string_lossy().to_string();
            }
            self.rescan();
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "exe" {
                self.setup_path = path.to_string_lossy().to_string();
                if let Some(parent) = path.parent() {
                    self.bins_dir = parent.to_string_lossy().to_string();
                }
                self.rescan();
            } else {
                if let Some(parent) = path.parent() {
                    self.bins_dir = parent.to_string_lossy().to_string();
                    let candidate_setup = parent.join("setup.exe");
                    if candidate_setup.is_file() && self.setup_path.trim().is_empty() {
                        self.setup_path = candidate_setup.to_string_lossy().to_string();
                    }
                }
                self.rescan();
            }
        }
    }

    fn start_extraction(&mut self) {
        if self.running {
            return;
        }
        if self.archives.is_empty() {
            self.rescan();
        }
        if self.dest_dir.trim().is_empty() {
            self.status_banner = Some((false, "Lütfen oyunun kurulacağı hedef klasörü seçin.".into()));
            return;
        }
        if self.archives.iter().all(|a| !a.enabled) {
            self.status_banner = Some((false, "Açılacak arşiv bulunamadı veya hiçbiri seçilmedi.".into()));
            return;
        }

        self.cancel_flag.store(false, Ordering::Relaxed);
        self.running = true;
        self.started_at = Some(Instant::now());
        self.progress_pct = Some(0.0);
        self.stage_text = "Hazırlanıyor...".to_string();
        self.current_file.clear();
        self.status_banner = None;

        let setup_exe = if self.setup_path.trim().is_empty() {
            None
        } else {
            Some(PathBuf::from(self.setup_path.trim()))
        };

        let req = ExtractRequest {
            setup_exe,
            bins_dir: PathBuf::from(self.bins_dir.trim()),
            dest_dir: PathBuf::from(self.dest_dir.trim()),
            archives: self.archives.clone(),
            ram_limit_mb: self.ram_choice.mb(),
            cpu_percent: self.cpu_percent,
            verify_after: self.verify_after,
            apply_global_patch: self.apply_global_patch,
            password: self.password.clone(),
        };

        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        let cancel = self.cancel_flag.clone();
        let active_job = self.active_job.clone();
        std::thread::spawn(move || {
            run_extraction(req, cancel, active_job, tx);
        });
    }

    fn start_verify(&mut self) {
        if self.running {
            return;
        }
        let manifest = if let Some(m) = &self.manifest_file {
            m.clone()
        } else if let Some(m) = rfd::FileDialog::new()
            .add_filter("Doğrulama Listesi", &["md5", "sfv"])
            .pick_file()
        {
            m
        } else {
            return;
        };

        if self.dest_dir.trim().is_empty() {
            self.status_banner = Some((false, "Doğrulama için hedef oyun klasörünü seçin.".into()));
            return;
        }

        self.cancel_flag.store(false, Ordering::Relaxed);
        self.running = true;
        self.started_at = Some(Instant::now());
        self.progress_pct = Some(0.0);
        self.stage_text = "Bütünlük Doğrulanıyor...".to_string();
        self.current_file.clear();
        self.status_banner = None;

        let dest = PathBuf::from(self.dest_dir.trim());
        let cancel = self.cancel_flag.clone();
        let (tx, rx) = mpsc::channel();
        self.rx = Some(rx);
        std::thread::spawn(move || {
            run_verify_only(manifest, dest, cancel, tx);
        });
    }

    fn cancel_current(&mut self) {
        self.cancel_flag.store(true, Ordering::Relaxed);
        if let Ok(guard) = self.active_job.lock() {
            if let Some(job) = guard.as_ref() {
                job.terminate();
            }
        }
        self.push_log("[İptal] Durdurma sinyali gönderildi, alt süreçler kapatılıyor...".into());
    }

    fn poll_events(&mut self) {
        let mut finished = None;
        let mut pending_logs = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UiEvent::Log(line) => pending_logs.push(line),
                    UiEvent::Stage {
                        step,
                        total_steps,
                        archive_name,
                    } => {
                        self.stage_text = format!("[{step}/{total_steps}] {archive_name}");
                        self.progress_pct = None;
                    }
                    UiEvent::Progress {
                        percent,
                        current_file,
                    } => {
                        self.progress_pct = percent;
                        if !current_file.is_empty() {
                            self.current_file = current_file;
                        }
                    }
                    UiEvent::Finished { ok, message } => {
                        finished = Some((ok, message));
                    }
                }
            }
        }
        for line in pending_logs {
            self.push_log(line);
        }
        if let Some((ok, msg)) = finished {
            self.running = false;
            self.rx = None;
            if ok {
                self.progress_pct = Some(1.0);
                self.stage_text = "Tamamlandı".to_string();
            } else {
                self.stage_text = "Durduruldu / Hata".to_string();
            }
            self.status_banner = Some((ok, msg));
        }
    }
}

impl eframe::App for CrimsonApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        if self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(80));
        }

        // Drag & drop handling
        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() && !self.running {
            for f in dropped {
                if let Some(p) = f.path {
                    self.handle_dropped_path(&p);
                }
            }
        }

        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG_WINDOW).inner_margin(16.0))
            .show(ctx, |ui| {
                // Header
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("CRIMSON")
                            .size(22.0)
                            .strong()
                            .color(CRIMSON),
                    );
                    ui.label(
                        RichText::new("UNPACKER")
                            .size(22.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let badge = self
                            .setup_version
                            .as_deref()
                            .unwrap_or("FreeArc / Inno Setup");
                        ui.label(RichText::new(badge).size(12.0).color(TEXT_MUTED));
                    });
                });

                ui.add_space(4.0);
                ui.colored_label(CRIMSON_DIM, "──────────────────────────────────────────────────────────────────────────────────");
                ui.add_space(8.0);

                // Source & Destination Card
                egui::Frame::none()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        egui::Grid::new("paths_grid")
                            .num_columns(3)
                            .spacing([8.0, 8.0])
                            .show(ui, |ui| {
                                ui.label(RichText::new("Setup EXE (Opsiyonel):").color(TEXT_MUTED));
                                ui.add_enabled(
                                    !self.running,
                                    egui::TextEdit::singleline(&mut self.setup_path)
                                        .desired_width(480.0)
                                        .hint_text("C:\\Oyun\\setup.exe (veya sürükleyip bırakın)"),
                                );
                                if ui.add_enabled(!self.running, crimson_outline_btn("Seç...")).clicked() {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .add_filter("Setup / Arşiv", &["exe", "bin", "arc", "doi"])
                                        .pick_file()
                                    {
                                        self.handle_dropped_path(&p);
                                    }
                                }
                                ui.end_row();

                                ui.label(RichText::new("Arşiv Klasörü (.bin/.arc):").color(TEXT_MUTED));
                                ui.add_enabled(
                                    !self.running,
                                    egui::TextEdit::singleline(&mut self.bins_dir)
                                        .desired_width(480.0)
                                        .hint_text("C:\\Oyun"),
                                );
                                ui.horizontal(|ui| {
                                    if ui.add_enabled(!self.running, crimson_outline_btn("Klasör...")).clicked() {
                                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                            self.handle_dropped_path(&p);
                                        }
                                    }
                                    if ui.add_enabled(!self.running, crimson_outline_btn("Tara")).clicked() {
                                        self.rescan();
                                    }
                                });
                                ui.end_row();

                                ui.label(RichText::new("Kurulum Hedefi:").color(TEXT_MUTED));
                                ui.add_enabled(
                                    !self.running,
                                    egui::TextEdit::singleline(&mut self.dest_dir)
                                        .desired_width(480.0)
                                        .hint_text("D:\\Games\\Oyun"),
                                );
                                if ui.add_enabled(!self.running, crimson_outline_btn("Hedef...")).clicked() {
                                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                        self.dest_dir = p.to_string_lossy().to_string();
                                    }
                                }
                                ui.end_row();
                            });

                        // Free disk space & ASCII path warning
                        if !self.dest_dir.trim().is_empty() {
                            ui.add_space(4.0);
                            let dest_p = Path::new(self.dest_dir.trim());
                            ui.horizontal(|ui| {
                                if let Some(free) = free_disk_space_bytes(dest_p) {
                                    let free_gb = free as f64 / (1024.0 * 1024.0 * 1024.0);
                                    let color = if free_gb < 20.0 { WARN_AMBER } else { TEXT_MUTED };
                                    ui.label(
                                        RichText::new(format!("Diskte boş alan: {free_gb:.1} GB"))
                                            .size(12.0)
                                            .color(color),
                                    );
                                }
                                if !self.dest_dir.is_ascii() {
                                    ui.label(
                                        RichText::new("  •  Uyarı: Hedef yolda Türkçe/ASCII dışı karakter var!")
                                            .size(12.0)
                                            .color(WARN_AMBER),
                                    );
                                }
                            });
                        }
                    });

                ui.add_space(8.0);

                // Options Bar
                egui::Frame::none()
                    .fill(BG_PANEL)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(Rounding::same(8.0))
                    .inner_margin(10.0)
                    .show(ui, |ui| {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("RAM Sınırı:").color(TEXT_MUTED));
                            egui::ComboBox::from_id_salt("ram_limit_combo")
                                .selected_text(self.ram_choice.label())
                                .show_ui(ui, |ui| {
                                    for c in [
                                        RamChoice::Auto,
                                        RamChoice::Mb2048,
                                        RamChoice::Mb3072,
                                        RamChoice::Mb4096,
                                        RamChoice::Mb6144,
                                        RamChoice::Mb8192,
                                    ] {
                                        ui.selectable_value(&mut self.ram_choice, c, c.label());
                                    }
                                });

                            ui.add_space(10.0);
                            ui.label(RichText::new("CPU:").color(TEXT_MUTED));
                            egui::ComboBox::from_id_salt("cpu_pct_combo")
                                .selected_text(format!("%{}", self.cpu_percent))
                                .show_ui(ui, |ui| {
                                    for pct in [100u32, 75, 50] {
                                        ui.selectable_value(&mut self.cpu_percent, pct, format!("%{pct}"));
                                    }
                                });

                            ui.add_space(10.0);
                            ui.add_enabled(!self.running, egui::Checkbox::new(&mut self.verify_after, "MD5 Doğrula"));
                            ui.add_enabled(
                                !self.running,
                                egui::Checkbox::new(&mut self.apply_global_patch, "CLS Global→Local Yaması"),
                            );

                            ui.add_space(8.0);
                            ui.label(RichText::new("Parola:").color(TEXT_MUTED));
                            ui.add_enabled(
                                !self.running,
                                egui::TextEdit::singleline(&mut self.password)
                                    .password(true)
                                    .desired_width(90.0)
                                    .hint_text("(varsa)"),
                            );
                        });
                    });

                ui.add_space(8.0);

                // Archive Queue (collapsible / scrollable)
                if !self.archives.is_empty() {
                    egui::Frame::none()
                        .fill(BG_PANEL)
                        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(10.0)
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new(format!("Arşiv Sırası ({})", self.archives.len()))
                                    .strong()
                                    .color(TEXT_PRIMARY),
                            );
                            ui.add_space(4.0);
                            egui::ScrollArea::vertical()
                                .id_salt("archives_scroll")
                                .max_height(105.0)
                                .show(ui, |ui| {
                                    for item in &mut self.archives {
                                        let size_str = if item.size_bytes >= 1024 * 1024 * 1024 {
                                            format!("{:.2} GB", item.size_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
                                        } else {
                                            format!("{:.1} MB", item.size_bytes as f64 / (1024.0 * 1024.0))
                                        };
                                        let tag = match &item.target {
                                            ExtractTarget::RuntimeDir => "[motor]",
                                            ExtractTarget::DestRoot => "[kök]",
                                            ExtractTarget::DestSubdir(sub) => sub.as_str(),
                                        };
                                        ui.horizontal(|ui| {
                                            ui.add_enabled(
                                                !self.running,
                                                egui::Checkbox::new(&mut item.enabled, &item.filename),
                                            );
                                            ui.label(RichText::new(size_str).size(12.0).color(TEXT_MUTED));
                                            ui.label(RichText::new(format!("-> {tag}")).size(12.0).color(CRIMSON_HOVER));
                                        });
                                    }
                                });
                        });
                    ui.add_space(8.0);
                }

                // Action Buttons
                ui.horizontal(|ui| {
                    let start_btn = egui::Button::new(
                        RichText::new("  ÇIKARTMAYI BAŞLAT  ")
                            .strong()
                            .size(14.0)
                            .color(Color32::WHITE),
                    )
                    .fill(if self.running { CRIMSON_DIM } else { CRIMSON })
                    .rounding(Rounding::same(6.0))
                    .min_size(egui::vec2(0.0, 34.0));

                    if ui.add_enabled(!self.running, start_btn).clicked() {
                        self.start_extraction();
                    }

                    if self.running {
                        let stop_btn = egui::Button::new(
                            RichText::new("  DURDUR  ").strong().size(13.0).color(TEXT_PRIMARY),
                        )
                        .fill(Color32::from_rgb(45, 20, 24))
                        .stroke(Stroke::new(1.0_f32, CRIMSON))
                        .rounding(Rounding::same(6.0))
                        .min_size(egui::vec2(0.0, 34.0));
                        if ui.add(stop_btn).clicked() {
                            self.cancel_current();
                        }
                    }

                    let verify_btn = crimson_outline_btn("MD5 / SFV Doğrula").min_size(egui::vec2(0.0, 34.0));
                    if ui.add_enabled(!self.running, verify_btn).clicked() {
                        self.start_verify();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(crimson_outline_btn("Logu Kopyala").min_size(egui::vec2(0.0, 34.0))).clicked() {
                            ctx.copy_text(self.logs.join("\n"));
                        }
                    });
                });

                ui.add_space(8.0);

                // Progress Section
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.stage_text).strong().color(TEXT_PRIMARY));
                    if !self.current_file.is_empty() {
                        ui.label(RichText::new(format!("• {}", self.current_file)).color(TEXT_MUTED));
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if let Some(t) = self.started_at {
                            let secs = t.elapsed().as_secs();
                            ui.label(
                                RichText::new(format!("{:02}:{:02}", secs / 60, secs % 60))
                                    .monospace()
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                });
                ui.add_space(4.0);

                let bar_fraction = match self.progress_pct {
                    Some(p) => p,
                    None if self.running => {
                        let t = ctx.input(|i| i.time) as f32;
                        (t * 0.45).fract()
                    }
                    None => 0.0,
                };
                let bar_text = match self.progress_pct {
                    Some(p) => format!("%{:.0}", (p * 100.0).clamp(0.0, 100.0)),
                    None if self.running => "Açılıyor / Yeniden Kodlanıyor...".to_string(),
                    None => "Beklemede".to_string(),
                };
                let pb = egui::ProgressBar::new(bar_fraction)
                    .fill(CRIMSON)
                    .text(RichText::new(bar_text).color(Color32::WHITE))
                    .rounding(Rounding::same(4.0));
                ui.add(pb);

                if let Some((ok, msg)) = &self.status_banner {
                    ui.add_space(4.0);
                    let color = if *ok { SUCCESS_GREEN } else { CRIMSON_HOVER };
                    ui.label(RichText::new(msg).strong().color(color));
                }

                ui.add_space(8.0);

                // Live Log Console
                egui::Frame::none()
                    .fill(BG_LOG)
                    .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
                    .rounding(Rounding::same(6.0))
                    .inner_margin(8.0)
                    .show(ui, |ui| {
                        egui::ScrollArea::vertical()
                            .id_salt("log_console")
                            .stick_to_bottom(true)
                            .auto_shrink([false, false])
                            .show(ui, |ui| {
                                for line in &self.logs {
                                    let color = if line.contains("[HATA]") || line.contains("[BOZUK]") {
                                        CRIMSON_HOVER
                                    } else if line.contains("[UYARI]") || line.contains("[EKSİK]") {
                                        WARN_AMBER
                                    } else if line.contains("[Inno]") || line.contains("[CLS]") || line.contains("[Doğrulama]") {
                                        Color32::from_rgb(228, 228, 231)
                                    } else {
                                        TEXT_MUTED
                                    };
                                    ui.label(RichText::new(line).monospace().size(12.0).color(color));
                                }
                            });
                    });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.cancel_current();
    }
}

fn crimson_outline_btn(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).color(TEXT_PRIMARY))
        .fill(BG_INPUT)
        .stroke(Stroke::new(1.0_f32, BORDER_SUBTLE))
        .rounding(Rounding::same(6.0))
}

fn install_fonts_and_theme(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();

    if let Ok(segoe) = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf") {
        fonts
            .font_data
            .insert("segoe_ui".to_owned(), FontData::from_owned(segoe).into());
        fonts
            .families
            .entry(FontFamily::Proportional)
            .or_default()
            .insert(0, "segoe_ui".to_owned());
    }
    if let Ok(consola) = std::fs::read(r"C:\Windows\Fonts\consola.ttf") {
        fonts
            .font_data
            .insert("consolas".to_owned(), FontData::from_owned(consola).into());
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "consolas".to_owned());
    }
    ctx.set_fonts(fonts);

    let mut visuals = egui::Visuals::dark();
    visuals.window_fill = BG_WINDOW;
    visuals.panel_fill = BG_WINDOW;
    visuals.extreme_bg_color = BG_INPUT;
    visuals.faint_bg_color = BG_PANEL;
    visuals.selection.bg_fill = CRIMSON_DIM;
    visuals.selection.stroke = Stroke::new(1.0_f32, CRIMSON);
    visuals.widgets.noninteractive.bg_fill = BG_PANEL;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_INPUT;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = Color32::from_rgb(40, 20, 24);
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, CRIMSON);
    visuals.widgets.active.bg_fill = CRIMSON_DIM;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, CRIMSON_HOVER);
    ctx.set_visuals(visuals);
}
