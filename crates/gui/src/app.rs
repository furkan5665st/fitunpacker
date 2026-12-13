use crate::job::{free_disk_space_bytes, JobGuard};
use crate::runner::{
    run_extraction, run_verify_only, scan_sources, DiscoveredArchive, ExtractRequest, UiEvent,
};
use fitunpacker_core::inno::ExtractTarget;
use eframe::egui::{
    self, Color32, FontData, FontDefinitions, FontFamily, Pos2, Rect, RichText, Rounding, Sense,
    Stroke, Vec2,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::time::Instant;

// Unslop Graphite Ramp + Single Red Accent
const BG_WINDOW: Color32 = Color32::from_rgb(15, 15, 16); // #0F0F10
const BG_CARD: Color32 = Color32::from_rgb(25, 25, 27);   // #19191B
const BG_RAISED: Color32 = Color32::from_rgb(35, 35, 37); // #232325
const BG_HOVER: Color32 = Color32::from_rgb(43, 43, 46);  // #2B2B2E
const HAIRLINE: Color32 = Color32::from_rgb(42, 42, 46); // ~8% #EDEDED over #19191B

const TEXT_PRIMARY: Color32 = Color32::from_rgb(237, 237, 237);   // #EDEDED
const TEXT_SECONDARY: Color32 = Color32::from_rgb(161, 161, 166); // #A1A1A6
const TEXT_MUTED: Color32 = Color32::from_rgb(133, 133, 139);     // #85858B

const ACCENT: Color32 = Color32::from_rgb(200, 35, 44);       // #C8232C
const ACCENT_HOVER: Color32 = Color32::from_rgb(220, 38, 38); // #DC2626
const ACCENT_DARK: Color32 = Color32::from_rgb(140, 26, 32);

const POSITIVE: Color32 = Color32::from_rgb(76, 195, 138); // #4CC38A
const ERROR_RED: Color32 = Color32::from_rgb(229, 72, 77); // #E5484D

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Files,
    Options,
    Log,
}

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
            RamChoice::Auto => "Auto",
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

pub struct FitUnpackerApp {
    source_input: String,
    setup_path: Option<PathBuf>,
    bins_dir: Option<PathBuf>,
    dest_dir: String,
    password: String,
    ram_choice: RamChoice,
    cpu_percent: u32,
    verify_after: bool,
    apply_global_patch: bool,

    active_tab: Tab,
    manifest_file: Option<PathBuf>,
    archives: Vec<DiscoveredArchive>,

    running: bool,
    started_at: Option<Instant>,
    stage_text: String,
    current_file: String,
    progress_pct: Option<f32>,
    last_result: Option<(bool, String)>,
    logs: Vec<String>,

    cancel_flag: Arc<AtomicBool>,
    active_job: Arc<Mutex<Option<Arc<JobGuard>>>>,
    rx: Option<Receiver<UiEvent>>,
}

impl FitUnpackerApp {
    pub fn new(cc: &eframe::CreationContext<'_>) -> Self {
        install_fonts_and_theme(&cc.egui_ctx);
        Self {
            source_input: String::new(),
            setup_path: None,
            bins_dir: None,
            dest_dir: String::new(),
            password: String::new(),
            ram_choice: RamChoice::Auto,
            cpu_percent: 100,
            verify_after: true,
            apply_global_patch: true,
            active_tab: Tab::Files,
            manifest_file: None,
            archives: Vec::new(),
            running: false,
            started_at: None,
            stage_text: "Ready".to_string(),
            current_file: String::new(),
            progress_pct: None,
            last_result: None,
            logs: Vec::new(),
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

    fn set_source_from_text(&mut self) {
        let trimmed = self.source_input.trim();
        if trimmed.is_empty() {
            self.setup_path = None;
            self.bins_dir = None;
            self.archives.clear();
            self.manifest_file = None;
            return;
        }
        let p = PathBuf::from(trimmed);
        self.apply_source_path(&p);
    }

    fn apply_source_path(&mut self, path: &Path) {
        self.source_input = path.to_string_lossy().to_string();
        if path.is_dir() {
            self.bins_dir = Some(path.to_path_buf());
            let setup = path.join("setup.exe");
            self.setup_path = if setup.is_file() { Some(setup) } else { None };
        } else if path.is_file() {
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let parent = path.parent().map(|p| p.to_path_buf());
            self.bins_dir = parent.clone();
            if ext == "exe" {
                self.setup_path = Some(path.to_path_buf());
            } else {
                let setup = parent.as_ref().map(|d| d.join("setup.exe"));
                self.setup_path = setup.filter(|s| s.is_file());
            }
        } else {
            return;
        }
        self.rescan();
    }

    fn rescan(&mut self) {
        let Some(bins) = &self.bins_dir else {
            return;
        };
        if !bins.is_dir() {
            self.push_log(format!("[warn] Folder not found: {}", bins.display()));
            return;
        }
        match scan_sources(self.setup_path.as_deref(), bins) {
            Ok(report) => {
                self.manifest_file = report.manifest_file;
                self.archives = report.archives;
                self.last_result = None;
                let total_gb: f64 = self
                    .archives
                    .iter()
                    .map(|a| a.size_bytes as f64)
                    .sum::<f64>()
                    / (1024.0 * 1024.0 * 1024.0);
                self.push_log(format!(
                    "[scan] {} archive(s) ({:.2} GB) | {}",
                    self.archives.len(),
                    total_gb,
                    report.setup_version.as_deref().unwrap_or("Direct FreeArc")
                ));
            }
            Err(e) => {
                self.push_log(format!("[warn] Scan failed: {e:#}"));
            }
        }
    }

    fn start_extraction(&mut self) {
        if self.running {
            return;
        }
        if self.archives.is_empty() && !self.source_input.trim().is_empty() {
            self.set_source_from_text();
        }
        let Some(bins_dir) = self.bins_dir.clone() else {
            self.last_result = Some((false, "Select a source first".into()));
            return;
        };
        if self.dest_dir.trim().is_empty() {
            self.last_result = Some((false, "Select an output folder".into()));
            return;
        }
        if self.archives.iter().all(|a| !a.enabled) {
            self.last_result = Some((false, "No archives selected".into()));
            return;
        }

        self.cancel_flag.store(false, Ordering::Relaxed);
        self.running = true;
        self.started_at = Some(Instant::now());
        self.progress_pct = None;
        self.stage_text = "Preparing".to_string();
        self.current_file.clear();
        self.last_result = None;

        let req = ExtractRequest {
            setup_exe: self.setup_path.clone(),
            bins_dir,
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
            .add_filter("Checksum manifest", &["md5", "sfv"])
            .pick_file()
        {
            m
        } else {
            return;
        };

        if self.dest_dir.trim().is_empty() {
            self.last_result = Some((false, "Select an output folder".into()));
            return;
        }

        self.cancel_flag.store(false, Ordering::Relaxed);
        self.running = true;
        self.started_at = Some(Instant::now());
        self.progress_pct = Some(0.0);
        self.stage_text = "Verifying".to_string();
        self.current_file.clear();
        self.last_result = None;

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
        self.push_log("[stop] Terminating worker tree".into());
    }

    fn poll_events(&mut self) {
        let mut finished = None;
        let mut pending = Vec::new();
        if let Some(rx) = &self.rx {
            while let Ok(ev) = rx.try_recv() {
                match ev {
                    UiEvent::Log(line) => pending.push(line),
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
        for line in pending {
            self.push_log(line);
        }
        if let Some((ok, msg)) = finished {
            self.running = false;
            self.rx = None;
            if ok {
                self.progress_pct = Some(1.0);
                self.stage_text = "Done".to_string();
            } else {
                self.progress_pct = Some(0.0);
                self.stage_text = "Error".to_string();
            }
            self.last_result = Some((ok, msg));
        }
    }
}

impl eframe::App for FitUnpackerApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll_events();
        if self.running {
            ctx.request_repaint_after(std::time::Duration::from_millis(60));
        }

        let dropped = ctx.input(|i| i.raw.dropped_files.clone());
        if !dropped.is_empty() && !self.running {
            for f in dropped {
                if let Some(p) = f.path {
                    self.apply_source_path(&p);
                }
            }
        }

        // 1. Top Panel: Header + Paths Card
        egui::TopBottomPanel::top("top_panel")
            .show_separator_line(false)
            .frame(egui::Frame::none().fill(BG_WINDOW).inner_margin(egui::Margin {
                left: 16.0,
                right: 16.0,
                top: 14.0,
                bottom: 8.0,
            }))
            .show(ctx, |ui| {
                // Header (clean wordmark + optional active count/timer)
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("FitUnpacker")
                            .size(15.0)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let meta = if let Some(t) = self.started_at.filter(|_| self.running) {
                            let s = t.elapsed().as_secs();
                            Some(format!("{:02}:{:02}", s / 60, s % 60))
                        } else if !self.archives.is_empty() {
                            let gb: f64 = self
                                .archives
                                .iter()
                                .filter(|a| a.enabled)
                                .map(|a| a.size_bytes as f64)
                                .sum::<f64>()
                                / (1024.0 * 1024.0 * 1024.0);
                            let count = self.archives.iter().filter(|a| a.enabled).count();
                            Some(format!("{count} files · {gb:.1} GB"))
                        } else {
                            None
                        };
                        if let Some(m) = meta {
                            ui.label(RichText::new(m).monospace().size(12.0).color(TEXT_MUTED));
                        }
                    });
                });

                ui.add_space(10.0);

                // Compact 2-Row Paths Card
                egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, HAIRLINE))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        let row_w = ui.available_width();
                        let label_w = 48.0;
                        let btn_w = 54.0;
                        let input_w = (row_w - label_w - btn_w - 16.0).max(80.0);

                        // Row 1: Source
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(label_w, 26.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Source")
                                            .size(13.0)
                                            .color(TEXT_SECONDARY),
                                    );
                                },
                            );
                            let resp = ui.add_enabled(
                                !self.running,
                                egui::TextEdit::singleline(&mut self.source_input)
                                    .desired_width(input_w)
                                    .min_size(Vec2::new(input_w, 26.0))
                                    .hint_text("Drop setup.exe or folder"),
                            );
                            if resp.lost_focus()
                                && ui.input(|i| i.key_pressed(egui::Key::Enter))
                            {
                                self.set_source_from_text();
                            }
                            if ui
                                .add_enabled_ui(!self.running, |ui| {
                                    ui.add_sized([btn_w, 26.0], quiet_btn("Open"))
                                })
                                .inner
                                .clicked()
                            {
                                if let Some(p) = rfd::FileDialog::new()
                                    .add_filter("Setup / Archive", &["exe", "bin", "arc", "doi"])
                                    .pick_file()
                                {
                                    self.apply_source_path(&p);
                                }
                            }
                        });

                        ui.add_space(8.0);

                        // Row 2: Output
                        ui.horizontal(|ui| {
                            ui.allocate_ui_with_layout(
                                Vec2::new(label_w, 26.0),
                                egui::Layout::left_to_right(egui::Align::Center),
                                |ui| {
                                    ui.label(
                                        RichText::new("Output")
                                            .size(13.0)
                                            .color(TEXT_SECONDARY),
                                    );
                                },
                            );
                            ui.add_enabled(
                                !self.running,
                                egui::TextEdit::singleline(&mut self.dest_dir)
                                    .desired_width(input_w)
                                    .min_size(Vec2::new(input_w, 26.0))
                                    .hint_text("Destination folder"),
                            );
                            if ui
                                .add_enabled_ui(!self.running, |ui| {
                                    ui.add_sized([btn_w, 26.0], quiet_btn("Open"))
                                })
                                .inner
                                .clicked()
                            {
                                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                                    self.dest_dir = p.to_string_lossy().to_string();
                                }
                            }
                        });

                        if !self.dest_dir.trim().is_empty() {
                            ui.add_space(4.0);
                            ui.horizontal(|ui| {
                                ui.add_space(label_w + 8.0);
                                let dest_p = Path::new(self.dest_dir.trim());
                                if let Some(free) = free_disk_space_bytes(dest_p) {
                                    let gb = free as f64 / (1024.0 * 1024.0 * 1024.0);
                                    let col = if gb < 20.0 { ERROR_RED } else { TEXT_MUTED };
                                    ui.label(
                                        RichText::new(format!("{gb:.1} GB free"))
                                            .monospace()
                                            .size(11.0)
                                            .color(col),
                                    );
                                }
                                if !self.dest_dir.is_ascii() {
                                    ui.label(
                                        RichText::new("· non-ASCII path")
                                            .monospace()
                                            .size(11.0)
                                            .color(ERROR_RED),
                                    );
                                }
                            });
                        }
                    });
            });

        // 2. Bottom Panel: Status + Progress + Full-width Action Button (never clips)
        egui::TopBottomPanel::bottom("bottom_panel")
            .show_separator_line(false)
            .frame(egui::Frame::none().fill(BG_WINDOW).inner_margin(egui::Margin {
                left: 16.0,
                right: 16.0,
                top: 8.0,
                bottom: 14.0,
            }))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    let (status_str, status_col) = match &self.last_result {
                        Some((false, err)) if !self.running => (err.as_str(), ERROR_RED),
                        Some((true, msg)) if !self.running => (msg.as_str(), POSITIVE),
                        _ => (self.stage_text.as_str(), TEXT_PRIMARY),
                    };
                    ui.label(
                        RichText::new(truncate_str(status_str, 34))
                            .size(12.0)
                            .color(status_col),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let right_text = if self.running {
                            match self.progress_pct {
                                Some(p) => format!("{:.0}%", (p * 100.0).clamp(0.0, 100.0)),
                                None => truncate_str(&self.current_file, 20),
                            }
                        } else if let Some(t) = self.started_at {
                            let s = t.elapsed().as_secs();
                            format!("{:02}:{:02}", s / 60, s % 60)
                        } else {
                            String::new()
                        };
                        if !right_text.is_empty() {
                            ui.label(
                                RichText::new(right_text)
                                    .monospace()
                                    .size(12.0)
                                    .color(TEXT_MUTED),
                            );
                        }
                    });
                });

                ui.add_space(4.0);
                draw_progress_track(
                    ui,
                    self.progress_pct,
                    self.running,
                    ctx.input(|i| i.time) as f32,
                );
                ui.add_space(8.0);

                let btn_w = ui.available_width();
                if !self.running {
                    let btn = egui::Button::new(
                        RichText::new("Extract").size(14.0).color(Color32::WHITE),
                    )
                    .fill(ACCENT)
                    .rounding(Rounding::same(8.0))
                    .min_size(Vec2::new(btn_w, 34.0));
                    if ui.add(btn).clicked() {
                        self.start_extraction();
                    }
                } else {
                    let btn = egui::Button::new(
                        RichText::new("Stop").size(14.0).color(TEXT_PRIMARY),
                    )
                    .fill(BG_RAISED)
                    .stroke(Stroke::new(1.0_f32, ACCENT))
                    .rounding(Rounding::same(8.0))
                    .min_size(Vec2::new(btn_w, 34.0));
                    if ui.add(btn).clicked() {
                        self.cancel_current();
                    }
                }
            });

        // 3. Central Panel: Tabbed Content Card (fills exact remaining middle area)
        egui::CentralPanel::default()
            .frame(egui::Frame::none().fill(BG_WINDOW).inner_margin(egui::Margin {
                left: 16.0,
                right: 16.0,
                top: 2.0,
                bottom: 2.0,
            }))
            .show(ctx, |ui| {
                egui::Frame::none()
                    .fill(BG_CARD)
                    .stroke(Stroke::new(1.0_f32, HAIRLINE))
                    .rounding(Rounding::same(12.0))
                    .inner_margin(12.0)
                    .show(ui, |ui| {
                        ui.set_min_size(ui.available_size());

                        // Quiet horizontal tabs with 2px red underline
                        ui.horizontal(|ui| {
                            let files_label = if self.archives.is_empty() {
                                "Files".to_string()
                            } else {
                                format!("Files ({})", self.archives.len())
                            };
                            tab_item(ui, &files_label, self.active_tab == Tab::Files, || {
                                self.active_tab = Tab::Files;
                            });
                            ui.add_space(12.0);
                            tab_item(ui, "Options", self.active_tab == Tab::Options, || {
                                self.active_tab = Tab::Options;
                            });
                            ui.add_space(12.0);
                            tab_item(ui, "Log", self.active_tab == Tab::Log, || {
                                self.active_tab = Tab::Log;
                            });

                            if self.active_tab == Tab::Log && !self.logs.is_empty() {
                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui
                                            .add(
                                                egui::Button::new(
                                                    RichText::new("Copy")
                                                        .size(11.0)
                                                        .color(TEXT_SECONDARY),
                                                )
                                                .frame(false),
                                            )
                                            .clicked()
                                        {
                                            ctx.copy_text(self.logs.join("\n"));
                                        }
                                    },
                                );
                            }
                        });

                        ui.add_space(8.0);

                        match self.active_tab {
                            Tab::Files => self.draw_files_tab(ui),
                            Tab::Options => self.draw_options_tab(ui),
                            Tab::Log => self.draw_log_tab(ui),
                        }
                    });
            });
    }

    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.cancel_current();
    }
}

impl FitUnpackerApp {
    fn draw_files_tab(&mut self, ui: &mut egui::Ui) {
        if self.archives.is_empty() {
            ui.centered_and_justified(|ui| {
                ui.label(
                    RichText::new("Drop setup.exe or archives here")
                        .size(12.0)
                        .color(TEXT_MUTED),
                );
            });
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("files_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                for item in &mut self.archives {
                    let size_str = format_size(item.size_bytes);
                    let is_tools = matches!(item.target, ExtractTarget::RuntimeDir);
                    ui.horizontal(|ui| {
                        ui.set_height(22.0);
                        ui.add_enabled(
                            !self.running,
                            egui::Checkbox::new(
                                &mut item.enabled,
                                RichText::new(&item.filename).size(12.5).color(TEXT_PRIMARY),
                            ),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new(size_str)
                                    .monospace()
                                    .size(11.5)
                                    .color(TEXT_MUTED),
                            );
                            if is_tools {
                                ui.label(
                                    RichText::new("tools")
                                        .monospace()
                                        .size(11.0)
                                        .color(TEXT_SECONDARY),
                                );
                            }
                        });
                    });
                }
            });
    }

    fn draw_options_tab(&mut self, ui: &mut egui::Ui) {
        egui::Grid::new("options_grid")
            .num_columns(2)
            .spacing([12.0, 8.0])
            .show(ui, |ui| {
                ui.label(RichText::new("RAM limit").size(12.5).color(TEXT_SECONDARY));
                egui::ComboBox::from_id_salt("ram_combo")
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
                ui.end_row();

                ui.label(RichText::new("CPU limit").size(12.5).color(TEXT_SECONDARY));
                egui::ComboBox::from_id_salt("cpu_combo")
                    .selected_text(format!("{}%", self.cpu_percent))
                    .show_ui(ui, |ui| {
                        for pct in [100u32, 75, 50] {
                            ui.selectable_value(&mut self.cpu_percent, pct, format!("{pct}%"));
                        }
                    });
                ui.end_row();

                ui.label(RichText::new("Password").size(12.5).color(TEXT_SECONDARY));
                ui.add_enabled(
                    !self.running,
                    egui::TextEdit::singleline(&mut self.password)
                        .password(true)
                        .desired_width(140.0)
                        .hint_text("Optional"),
                );
                ui.end_row();
            });

        ui.add_space(8.0);
        ui.add_enabled(
            !self.running,
            egui::Checkbox::new(&mut self.verify_after, "Verify checksums after extract"),
        );
        ui.add_enabled(
            !self.running,
            egui::Checkbox::new(
                &mut self.apply_global_patch,
                "Patch CLS namespace (Global to Local)",
            ),
        );

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui
                .add_enabled(!self.running, quiet_btn("Archive folder"))
                .clicked()
            {
                if let Some(p) = rfd::FileDialog::new().pick_folder() {
                    self.apply_source_path(&p);
                }
            }
            if ui
                .add_enabled(!self.running, quiet_btn("Verify MD5 / SFV"))
                .clicked()
            {
                self.start_verify();
            }
        });
    }

    fn draw_log_tab(&self, ui: &mut egui::Ui) {
        egui::Frame::none()
            .fill(BG_WINDOW)
            .stroke(Stroke::new(1.0_f32, HAIRLINE))
            .rounding(Rounding::same(8.0))
            .inner_margin(8.0)
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt("log_scroll")
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        if self.logs.is_empty() {
                            ui.label(
                                RichText::new("No log output yet")
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        } else {
                            for line in &self.logs {
                                let col = if line.starts_with("[error]") || line.contains("[corrupt]") {
                                    ERROR_RED
                                } else if line.starts_with("[warn]") || line.contains("[missing]") {
                                    ACCENT_HOVER
                                } else if line.starts_with('[') {
                                    TEXT_PRIMARY
                                } else {
                                    TEXT_MUTED
                                };
                                ui.label(RichText::new(line).monospace().size(11.0).color(col));
                            }
                        }
                    });
            });
    }
}

fn tab_item(ui: &mut egui::Ui, label: &str, active: bool, on_click: impl FnOnce()) {
    let color = if active { TEXT_PRIMARY } else { TEXT_MUTED };
    let resp = ui.add(
        egui::Button::new(RichText::new(label).size(12.5).color(color)).frame(false),
    );
    if active {
        let r = resp.rect;
        ui.painter().line_segment(
            [Pos2::new(r.min.x, r.max.y + 2.0), Pos2::new(r.max.x, r.max.y + 2.0)],
            Stroke::new(2.0_f32, ACCENT),
        );
    }
    if resp.clicked() {
        on_click();
    }
}

fn draw_progress_track(
    ui: &mut egui::Ui,
    progress: Option<f32>,
    running: bool,
    time_sec: f32,
) {
    let w = ui.available_width();
    let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 6.0), Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, Rounding::same(3.0), BG_RAISED);

    if let Some(frac) = progress {
        let clamped = frac.clamp(0.0, 1.0);
        if clamped > 0.0 {
            let fill = Rect::from_min_size(rect.min, Vec2::new(rect.width() * clamped, rect.height()));
            p.rect_filled(fill, Rounding::same(3.0), ACCENT);
        }
    } else if running {
        let seg_w = rect.width() * 0.28;
        let travel = rect.width() - seg_w;
        let phase = (time_sec * 0.6).fract();
        let x = rect.min.x + travel * phase;
        let fill = Rect::from_min_size(Pos2::new(x, rect.min.y), Vec2::new(seg_w, rect.height()));
        p.rect_filled(fill, Rounding::same(3.0), ACCENT);
    }
}

fn quiet_btn(label: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(label).size(12.0).color(TEXT_PRIMARY))
        .fill(BG_RAISED)
        .stroke(Stroke::new(1.0_f32, HAIRLINE))
        .rounding(Rounding::same(6.0))
        .min_size(Vec2::new(48.0, 26.0))
}

fn format_size(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn truncate_str(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let head: String = s.chars().take(max_chars.saturating_sub(3)).collect();
        format!("{head}...")
    }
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
    visuals.extreme_bg_color = BG_RAISED;
    visuals.faint_bg_color = BG_CARD;
    visuals.selection.bg_fill = ACCENT_DARK;
    visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    visuals.widgets.noninteractive.bg_fill = BG_CARD;
    visuals.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.inactive.bg_fill = BG_RAISED;
    visuals.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, TEXT_PRIMARY);
    visuals.widgets.hovered.bg_fill = BG_HOVER;
    visuals.widgets.hovered.bg_stroke = Stroke::new(1.0_f32, HAIRLINE);
    visuals.widgets.active.bg_fill = ACCENT_DARK;
    visuals.widgets.active.bg_stroke = Stroke::new(1.0_f32, ACCENT_HOVER);
    ctx.set_visuals(visuals);
}
