#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod batch;
mod theme;

const THEME_APP: &str = "IP Intelligence";

use barracuda_ip_intelligence::config::Settings;
use barracuda_ip_intelligence::engine::{
    self, AnalysisOptions, AnalysisSession, Quota, analyze_in_session,
};
use barracuda_ip_intelligence::reporting::{write_csv, write_json};
use eframe::egui::{
    self, Align, Button, Color32, FontFamily, FontId, Frame, Label, Layout, ProgressBar, RichText,
    ScrollArea, Stroke, TextEdit, TextWrapMode, Ui, Vec2,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use std::thread;
use std::time::Duration;

fn mono(text: impl Into<String>, size: f32, color: Color32) -> RichText {
    RichText::new(text)
        .font(FontId::new(size, FontFamily::Monospace))
        .color(color)
}

fn panel(colors: theme::Colors) -> Frame {
    Frame::new()
        .fill(colors.surface)
        .stroke(Stroke::new(1.0, colors.border))
        .corner_radius(6)
        .inner_margin(15)
}

struct BarracudaApp {
    ip: String,
    keyless: bool,
    abuseipdb: bool,
    virustotal: bool,
    shodan: bool,
    greynoise: bool,
    report: Option<Value>,
    output: String,
    receiver: Option<Receiver<(Result<Value, String>, AnalysisSession)>>,
    status: String,
    analysis_failed: bool,
    notice: String,
    session: Option<AnalysisSession>,
    session_settings: Option<Settings>,
    batch_open: bool,
    batch_text: String,
    batch_input: Option<batch::Input>,
    batch_notice: String,
    batch_rows: Vec<(IpAddr, Result<Value, String>)>,
    batch_worker: Option<Receiver<BatchEvent>>,
    batch_cancel: Option<Arc<AtomicBool>>,
    batch_selected: Option<usize>,
    batch_total: usize,
    quotas: BTreeMap<String, Quota>,
}

enum BatchEvent {
    Row(IpAddr, Result<Value, String>, BTreeMap<String, Quota>),
    Finished(AnalysisSession, bool),
}

impl BarracudaApp {
    fn new(cc: &eframe::CreationContext<'_>) -> Self {
        theme::load(&cc.egui_ctx, THEME_APP);
        Self {
            ip: "8.8.8.8".to_owned(),
            keyless: true,
            abuseipdb: true,
            virustotal: true,
            shodan: true,
            greynoise: true,
            report: None,
            output: "# HENÜZ ANALİZ YOK\n\nHedef IP adresini girin ve ANALİZ ET düğmesine basın.\nIP profili burada görüntülenecektir.".to_owned(),
            receiver: None,
            status: "HAZIR".to_owned(),
            analysis_failed: false,
            notice: "Pasif kaynaklar kullanılır. Konum bilgisi yaklaşık değerdir.".to_owned(),
            session: Some(AnalysisSession::default()),
            session_settings: None,
            batch_open: false,
            batch_text: String::new(),
            batch_input: None,
            batch_notice: String::new(),
            batch_rows: Vec::new(),
            batch_worker: None,
            batch_cancel: None,
            batch_selected: None,
            batch_total: 0,
            quotas: BTreeMap::new(),
        }
    }

    fn start_analysis(&mut self) {
        if self.receiver.is_some() || self.batch_worker.is_some() {
            return;
        }
        let ip = self.ip.trim().to_owned();
        if ip.is_empty() {
            self.notice = "Önce bir IPv4 veya IPv6 adresi girin.".to_owned();
            return;
        }
        if ip.parse::<std::net::IpAddr>().is_err() {
            self.notice = "Geçersiz IP adresi.".to_owned();
            return;
        }
        let options = self.options();
        let (settings, mut session) = self.take_session();
        let (sender, receiver) = mpsc::channel();
        self.receiver = Some(receiver);
        self.report = None;
        self.status = "SORGULANIYOR".to_owned();
        self.analysis_failed = false;
        self.output = format!("# PASİF ANALİZ\n\nHedef: {ip}\nKaynaklardan yanıt bekleniyor...");
        self.notice = "Pasif kaynaklar sorgulanıyor...".to_owned();
        thread::spawn(move || {
            let result = analyze_in_session(&ip, &settings, &options, &mut session);
            let _ = sender.send((result, session));
        });
    }

    fn take_session(&mut self) -> (Settings, AnalysisSession) {
        let settings = Settings::load();
        let session = if self.session_settings.as_ref() == Some(&settings) {
            self.session.take().unwrap_or_default()
        } else {
            self.session_settings = Some(settings.clone());
            self.quotas.clear();
            self.session.take();
            AnalysisSession::default()
        };
        (settings, session)
    }

    fn options(&self) -> AnalysisOptions {
        let mut providers = BTreeSet::new();
        for (selected, name) in [
            (self.abuseipdb, "abuseipdb"),
            (self.virustotal, "virustotal"),
            (self.shodan, "shodan"),
            (self.greynoise, "greynoise"),
        ] {
            if selected {
                providers.insert(name.to_owned());
            }
        }
        AnalysisOptions {
            use_keyless: self.keyless,
            providers,
        }
    }

    fn start_batch(&mut self) {
        if self.receiver.is_some() || self.batch_worker.is_some() {
            return;
        }
        let input = self
            .batch_input
            .take()
            .unwrap_or_else(|| batch::Input::parse(&self.batch_text));
        self.batch_notice = format!(
            "{} tekil IP · {} tekrar · {} geçersiz alan",
            input.ips.len(),
            input.duplicate,
            input.invalid
        );
        if input.ips.is_empty() {
            return;
        }
        if input.ips.len() > 500 {
            self.batch_notice
                .push_str(" · Bir oturumda en çok 500 IP çalıştırılabilir.");
            return;
        }
        self.batch_rows.clear();
        self.batch_selected = None;
        self.batch_total = input.ips.len();
        let options = self.options();
        let (settings, mut session) = self.take_session();
        let (tx, rx) = mpsc::channel();
        self.batch_worker = Some(rx);
        let cancel = Arc::new(AtomicBool::new(false));
        self.batch_cancel = Some(Arc::clone(&cancel));
        thread::spawn(move || {
            for ip in input.ips {
                if cancel.load(Ordering::Relaxed) {
                    let _ = tx.send(BatchEvent::Finished(session, true));
                    return;
                }
                let result = analyze_in_session(&ip.to_string(), &settings, &options, &mut session);
                if tx
                    .send(BatchEvent::Row(ip, result, session.quotas.clone()))
                    .is_err()
                {
                    return;
                }
            }
            let _ = tx.send(BatchEvent::Finished(session, false));
        });
    }

    fn batch_window(&mut self, ctx: &egui::Context) {
        let mut open = self.batch_open;
        egui::Window::new("Toplu IP inceleme")
            .open(&mut open)
            .default_size([720.0, 550.0])
            .vscroll(true)
            .show(ctx, |ui| {
                let running = self.batch_worker.is_some();
                ui.add_enabled_ui(!running, |ui| {
                    if ui
                        .add(
                            TextEdit::multiline(&mut self.batch_text)
                                .desired_rows(4)
                                .desired_width(f32::INFINITY)
                                .hint_text("IPv4/IPv6 adreslerini yapıştır"),
                        )
                        .changed()
                    {
                        self.batch_input = None;
                    }
                    ui.horizontal(|ui| {
                        if ui.button("CSV aç").clicked()
                            && let Some(path) = rfd::FileDialog::new()
                                .add_filter("CSV", &["csv"])
                                .pick_file()
                        {
                            match batch::Input::read(&path) {
                                Ok(input) => {
                                    self.batch_text = input
                                        .ips
                                        .iter()
                                        .map(ToString::to_string)
                                        .collect::<Vec<_>>()
                                        .join("\n");
                                    self.batch_notice = format!(
                                        "{} tekil IP · {} tekrar · {} geçersiz alan",
                                        input.ips.len(),
                                        input.duplicate,
                                        input.invalid
                                    );
                                    self.batch_input = Some(input);
                                }
                                Err(error) => {
                                    self.batch_notice = format!("CSV açılamadı · {error}")
                                }
                            }
                        }
                        if ui
                            .add_enabled(self.receiver.is_none(), Button::new("Listeyi incele"))
                            .clicked()
                        {
                            self.start_batch();
                        }
                    });
                });
                ui.label(&self.batch_notice);
                if self.batch_total > 0 {
                    ui.label(format!(
                        "{} / {} tamamlandı",
                        self.batch_rows.len(),
                        self.batch_total
                    ));
                }
                if let Some(cancel) = &self.batch_cancel {
                    if ui
                        .add_enabled(
                            !cancel.load(Ordering::Relaxed),
                            Button::new("Kalan sorguları durdur"),
                        )
                        .clicked()
                    {
                        cancel.store(true, Ordering::Relaxed);
                    }
                }
                batch::quotas(ui, &self.quotas);
                ScrollArea::vertical()
                    .id_salt("batch-rows")
                    .max_height(200.0)
                    .show(ui, |ui| {
                        egui::Grid::new("batch-results")
                            .striped(true)
                            .show(ui, |ui| {
                                for heading in ["IP adresi", "Risk / 100", "Kanıt", "Ülke / durum"]
                                {
                                    ui.strong(heading);
                                }
                                ui.end_row();
                                for (index, (ip, outcome)) in self.batch_rows.iter().enumerate() {
                                    if ui
                                        .selectable_label(
                                            self.batch_selected == Some(index),
                                            ip.to_string(),
                                        )
                                        .clicked()
                                    {
                                        self.batch_selected = Some(index);
                                    }
                                    match outcome {
                                        Ok(report) => {
                                            ui.label(batch::score(report));
                                            ui.label(report["risk"]["provider_count"].to_string());
                                            ui.label(
                                                report["geolocation"]["country"]
                                                    .as_str()
                                                    .or(report["rdap"]["country"].as_str())
                                                    .unwrap_or("—"),
                                            );
                                        }
                                        Err(error) => {
                                            ui.label("—");
                                            ui.label("—");
                                            ui.label(error);
                                        }
                                    }
                                    ui.end_row();
                                }
                            });
                    });
                if let Some(index) = self.batch_selected
                    && let Some((_, Ok(report))) = self.batch_rows.get(index)
                {
                    ui.separator();
                    batch::evidence(ui, report);
                }
            });
        self.batch_open = open;
    }

    fn poll(&mut self, ctx: &egui::Context) {
        while let Some(worker) = &self.batch_worker {
            match worker.try_recv() {
                Ok(BatchEvent::Row(ip, result, quotas)) => {
                    self.batch_selected.get_or_insert(self.batch_rows.len());
                    self.batch_rows.push((ip, result));
                    self.quotas = quotas;
                }
                Ok(BatchEvent::Finished(session, cancelled)) => {
                    self.session = Some(session);
                    self.batch_worker = None;
                    self.batch_cancel = None;
                    if cancelled {
                        self.batch_notice.push_str(" · Durduruldu.");
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                    break;
                }
                Err(TryRecvError::Disconnected) => {
                    self.batch_worker = None;
                    self.batch_cancel = None;
                    self.batch_notice.push_str(" · İnceleme kesildi.");
                }
            }
        }
        let outcome = self
            .receiver
            .as_ref()
            .map(Receiver::try_recv)
            .map(|outcome| {
                outcome.map(|(result, session)| {
                    self.quotas = session.quotas.clone();
                    self.session = Some(session);
                    result
                })
            });
        match outcome {
            Some(Ok(Ok(report))) => {
                self.output = serde_json::to_string_pretty(&report).unwrap_or_default();
                self.report = Some(report);
                self.receiver = None;
                self.status = "TAMAMLANDI".to_owned();
                self.analysis_failed = false;
                self.notice = "Analiz tamamlandı. Kaynak kanıtlarını raporda inceleyin.".to_owned();
            }
            Some(Ok(Err(error))) => {
                self.output = format!("# ANALİZ BAŞARISIZ\n\n{error}");
                self.receiver = None;
                self.status = "HATA".to_owned();
                self.analysis_failed = true;
                self.notice = error;
            }
            Some(Err(TryRecvError::Disconnected)) => {
                self.receiver = None;
                self.status = "HATA".to_owned();
                self.analysis_failed = true;
                self.notice = "Analiz iş parçacığı durdu.".to_owned();
            }
            Some(Err(TryRecvError::Empty)) => {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
            None => {}
        }
    }

    fn save(&mut self, kind: &str) {
        let Some(report) = self.report.as_ref() else {
            self.notice = "Önce bir analiz çalıştırın.".to_owned();
            return;
        };
        let ip = report["target"].as_str().unwrap_or("ip").replace(':', "_");
        let initial = format!("ip-report-{ip}.{kind}");
        let mut dialog = rfd::FileDialog::new()
            .set_file_name(&initial)
            .add_filter(kind, &[kind]);
        if let Some(directory) = report_directory() {
            dialog = dialog.set_directory(directory);
        }
        let Some(path) = dialog.save_file() else {
            return;
        };
        let result = match kind {
            "json" => write_json(report, &path),
            _ => write_csv(report, &path),
        };
        self.notice = match result {
            Ok(()) => format!("Rapor kaydedildi: {}", path.display()),
            Err(error) => format!("Rapor kaydedilemedi: {error}"),
        };
    }

    fn source_row(ui: &mut Ui, name: &str, enabled: &mut bool) {
        let colors = theme::colors(ui.ctx());
        ui.horizontal(|ui| {
            ui.label(mono(name, 12.0, colors.text));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let state = if *enabled { "[ ON ]" } else { "[ OFF ]" };
                let color = if *enabled {
                    colors.accent_text
                } else {
                    colors.muted
                };
                if ui
                    .add(Button::new(mono(state, 12.0, color)).frame(false))
                    .clicked()
                {
                    *enabled = !*enabled;
                }
            });
        });
    }

    fn profile_row(ui: &mut Ui, name: &str, value: String) {
        let colors = theme::colors(ui.ctx());
        ui.horizontal(|ui| {
            ui.label(mono(name, 12.0, colors.muted));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(mono(value, 12.0, colors.text));
            });
        });
        ui.separator();
    }

    fn profile_rows(ui: &mut Ui, report: &Value) {
        let shown = |value: &Value| match value {
            Value::Null => "-".to_owned(),
            Value::String(text) if text.is_empty() => "-".to_owned(),
            Value::String(text) => text.clone(),
            _ => value.to_string(),
        };
        let network = &report["network"];
        let geo = &report["geolocation"];
        let asn = if network["asn"].is_null() {
            &geo["asn"]
        } else {
            &network["asn"]
        };
        let country = if geo["country"].is_null() {
            &report["rdap"]["country"]
        } else {
            &geo["country"]
        };
        for (name, value) in [
            ("target", shown(&report["target"])),
            ("ip_version", shown(&report["classification"]["type"])),
            ("global", shown(&report["classification"]["is_global"])),
            ("ptr", shown(&report["reverse_dns"]["hostname"])),
            ("asn", shown(asn)),
            ("prefix", shown(&network["prefix"])),
            ("rir", shown(&network["rir"])),
            ("country", shown(country)),
        ] {
            Self::profile_row(ui, name, value);
        }
    }

    fn risk_panel(&mut self, ui: &mut Ui, height: f32) {
        let colors = theme::colors(ui.ctx());
        panel(colors).show(ui, |ui| {
            ui.set_min_height(height);
            ui.horizontal(|ui| {
                ui.label(mono("RISK_ENGINE", 12.0, colors.accent_text));
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.label(mono("v1", 11.0, colors.muted));
                });
            });
            ui.add_space(12.0);
            ui.separator();
            ui.add_space(15.0);
            ui.label(mono("RISK SCORE", 11.0, colors.muted));
            let risk = self.report.as_ref().map(|report| &report["risk"]);
            let count = risk
                .and_then(|risk| risk["provider_count"].as_u64())
                .unwrap_or(0);
            let score = risk
                .and_then(|risk| risk["score"].as_u64())
                .unwrap_or(0)
                .min(100);
            let level = if self.report.is_none() {
                "BEKLENİYOR"
            } else if count == 0 {
                "KANIT YOK"
            } else {
                match risk.and_then(|risk| risk["level"].as_str()).unwrap_or("") {
                    "low" => "DÜŞÜK",
                    "medium" => "ORTA",
                    "high" => "YÜKSEK",
                    "critical" => "KRİTİK",
                    _ => "BELİRSİZ",
                }
            };
            let color = if self.report.is_none() {
                colors.muted
            } else if count == 0 || (25..50).contains(&score) {
                colors.warning
            } else if score >= 50 {
                colors.error
            } else {
                colors.success
            };
            ui.horizontal(|ui| {
                ui.label(mono(
                    if self.report.is_none() || count == 0 {
                        "--".to_owned()
                    } else {
                        format!("{score:02}")
                    },
                    35.0,
                    color,
                ));
                ui.label(mono(format!("/ 100 · {level}"), 14.0, color));
            });
            ui.add(
                ProgressBar::new(if count == 0 {
                    0.0
                } else {
                    score as f32 / 100.0
                })
                .fill(color)
                .desired_height(6.0),
            );
            ui.label(mono(
                if self.report.is_none() {
                    "SAĞLAYICI KANITI: --".to_owned()
                } else {
                    format!("SAĞLAYICI KANITI: {count}")
                },
                11.0,
                colors.muted,
            ));
            ui.add_space(14.0);
            ui.separator();
            ui.add_space(12.0);
            ui.label(mono("KAYNAK SEÇİMİ", 11.0, colors.secondary_text));
            ui.add_space(7.0);
            Self::source_row(ui, "Anahtarsız kaynaklar", &mut self.keyless);
            Self::source_row(ui, "AbuseIPDB", &mut self.abuseipdb);
            Self::source_row(ui, "VirusTotal", &mut self.virustotal);
            Self::source_row(ui, "Shodan", &mut self.shodan);
            Self::source_row(ui, "GreyNoise", &mut self.greynoise);
        });
    }
}

impl eframe::App for BarracudaApp {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let colors = theme::colors(ui.ctx());
        self.poll(ui.ctx());
        ui.painter()
            .rect_filled(ui.max_rect(), 0, colors.background);
        Frame::new()
            .fill(colors.surface)
            .inner_margin(15)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        mono("[ BARRACUDA // IP INTELLIGENCE ]", 14.0, colors.accent_text).strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.menu_button("Görünüm", |ui| {
                            theme::picker(ui, THEME_APP, "Tema");
                        });
                        let status_color = if self.analysis_failed {
                            colors.error
                        } else {
                            colors.accent_text
                        };
                        ui.label(mono(format!("● {}", self.status), 12.0, status_color));
                    });
                });
            });
        Frame::new()
            .fill(colors.background)
            .inner_margin(18)
            .show(ui, |ui| {
                panel(colors).show(ui, |ui| {
                    ui.label(mono("TARGET / IP ADRESİ", 11.0, colors.accent_text));
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.label(mono(">", 16.0, colors.accent_text));
                        let width = (ui.available_width() - 145.0).max(120.0);
                        let entry = ui.add_sized(
                            [width, 34.0],
                            TextEdit::singleline(&mut self.ip)
                                .font(FontId::new(15.0, FontFamily::Monospace)),
                        );
                        let activate = ui.add_enabled(
                            self.receiver.is_none() && self.batch_worker.is_none(),
                            Button::new(mono("ANALİZ ET  →", 13.0, colors.on_accent).strong())
                                .fill(colors.accent)
                                .min_size(Vec2::new(130.0, 34.0)),
                        );
                        if activate.clicked()
                            || (entry.lost_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter)))
                        {
                            self.start_analysis();
                        }
                    });
                    if ui.button("Toplu IP inceleme").clicked() {
                        self.batch_open = true;
                    }
                });
                ui.add_space(12.0);
                let available = ui.available_size();
                let body_height = (available.y - 54.0).max(250.0);
                let left_width = ((available.x - 12.0) * 0.62).max(250.0);
                ui.horizontal(|ui| {
                    ui.allocate_ui_with_layout(
                        Vec2::new(left_width, body_height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            panel(colors).show(ui, |ui| {
                                ui.set_min_height((body_height - 32.0).max(250.0));
                                ui.horizontal(|ui| {
                                    ui.label(
                                        mono("IP_PROFILE.JSON", 12.0, colors.accent_text).strong(),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        let target = self
                                            .report
                                            .as_ref()
                                            .and_then(|report| report["target"].as_str())
                                            .unwrap_or("ANALİZ BEKLENİYOR");
                                        ui.label(mono(format!("● {target}"), 11.0, colors.muted));
                                    });
                                });
                                ui.add_space(9.0);
                                ui.separator();
                                ScrollArea::both()
                                    .auto_shrink([false, false])
                                    .max_height((body_height - 85.0).max(190.0))
                                    .show(ui, |ui| {
                                        if let Some(report) = &self.report {
                                            Self::profile_rows(ui, report);
                                            ui.add_space(13.0);
                                            batch::evidence(ui, report);
                                            ui.add_space(13.0);
                                            ui.collapsing(
                                                mono("TAM JSON", 11.0, colors.accent_text),
                                                |ui| {
                                                    ui.add(
                                                        Label::new(mono(
                                                            &self.output,
                                                            12.0,
                                                            colors.text,
                                                        ))
                                                        .wrap_mode(TextWrapMode::Extend),
                                                    );
                                                },
                                            );
                                        } else {
                                            ui.add(
                                                Label::new(mono(&self.output, 12.0, colors.text))
                                                    .wrap_mode(TextWrapMode::Extend),
                                            );
                                        }
                                    });
                            });
                        },
                    );
                    ui.add_space(12.0);
                    ui.allocate_ui_with_layout(
                        Vec2::new(ui.available_width(), body_height),
                        Layout::top_down(Align::Min),
                        |ui| self.risk_panel(ui, (body_height - 32.0).max(250.0)),
                    );
                });
                ui.add_space(12.0);
                ui.horizontal(|ui| {
                    ui.label(mono(&self.notice, 11.0, colors.muted));
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add(Button::new(mono("↓ CSV", 12.0, colors.text)).fill(colors.field))
                            .clicked()
                        {
                            self.save("csv");
                        }
                        if ui
                            .add(Button::new(mono("↓ JSON", 12.0, colors.text)).fill(colors.field))
                            .clicked()
                        {
                            self.save("json");
                        }
                    });
                });
            });
        if self.batch_open {
            self.batch_window(ui.ctx());
        }
    }
}

fn report_directory() -> Option<PathBuf> {
    let folder = std::env::current_exe().ok()?.parent()?.join("reports");
    folder.is_dir().then_some(folder)
}

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1100.0, 690.0])
            .with_min_inner_size([850.0, 590.0]),
        ..Default::default()
    };
    eframe::run_native(
        "Barracuda IP Intelligence",
        options,
        Box::new(|cc| Ok(Box::new(BarracudaApp::new(cc)))),
    )
}
