//! Super SNMP desktop application.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[cfg(debug_assertions)]
mod devshot;
mod discovery;
mod hosts;
mod library;
mod monitor;
mod options;
mod query;
mod theme;
mod traps;
mod worker;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use eframe::egui::{self, RichText};
use super_snmp_core::catalog::CatalogResults;
use super_snmp_core::mib::view::{SetType, format_timeticks};
use super_snmp_core::mib::{MibView, NodeId};
use super_snmp_core::ping::PingReport;
use super_snmp_core::search::{SearchHit, SearchIndex};
use super_snmp_core::store::{Config, Id, Paths};
use super_snmp_core::table::TableData;
use super_snmp_core::{Oid, VarBind};

use hosts::HostsUi;
use worker::{Cmd, Event, ModuleInfo, Op, Workers};

fn main() -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Super SNMP")
            .with_inner_size([1360.0, 840.0])
            .with_min_inner_size([980.0, 600.0])
            .with_icon(eframe::icon_data::from_png_bytes(include_bytes!("../assets/icons/256x256.png")).unwrap_or_default()),
        ..Default::default()
    };
    eframe::run_native("Super SNMP", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Query,
    Monitor,
    Traps,
    Library,
    Hosts,
    Options,
}

struct ResultRow {
    vb: VarBind,
    name: String,
    value: String,
}

struct Running {
    run: u64,
    op: Op,
    cancel: Arc<AtomicBool>,
    started: Instant,
    table_oid: Option<Oid>,
    /// Stopped by the result limit in Options, not by the user.
    hit_limit: bool,
}

enum Status {
    Idle,
    Ok(String),
    Error(String),
}

enum PingState {
    Running,
    Done(PingReport, Instant),
}

struct Notice {
    text: String,
    error: bool,
    at: Instant,
}

struct App {
    paths: Paths,
    config: Config,
    config_dirty: bool,
    workers: Workers,
    events: Receiver<Event>,
    tab: Tab,
    notices: Vec<Notice>,

    // MIB state
    installed: Vec<ModuleInfo>,
    library_loaded: bool,
    library_generation: u64,
    view: Arc<MibView>,
    index: Arc<SearchIndex>,
    /// Key of the view on screen and of the one last requested.
    view_key: u64,
    wanted_key: u64,
    view_active: Vec<String>,

    // Query tab
    host: Option<Id>,
    oid_input: String,
    op: Op,
    set_type: SetType,
    set_value: String,
    max_repetitions: u32,
    results: Vec<ResultRow>,
    selected_row: Option<usize>,
    table: Option<(TableData, Vec<Vec<String>>)>,
    running: Option<Running>,
    next_run: u64,
    status: Status,
    selected: Option<Oid>,
    expanded: HashSet<Oid>,
    tree_rows: Vec<(NodeId, u16)>,
    tree_dirty: bool,
    search: String,
    search_seq: u64,
    search_hits: Option<Vec<SearchHit>>,
    focus_search: bool,
    /// Tree row to bring to the top on the next frame.
    tree_scroll_to: Option<Oid>,
    /// The OID last copied to the clipboard, for a short confirmation.
    copied: Option<(String, Instant)>,
    /// Object under the pointer (a table header); previewed in the details panel.
    hover_oid: Option<Oid>,
    hover_next: Option<Oid>,
    /// Whether the MIB tree and search are on screen.
    browser_open: bool,
    /// The details panel was closed; it returns with the next selection.
    details_dismissed: bool,
    /// Result row under the pointer during the last frame.
    hover_row: Option<usize>,

    // Library tab
    catalog_query: String,
    catalog_results: CatalogResults,
    installing: Option<String>,
    installed_filter: String,

    hosts_ui: HostsUi,
    monitor: monitor::MonitorUi,
    traps: traps::TrapsUi,
    discovery: discovery::DiscoverUi,
    /// Latest availability check per host.
    pings: HashMap<Id, PingState>,
    #[cfg(debug_assertions)]
    shot: Option<devshot::Shot>,
}

impl App {
    fn new(cc: &eframe::CreationContext<'_>) -> App {
        theme::apply(&cc.egui_ctx);
        let paths = Paths::discover();
        let mut notices = Vec::new();
        let config = Config::load(&paths.config_file).unwrap_or_else(|e| {
            notices.push(Notice {
                text: format!("{e}. Starting with empty settings; the file was left untouched."),
                error: true,
                at: Instant::now(),
            });
            Config::default()
        });
        let (workers, events) = Workers::start(cc.egui_ctx.clone(), paths.mib_dir.clone());
        let expanded = ["1", "1.3", "1.3.6", "1.3.6.1", "1.3.6.1.2", "1.3.6.1.2.1", "1.3.6.1.4", "1.3.6.1.4.1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let empty = Arc::new(MibView::build(&[]));
        let max_repetitions = config.settings.max_repetitions;
        App {
            host: config.hosts.first().map(|h| h.id),
            index: Arc::new(SearchIndex::build(&empty)),
            view: empty,
            paths,
            config,
            config_dirty: false,
            workers,
            events,
            tab: Tab::Query,
            notices,
            installed: Vec::new(),
            library_loaded: false,
            library_generation: 0,
            view_key: 0,
            wanted_key: 0,
            view_active: Vec::new(),
            oid_input: String::new(),
            op: Op::Walk,
            set_type: SetType::String,
            set_value: String::new(),
            max_repetitions,
            results: Vec::new(),
            selected_row: None,
            table: None,
            running: None,
            next_run: 1,
            status: Status::Idle,
            selected: None,
            expanded,
            tree_rows: Vec::new(),
            tree_dirty: true,
            search: String::new(),
            search_seq: 0,
            search_hits: None,
            focus_search: false,
            tree_scroll_to: None,
            copied: None,
            hover_oid: None,
            hover_next: None,
            browser_open: true,
            details_dismissed: false,
            hover_row: None,
            catalog_query: String::new(),
            catalog_results: CatalogResults::default(),
            installing: None,
            installed_filter: String::new(),
            hosts_ui: HostsUi::default(),
            monitor: monitor::MonitorUi::default(),
            traps: traps::TrapsUi::default(),
            discovery: discovery::DiscoverUi::default(),
            pings: HashMap::new(),
            #[cfg(debug_assertions)]
            shot: devshot::Shot::from_env(),
        }
    }

    fn notify(&mut self, text: impl Into<String>, error: bool) {
        self.notices.push(Notice { text: text.into(), error, at: Instant::now() });
    }

    fn pump_events(&mut self) {
        while let Ok(event) = self.events.try_recv() {
            match event {
                Event::Library(info) => {
                    self.installed = info;
                    self.library_loaded = true;
                    self.library_generation += 1;
                }
                Event::View { key, view, index } => {
                    if key == self.wanted_key {
                        self.view = view;
                        self.index = index;
                        self.view_key = key;
                        self.tree_dirty = true;
                        self.refresh_search();
                        // Names and enumerations may differ under the new view.
                        for r in &mut self.results {
                            r.name = self.view.format_oid(&r.vb.oid);
                            r.value = self.view.format_value(&r.vb.oid, &r.vb.value);
                        }
                    }
                }
                Event::InstallProgress(name) => self.installing = Some(name),
                Event::InstallDone(report) => {
                    self.installing = None;
                    let mut text = match report.installed.len() {
                        0 => "Nothing was installed".to_string(),
                        1 => format!("Installed {}", report.installed[0]),
                        n => format!("Installed {n} MIBs ({} and its dependencies)", report.installed[0]),
                    };
                    for (name, err) in &report.failed {
                        text.push_str(&format!("\n{name}: {err}"));
                    }
                    if !report.unavailable.is_empty() {
                        text.push_str(&format!("\nNot in the catalog: {}", report.unavailable.join(", ")));
                    }
                    self.notify(text, !report.failed.is_empty());
                }
                Event::ImportDone { installed, failed } => {
                    if !installed.is_empty() {
                        self.notify(format!("Imported {}", installed.join(", ")), false);
                    }
                    for (file, err) in failed {
                        self.notify(format!("{file}: {err}"), true);
                    }
                }
                Event::Notice(text) => self.notify(text, true),
                Event::Ping { host, report } => {
                    self.pings.insert(host, PingState::Done(report, Instant::now()));
                }
                Event::Search { seq, hits } => {
                    // The Monitor tab's object picker shares the search thread.
                    if seq == self.monitor.add_seq {
                        self.monitor.add_hits = hits;
                    } else if seq == self.search_seq {
                        self.search_hits = Some(hits);
                    }
                }
                Event::Rows { run, rows } => {
                    if self.running.as_ref().is_some_and(|r| r.run == run) {
                        for vb in rows {
                            self.results.push(ResultRow {
                                name: self.view.format_oid(&vb.oid),
                                value: self.view.format_value(&vb.oid, &vb.value),
                                vb,
                            });
                        }
                        // The safety limit from Options: keep what fits and stop the walk.
                        let limit = self.config.settings.max_results as usize;
                        if limit > 0
                            && self.results.len() >= limit
                            && let Some(r) = self.running.as_mut().filter(|r| matches!(r.op, Op::Walk | Op::Table))
                        {
                            self.results.truncate(limit);
                            r.cancel.store(true, std::sync::atomic::Ordering::Relaxed);
                            r.hit_limit = true;
                        }
                    }
                }
                Event::Samples { poll, at, values } => self.on_samples(poll, at, values),
                Event::TrapStatus { session, status } => self.on_trap_status(session, status),
                Event::Trap { session, outcome } => self.on_trap(session, outcome),
                Event::Scan { scan, progress } => self.on_scan(scan, progress),
                Event::Saved(Ok(path)) => self.notify(format!("Saved {}", path.display()), false),
                Event::Saved(Err(e)) => self.notify(e, true),
                Event::Done { run, result, elapsed } => {
                    if self.running.as_ref().is_some_and(|r| r.run == run) {
                        let finished = self.running.take().unwrap();
                        if let Some(table_oid) = &finished.table_oid {
                            self.build_table(table_oid.clone());
                        }
                        let n = self.results.len();
                        let summary = format!("{n} {} in {}", if n == 1 { "result" } else { "results" }, format_elapsed(elapsed));
                        self.status = match result {
                            _ if finished.hit_limit => Status::Ok(format!("{summary}. Stopped at the limit set in Options.")),
                            Ok(()) => Status::Ok(summary),
                            Err(e) if n > 0 => Status::Error(format!("{e} — after {summary}")),
                            Err(e) => Status::Error(e),
                        };
                    }
                }
            }
        }
    }

    /// Requests a rebuild of the MIB view whenever the selected host's active
    /// MIBs or the installed library changed.
    fn ensure_view(&mut self) {
        if !self.library_loaded {
            return;
        }
        let active: Vec<String> = self.host.map(|h| self.config.active_mibs(h).to_vec()).unwrap_or_default();
        let key = {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            active.hash(&mut h);
            self.config.disabled_mibs.hash(&mut h);
            self.library_generation.hash(&mut h);
            h.finish() | 1
        };
        if key != self.wanted_key {
            self.wanted_key = key;
            self.view_active = active.clone();
            self.workers.send(Cmd::BuildView { key, active, disabled: self.config.disabled_mibs.clone() });
        }
    }

    fn view_pending(&self) -> bool {
        !self.library_loaded || self.view_key != self.wanted_key
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top_bar").frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::symmetric(14, 9))).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("SUPER").size(17.0).strong().color(theme::TEXT));
                ui.add_space(-4.0);
                ui.label(RichText::new("SNMP").size(17.0).strong().color(theme::ACCENT));
                ui.add_space(18.0);
                for (n, (tab, label)) in TABS.into_iter().enumerate() {
                    let on = self.tab == tab;
                    let text = RichText::new(label).color(if on { egui::Color32::WHITE } else { theme::DIM });
                    let button = egui::Button::new(text).fill(if on { theme::RAISED } else { egui::Color32::TRANSPARENT });
                    // Work that carries on while another tab is open is marked on its own tab.
                    let working = match tab {
                        Tab::Monitor => self.monitor.polling().then(|| {
                            let n = self.config.watches.len();
                            format!("Polling {n} {}", if n == 1 { "value" } else { "values" })
                        }),
                        Tab::Traps => self.traps.listening().map(|port| format!("Listening on UDP port {port}")),
                        _ => None,
                    };
                    let resp = ui.add(button);
                    if working.is_some() {
                        ui.painter().circle_filled(resp.rect.right_top() + egui::vec2(-5.0, 7.0), 3.0, theme::GREEN);
                    }
                    let key = theme::shortcut(&(n + 1).to_string());
                    let resp = resp.on_hover_text(match working {
                        Some(w) => format!("{w}   {key}"),
                        None => key,
                    });
                    if resp.clicked() {
                        self.tab = tab;
                    }
                    if tab == Tab::Traps && self.traps.unread > 0 {
                        ui.add_space(-4.0);
                        let count = if self.traps.unread > 99 { "99+".to_string() } else { self.traps.unread.to_string() };
                        egui::Frame::new().fill(theme::ACCENT_DARK).corner_radius(8).inner_margin(egui::Margin::symmetric(6, 1)).show(
                            ui,
                            |ui| {
                                ui.label(RichText::new(count).small().color(egui::Color32::WHITE))
                                    .on_hover_text("Notifications received since you last looked");
                            },
                        );
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if let Some(name) = &self.installing {
                        ui.label(theme::dim(format!("Installing {name}…")));
                        ui.spinner();
                    } else if self.view_pending() {
                        ui.label(theme::dim("Loading MIBs…"));
                        ui.spinner();
                    } else {
                        ui.label(theme::dim(VERSION).small()).on_hover_text(format!("Super SNMP {VERSION}"));
                    }
                });
            });
        });
    }

    fn notices_ui(&mut self, ctx: &egui::Context) {
        self.notices.retain(|n| n.at.elapsed() < Duration::from_secs(if n.error { 12 } else { 6 }));
        if self.notices.is_empty() {
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(500));
        let mut dismiss = None;
        egui::Area::new(egui::Id::unique("notices"))
            .anchor(egui::Align2::RIGHT_BOTTOM, [-16.0, -16.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                for (i, n) in self.notices.iter().enumerate() {
                    let stroke = egui::Stroke::new(1.0, if n.error { theme::RED } else { theme::GREEN });
                    let frame =
                        egui::Frame::new().fill(theme::RAISED).stroke(stroke).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 9));
                    let r = frame.show(ui, |ui| {
                        ui.set_max_width(420.0);
                        ui.label(&n.text);
                    });
                    if r.response.interact(egui::Sense::click()).on_hover_text("Click to dismiss").clicked() {
                        dismiss = Some(i);
                    }
                }
            });
        if let Some(i) = dismiss {
            self.notices.remove(i);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.pump_events();
        self.ensure_view();
        self.ensure_poll();
        self.ensure_traps();
        let zoom = self.config.ui.zoom.clamp(0.5, 3.0);
        if (ui.ctx().zoom_factor() - zoom).abs() > 0.001 {
            ui.ctx().set_zoom_factor(zoom);
        }
        #[cfg(debug_assertions)]
        self.devshot(&ui.ctx().clone());
        if self.running.is_some() {
            ui.ctx().request_repaint_after(Duration::from_millis(100));
        }
        if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::K)) {
            self.tab = Tab::Query;
            self.browser_open = true;
            self.focus_search = true;
        }
        const NUMBERS: [egui::Key; 6] =
            [egui::Key::Num1, egui::Key::Num2, egui::Key::Num3, egui::Key::Num4, egui::Key::Num5, egui::Key::Num6];
        for (key, (tab, _)) in NUMBERS.into_iter().zip(TABS) {
            if ui.input(|i| i.modifiers.command && i.key_pressed(key)) {
                self.tab = tab;
            }
        }
        if self.tab == Tab::Query {
            if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::R)) {
                self.run();
            }
            if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::B)) {
                self.browser_open = !self.browser_open;
            }
        }
        if self.tab == Tab::Traps {
            self.traps.unread = 0;
        }
        if ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::E)) {
            self.jump_to(ENTERPRISES.parse().unwrap());
        }
        self.top_bar(ui);
        match self.tab {
            Tab::Query => self.query_tab(ui),
            Tab::Monitor => self.monitor_tab(ui),
            Tab::Traps => self.traps_tab(ui),
            Tab::Library => self.library_tab(ui),
            Tab::Hosts => self.hosts_tab(ui),
            Tab::Options => self.options_tab(ui),
        }
        self.notices_ui(&ui.ctx().clone());
        if self.config_dirty {
            self.config_dirty = false;
            if let Err(e) = self.config.save(&self.paths.config_file) {
                self.notify(e, true);
            }
        }
    }
}

const TABS: [(Tab, &str); 6] = [
    (Tab::Query, "Query"),
    (Tab::Monitor, "Monitor"),
    (Tab::Traps, "Traps"),
    (Tab::Library, "MIB Library"),
    (Tab::Hosts, "Hosts & Profiles"),
    (Tab::Options, "Options"),
];

/// The version from Cargo.toml, as shown in the top bar and under Options.
pub const VERSION: &str = concat!("v", env!("CARGO_PKG_VERSION"));

/// Where vendor MIBs live.
pub const ENTERPRISES: &str = "1.3.6.1.4.1";

fn format_rtt(d: Duration) -> String {
    let ms = d.as_secs_f64() * 1000.0;
    if ms < 10.0 { format!("{ms:.1} ms") } else { format!("{ms:.0} ms") }
}

impl App {
    /// Starts an availability check unless one is already running for the host.
    pub fn ping_host(&mut self, host: Id) {
        if matches!(self.pings.get(&host), Some(PingState::Running)) {
            return;
        }
        let Some(address) = self.config.bare_address(host) else { return };
        self.pings.insert(host, PingState::Running);
        let timeout = Duration::from_millis(self.config.settings.ping_timeout_ms.max(100));
        self.workers.ping(host, address, self.config.target(host).ok(), timeout);
    }

    /// Colour and one-line summary of a host's last check, if any.
    pub fn ping_summary(&self, host: Id) -> Option<(egui::Color32, String, String)> {
        match self.pings.get(&host)? {
            PingState::Running => Some((theme::DIM, "Checking…".into(), String::new())),
            PingState::Done(r, at) => {
                let color = match (r.icmp_ok(), r.snmp_ok()) {
                    (true, true) => theme::GREEN,
                    (_, true) | (true, false) => theme::YELLOW,
                    (false, false) => theme::RED,
                };
                let icmp = match &r.icmp {
                    Ok(d) => format!("Ping {}", format_rtt(*d)),
                    Err(_) => "No ping reply".to_string(),
                };
                let snmp = match &r.snmp {
                    Some(Ok(s)) => format!("SNMP {}", format_rtt(s.elapsed)),
                    Some(Err(_)) => "SNMP failed".to_string(),
                    None => "SNMP not set up".to_string(),
                };
                let mut detail = match &r.icmp {
                    Ok(d) => format!("ICMP echo: reply in {}", format_rtt(*d)),
                    Err(e) => format!("ICMP echo: {e}"),
                };
                detail.push_str(&match &r.snmp {
                    Some(Ok(s)) => match s.uptime {
                        Some(t) => format!("\nSNMP: answered in {}, up {}", format_rtt(s.elapsed), format_timeticks(t)),
                        None => format!("\nSNMP: answered in {}", format_rtt(s.elapsed)),
                    },
                    Some(Err(e)) => format!("\nSNMP: {e}"),
                    None => "\nSNMP: this host has no device type or connection profile".to_string(),
                });
                detail.push_str(&format!("\nChecked {} s ago", at.elapsed().as_secs()));
                Some((color, format!("{icmp} · {snmp}"), detail))
            }
        }
    }
}

fn format_elapsed(d: Duration) -> String {
    if d.as_secs_f32() >= 1.0 { format!("{:.2} s", d.as_secs_f32()) } else { format!("{} ms", d.as_millis()) }
}

pub fn group_digits(n: usize) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// Catalog entries of the starter set that every device benefits from.
pub fn catalog_essentials() -> Vec<usize> {
    let catalog = super_snmp_core::catalog::Catalog::bundled();
    super_snmp_core::catalog::ESSENTIALS.iter().filter_map(|m| catalog.find_module(m, "")).collect()
}
