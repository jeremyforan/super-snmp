//! The Monitor tab: values polled on an interval and drawn over time.
//! Counters are shown as rates, since their absolute value means little.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, pos2, vec2};
use super_snmp_core::mib::NodeKind;
use super_snmp_core::search::SearchHit;
use super_snmp_core::store::{Id, Watch, WatchMode};
use super_snmp_core::{Oid, Target, Value, export, poll};

use crate::theme::{self, dim};
use crate::{App, Tab};

/// Readings kept per value; older ones are dropped.
const MAX_POINTS: usize = 20_000;
const INTERVALS: [u32; 7] = [1, 2, 5, 10, 30, 60, 300];
const WINDOWS: [(u32, &str); 5] = [(300, "5 min"), (900, "15 min"), (3600, "1 hour"), (21_600, "6 hours"), (0, "Everything")];

#[derive(Default)]
pub struct Series {
    /// (seconds since the epoch, value drawn). A NaN breaks the line.
    points: VecDeque<(f64, f64)>,
    last: Option<(f64, Value)>,
    /// The latest reading as the MIB formats it.
    text: String,
    error: Option<String>,
    /// How the points were computed; a change of mode starts the series again.
    mode: Option<WatchMode>,
}

/// How long a removal or a clear can be undone.
const UNDO_WINDOW: Duration = Duration::from_secs(10);

enum Undo {
    /// A value taken off the tab: where it was, and its graph.
    Removed(usize, Watch, Series),
    Cleared(HashMap<Id, Series>),
}

pub struct MonitorUi {
    series: HashMap<Id, Series>,
    pub running: bool,
    poll: Option<(u64, Arc<AtomicBool>)>,
    key: u64,
    next_poll: u64,
    /// Seconds of history on screen; 0 shows everything.
    window_s: u32,
    undo: Option<(Undo, Instant)>,
    /// The "add a value" row: open, its host, what was typed, and matching objects.
    add_open: bool,
    add_focus: bool,
    add_host: Option<Id>,
    add_text: String,
    pub add_seq: u64,
    pub add_hits: Vec<SearchHit>,
}

impl Default for MonitorUi {
    fn default() -> Self {
        MonitorUi {
            series: HashMap::new(),
            running: false,
            poll: None,
            key: 0,
            next_poll: 1,
            window_s: 300,
            undo: None,
            add_open: false,
            add_focus: false,
            add_host: None,
            add_text: String::new(),
            add_seq: 0,
            add_hits: Vec::new(),
        }
    }
}

impl MonitorUi {
    /// Whether devices are being asked for values right now.
    pub fn polling(&self) -> bool {
        self.running && self.poll.is_some()
    }
}

fn unix(t: SystemTime) -> f64 {
    t.duration_since(UNIX_EPOCH).map(|d| d.as_secs_f64()).unwrap_or(0.0)
}

pub fn clock(t: f64) -> String {
    let time = UNIX_EPOCH + Duration::from_secs_f64(t.max(0.0));
    chrono::DateTime::<chrono::Local>::from(time).format("%H:%M:%S").to_string()
}

pub fn date_time(t: SystemTime) -> String {
    chrono::DateTime::<chrono::Local>::from(t).format("%Y-%m-%d %H:%M:%S").to_string()
}

/// Picks what "Automatic" means for a reading.
fn resolve(mode: WatchMode, value: &Value, label: &str) -> WatchMode {
    match mode {
        WatchMode::Auto if poll::is_counter(value) && label.to_lowercase().contains("octets") => WatchMode::Bits,
        WatchMode::Auto if poll::is_counter(value) => WatchMode::Rate,
        WatchMode::Auto => WatchMode::Value,
        other => other,
    }
}

fn number(v: f64) -> String {
    let a = v.abs();
    if a >= 100.0 || v.fract() == 0.0 {
        format!("{v:.0}")
    } else if a >= 10.0 {
        format!("{v:.1}")
    } else {
        format!("{v:.2}")
    }
}

/// A reading with a unit a person can take in at a glance.
fn human(v: f64, mode: WatchMode, units: &str) -> String {
    let a = v.abs();
    let (scaled, prefix) = if a >= 1e9 {
        (v / 1e9, "G")
    } else if a >= 1e6 {
        (v / 1e6, "M")
    } else if a >= 1e4 || (a >= 1e3 && mode != WatchMode::Value) {
        (v / 1e3, "k")
    } else {
        (v, "")
    };
    match mode {
        WatchMode::Bits => format!("{} {prefix}bit/s", number(scaled)),
        WatchMode::Rate => format!("{} {prefix}/s", number(scaled)),
        _ if units.is_empty() => format!("{}{}{prefix}", number(scaled), if prefix.is_empty() { "" } else { " " }),
        _ => format!("{} {prefix}{units}", number(scaled)),
    }
}

impl App {
    /// Starts monitoring an object instance on the selected host.
    pub fn add_watch(&mut self, oid: Oid) {
        let Some(host) = self.host.filter(|h| self.config.host(*h).is_some()) else {
            self.notify("Select a host first.", true);
            return;
        };
        self.add_watch_on(host, oid);
    }

    fn add_watch_on(&mut self, host: Id, oid: Oid) {
        let label = self.view.format_oid(&oid);
        let numeric = oid.to_string();
        if self.config.watches.iter().any(|w| w.host_id == host && w.oid == numeric) {
            self.notify(format!("{label} is already on the Monitor tab."), false);
            return;
        }
        let id = self.config.new_id();
        self.config.watches.push(Watch { id, host_id: host, oid: numeric, label: label.clone(), mode: WatchMode::Auto });
        self.config_dirty = true;
        self.monitor.running = true;
        if self.tab != Tab::Monitor {
            self.notify(format!("Monitoring {label}. Open the Monitor tab to watch it."), false);
        }
    }

    /// What the text in the "add a value" row would monitor, or why it cannot be.
    fn resolve_watch(&self, text: &str) -> Result<Oid, String> {
        let oid = self.view.parse_oid(text.trim())?;
        let Some((id, suffix)) = self.view.closest(&oid) else { return Ok(oid) };
        let node = self.view.node(id);
        match (node.kind, suffix.is_empty()) {
            (NodeKind::Scalar, true) => Ok(oid.child(0)),
            (_, false) => Ok(oid),
            (NodeKind::Column, true) => Err(format!("{0} is a table column. Add the row to it, for example {0}.1", node.name)),
            _ => Err(format!("{} is not a single value. Pick a scalar, or one cell of a table.", node.name)),
        }
    }

    fn search_watch(&mut self) {
        self.monitor.add_hits.clear();
        if !self.monitor.add_text.trim().is_empty() {
            self.search_seq += 1;
            self.monitor.add_seq = self.search_seq;
            self.workers.search(self.search_seq, self.monitor.add_text.clone(), self.index.clone());
        }
    }

    /// The row that adds a value without leaving the tab.
    fn add_row(&mut self, ui: &mut egui::Ui) {
        let hosts: Vec<(Id, String)> = self.config.hosts.iter().map(|h| (h.id, h.label().to_string())).collect();
        if hosts.is_empty() {
            ui.horizontal(|ui| {
                ui.label(dim("There are no hosts to monitor yet."));
                if ui.button("Set up a host").clicked() {
                    self.tab = Tab::Hosts;
                }
            });
            return;
        }
        if !self.monitor.add_host.is_some_and(|h| hosts.iter().any(|x| x.0 == h)) {
            self.monitor.add_host = self.host.filter(|h| hosts.iter().any(|x| x.0 == *h)).or(Some(hosts[0].0));
        }
        let host = self.monitor.add_host.unwrap();
        let resolved = self.resolve_watch(&self.monitor.add_text);
        let typed = !self.monitor.add_text.trim().is_empty();
        let mut add: Option<Oid> = None;
        let mut close = false;
        let mut pick: Option<usize> = None;
        egui::Frame::new().fill(theme::PANEL).corner_radius(10).inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let current = hosts.iter().find(|h| h.0 == host).map(|h| h.1.as_str()).unwrap_or_default();
                egui::ComboBox::from_id_salt("watch_host").width(170.0).selected_text(current).show_ui(ui, |ui| {
                    for (id, name) in &hosts {
                        ui.selectable_value(&mut self.monitor.add_host, Some(*id), name);
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    close = theme::close_button(ui).on_hover_text("Done adding").clicked();
                    if ui.add_enabled(resolved.is_ok(), theme::primary_button("Add")).clicked() {
                        add = resolved.clone().ok();
                    }
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.monitor.add_text)
                            .hint_text("Search for an object, or type one with its row: ifInOctets.1, sysUpTime.0")
                            .desired_width(f32::INFINITY),
                    );
                    if std::mem::take(&mut self.monitor.add_focus) {
                        edit.request_focus();
                    }
                    if edit.changed() {
                        self.search_watch();
                    }
                    if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        add = resolved.clone().ok();
                    }
                });
            });
            // Only values that can be graphed are offered: scalars, and columns once a row is given.
            let view = self.view.clone();
            let offers: Vec<usize> = (0..self.monitor.add_hits.len())
                .filter(|i| matches!(view.node(self.monitor.add_hits[*i].node).kind, NodeKind::Scalar | NodeKind::Column))
                .take(6)
                .collect();
            match &resolved {
                Ok(oid) if typed => {
                    ui.label(dim(format!("Press Enter to monitor {}", view.format_oid(oid))).small());
                }
                Err(e) if typed && offers.is_empty() => {
                    ui.label(dim(e).small());
                }
                _ => {}
            }
            for i in offers {
                let node = view.node(self.monitor.add_hits[i].node);
                let column = node.kind == NodeKind::Column;
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(10.0, 10.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 3.5, theme::kind_color(node.kind));
                    if ui.link(&node.name).on_hover_text(node.description.chars().take(300).collect::<String>()).clicked() {
                        pick = Some(i);
                    }
                    ui.label(
                        dim(if column { format!("{} · table column, needs a row", node.module) } else { node.module.clone() }).small(),
                    );
                });
            }
        });
        ui.add_space(8.0);
        if let Some(i) = pick {
            let node = self.view.node(self.monitor.add_hits[i].node);
            if node.kind == NodeKind::Scalar {
                add = Some(node.oid.child(0));
            } else {
                // A column needs its row: leave the name in the field, ready for it.
                self.monitor.add_text = format!("{}.", node.name);
                self.monitor.add_focus = true;
                self.monitor.add_hits.clear();
            }
        }
        if let Some(oid) = add {
            self.add_watch_on(host, oid);
            self.monitor.add_text.clear();
            self.monitor.add_hits.clear();
            self.monitor.add_focus = true;
        }
        if close {
            self.monitor.add_open = false;
        }
    }

    /// For scripted screenshots: opens the "add a value" row with text in it.
    #[cfg(debug_assertions)]
    pub fn monitor_type(&mut self, text: &str) {
        self.tab = Tab::Monitor;
        self.monitor.add_open = true;
        self.monitor.add_text = text.to_string();
        self.search_watch();
    }

    fn undo_monitor(&mut self) {
        match self.monitor.undo.take() {
            Some((Undo::Removed(at, watch, series), _)) => {
                self.monitor.series.insert(watch.id, series);
                self.config.watches.insert(at.min(self.config.watches.len()), watch);
                self.config_dirty = true;
            }
            Some((Undo::Cleared(old), _)) => {
                for (id, mut series) in old {
                    // Readings taken since the clear follow the ones brought back.
                    if let Some(newer) = self.monitor.series.remove(&id) {
                        series.points.extend(newer.points);
                        (series.last, series.text, series.error) = (newer.last, newer.text, newer.error);
                    }
                    self.monitor.series.insert(id, series);
                }
            }
            None => {}
        }
    }

    /// Keeps the polling threads in step with the watches, the interval and
    /// the Start/Pause button. Cheap enough to call every frame.
    pub fn ensure_poll(&mut self) {
        use std::hash::{Hash, Hasher};
        let interval = self.config.settings.poll_interval_s.max(1);
        let mut groups: Vec<(Id, Target, Vec<(u64, Oid)>)> = Vec::new();
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        (self.monitor.running, interval).hash(&mut hasher);
        for w in &self.config.watches {
            let oid = w.oid.parse::<Oid>().map_err(|_| "this watch has an invalid OID".to_string());
            match (self.config.target(w.host_id), oid) {
                (Ok(target), Ok(oid)) => {
                    (w.id, &w.oid).hash(&mut hasher);
                    match groups.iter_mut().find(|g| g.0 == w.host_id) {
                        Some(g) => g.2.push((w.id, oid)),
                        None => {
                            // Hashed, never shown: a change of credentials must restart the poll.
                            format!("{target:?}").hash(&mut hasher);
                            groups.push((w.host_id, target, vec![(w.id, oid)]));
                        }
                    }
                }
                (Err(e), _) | (_, Err(e)) => self.monitor.series.entry(w.id).or_default().error = Some(e),
            }
        }
        let key = hasher.finish() | 1;
        if key == self.monitor.key {
            return;
        }
        self.monitor.key = key;
        if let Some((_, cancel)) = self.monitor.poll.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        // The next reading is not one interval after the last, so a rate across the gap would be wrong.
        for s in self.monitor.series.values_mut() {
            s.last = None;
        }
        if self.monitor.running && !groups.is_empty() {
            let cancel = Arc::new(AtomicBool::new(false));
            let poll = self.monitor.next_poll;
            self.monitor.next_poll += 1;
            self.monitor.poll = Some((poll, cancel.clone()));
            let groups = groups.into_iter().map(|(_, t, w)| (t, w)).collect();
            self.workers.poll(poll, Duration::from_secs(interval as u64), groups, cancel);
        }
    }

    pub fn on_samples(&mut self, poll: u64, at: SystemTime, values: Vec<(u64, Result<Value, String>)>) {
        if self.monitor.poll.as_ref().map(|p| p.0) != Some(poll) {
            return;
        }
        let t = unix(at);
        for (id, result) in values {
            let Some(watch) = self.config.watches.iter().find(|w| w.id == id) else { continue };
            let series = self.monitor.series.entry(id).or_default();
            match result {
                Err(e) => {
                    series.error = Some(e);
                    series.last = None;
                    series.points.push_back((t, f64::NAN));
                }
                Ok(value) => {
                    series.error = None;
                    let mode = resolve(watch.mode, &value, &watch.label);
                    if series.mode != Some(mode) {
                        series.points.clear();
                        series.last = None;
                        series.mode = Some(mode);
                    }
                    series.text = match watch.oid.parse::<Oid>() {
                        Ok(oid) => self.view.format_value(&oid, &value).replace('\n', " "),
                        Err(_) => String::new(),
                    };
                    let point = match mode {
                        WatchMode::Rate | WatchMode::Bits => {
                            let scale = if mode == WatchMode::Bits { 8.0 } else { 1.0 };
                            series.last.as_ref().map(|(t0, v0)| poll::rate(v0, &value, t - t0).map_or(f64::NAN, |r| r * scale))
                        }
                        _ => poll::numeric(&value),
                    };
                    if let Some(p) = point {
                        series.points.push_back((t, p));
                    }
                    series.last = Some((t, value));
                }
            }
            while series.points.len() > MAX_POINTS {
                series.points.pop_front();
            }
        }
    }

    fn monitor_csv(&self) -> String {
        let mut rows = Vec::new();
        for w in &self.config.watches {
            let Some(s) = self.monitor.series.get(&w.id) else { continue };
            let host = self.config.host(w.host_id).map(|h| h.label().to_string()).unwrap_or_default();
            let unit = match s.mode {
                Some(WatchMode::Bits) => "bit/s",
                Some(WatchMode::Rate) => "per second",
                _ => "",
            };
            for (t, v) in s.points.iter().filter(|(_, v)| v.is_finite()) {
                rows.push(vec![
                    date_time(UNIX_EPOCH + Duration::from_secs_f64(*t)),
                    host.clone(),
                    w.label.clone(),
                    w.oid.clone(),
                    format!("{v}"),
                    unit.to_string(),
                ]);
            }
        }
        rows.sort_by(|a, b| a[0].cmp(&b[0]));
        export::csv(&["Time", "Host", "Object", "OID", "Value", "Unit"], rows)
    }

    pub fn monitor_tab(&mut self, ui: &mut egui::Ui) {
        let mut remove: Option<Id> = None;
        let mut changed = false;
        if self.monitor.undo.as_ref().is_some_and(|u| u.1.elapsed() > UNDO_WINDOW) {
            self.monitor.undo = None;
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(16))).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Monitor").size(20.0).strong());
                ui.add_space(10.0);
                let has = !self.config.watches.is_empty();
                if ui
                    .add(egui::Button::new("Add value…").selected(self.monitor.add_open))
                    .on_hover_text("Pick an object to poll and graph")
                    .clicked()
                {
                    self.monitor.add_open = !self.monitor.add_open;
                    self.monitor.add_focus = self.monitor.add_open;
                }
                if self.monitor.running {
                    if ui
                        .add_enabled(has, egui::Button::new("Pause"))
                        .on_hover_text("Stop asking the devices; the graphs are kept")
                        .clicked()
                    {
                        self.monitor.running = false;
                    }
                } else if ui.add_enabled(has, theme::primary_button("Start")).clicked() {
                    self.monitor.running = true;
                }
                ui.label(dim("every"));
                let s = &mut self.config.settings;
                let label = |n: u32| if n >= 60 { format!("{} min", n / 60) } else { format!("{n} s") };
                egui::ComboBox::from_id_salt("poll_interval").width(70.0).selected_text(label(s.poll_interval_s)).show_ui(ui, |ui| {
                    for n in INTERVALS {
                        changed |= ui.selectable_value(&mut s.poll_interval_s, n, label(n)).changed();
                    }
                });
                ui.label(dim("showing"));
                let current = WINDOWS.iter().find(|w| w.0 == self.monitor.window_s).map(|w| w.1).unwrap_or("5 min");
                egui::ComboBox::from_id_salt("poll_window").width(96.0).selected_text(current).show_ui(ui, |ui| {
                    for (secs, name) in WINDOWS {
                        ui.selectable_value(&mut self.monitor.window_s, secs, name);
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let any = self.monitor.series.values().any(|s| !s.points.is_empty());
                    if ui.add_enabled(any, egui::Button::new("Export CSV…")).clicked() {
                        self.workers.save_text("super-snmp-monitor.csv".into(), self.monitor_csv());
                    }
                    if ui
                        .add_enabled(any, egui::Button::new("Clear graphs"))
                        .on_hover_text("Forget the readings so far. Can be undone for a few seconds.")
                        .clicked()
                    {
                        self.monitor.undo = Some((Undo::Cleared(std::mem::take(&mut self.monitor.series)), Instant::now()));
                    }
                });
            });
            ui.add_space(10.0);
            let mut undo = false;
            if let Some((what, _)) = &self.monitor.undo {
                let text = match what {
                    Undo::Removed(_, watch, _) => format!("Removed {}", watch.label),
                    Undo::Cleared(_) => "Cleared the graphs".to_string(),
                };
                egui::Frame::new().fill(theme::RAISED).corner_radius(8).inner_margin(egui::Margin::symmetric(12, 6)).show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(text);
                        undo = ui.add(theme::primary_button("Undo")).clicked();
                    });
                });
                ui.add_space(8.0);
                ui.ctx().request_repaint_after(Duration::from_millis(500));
            }
            if undo {
                self.undo_monitor();
            }
            if self.monitor.add_open {
                self.add_row(ui);
            }
            if self.config.watches.is_empty() {
                if self.monitor.add_open {
                    return;
                }
                ui.vertical_centered(|ui| {
                    ui.add_space((ui.available_height() * 0.25).max(20.0));
                    ui.label(RichText::new("Nothing is being monitored yet").size(18.0).strong());
                    ui.add_space(4.0);
                    ui.label(dim("Add a value here, or point at a result on the Query tab and press Monitor."));
                    ui.label(dim("Values are polled on the interval above and graphed. Counters are shown as rates."));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 210.0).max(0.0) / 2.0);
                        if ui.add(theme::primary_button("Add a value")).clicked() {
                            self.monitor.add_open = true;
                            self.monitor.add_focus = true;
                        }
                        if ui.button("Go to Query").clicked() {
                            self.tab = Tab::Query;
                        }
                    });
                });
                return;
            }
            let now = unix(SystemTime::now());
            let window = self.monitor.window_s as f64;
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                // Two graphs side by side when the window has the room.
                let count = self.config.watches.len();
                let columns = if ui.available_width() >= 1100.0 && count > 1 { 2 } else { 1 };
                let width = (ui.available_width() - 8.0 * (columns - 1) as f32) / columns as f32;
                for first in (0..count).step_by(columns) {
                    ui.horizontal_top(|ui| {
                        for i in first..(first + columns).min(count) {
                            ui.allocate_ui_with_layout(vec2(width, 0.0), Layout::top_down(Align::Min), |ui| {
                                self.watch_card(ui, i, width, now, window, &mut remove, &mut changed);
                            });
                        }
                    });
                    ui.add_space(8.0);
                }
            });
        });
        if let Some(id) = remove
            && let Some(at) = self.config.watches.iter().position(|w| w.id == id)
        {
            let watch = self.config.watches.remove(at);
            let series = self.monitor.series.remove(&id).unwrap_or_default();
            self.monitor.undo = Some((Undo::Removed(at, watch, series), Instant::now()));
            changed = true;
        }
        self.config_dirty |= changed;
        if self.monitor.running {
            // Keep the time axis moving between readings.
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }

    /// One watched value: its name, latest reading and graph.
    #[allow(clippy::too_many_arguments)]
    fn watch_card(&mut self, ui: &mut egui::Ui, i: usize, width: f32, now: f64, window: f64, remove: &mut Option<Id>, changed: &mut bool) {
        let watch = self.config.watches[i].clone();
        let host = self.config.host(watch.host_id).map(|h| h.label().to_string()).unwrap_or_else(|| "deleted host".into());
        let units = watch.oid.parse::<Oid>().ok().and_then(|o| self.view.object_for(&o).map(|n| n.units.clone())).unwrap_or_default();
        let empty = Series::default();
        let series = self.monitor.series.get(&watch.id).unwrap_or(&empty);
        let mode = series.mode.unwrap_or(WatchMode::Value);
        egui::Frame::new().fill(theme::PANEL).corner_radius(10).inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
            ui.set_width(width - 28.0);
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui.small_button("Remove").on_hover_text("Stop monitoring this value. Can be undone for a few seconds.").clicked() {
                        *remove = Some(watch.id);
                    }
                    let w = &mut self.config.watches[i];
                    egui::ComboBox::from_id_salt(("watch_mode", watch.id)).width(120.0).selected_text(w.mode.label()).show_ui(ui, |ui| {
                        for m in WatchMode::ALL {
                            *changed |= ui.selectable_value(&mut w.mode, m, m.label()).changed();
                        }
                    });
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.label(RichText::new(&watch.label).size(14.5).strong());
                        ui.add(egui::Label::new(dim(&host)).truncate());
                    });
                });
            });
            let finite: Vec<f64> = series.points.iter().map(|p| p.1).filter(|v| v.is_finite()).collect();
            ui.horizontal(|ui| {
                let latest = series.points.back().map(|p| p.1).filter(|v| v.is_finite());
                let shown = match (mode, latest) {
                    (WatchMode::Value, _) if !series.text.is_empty() => series.text.clone(),
                    (_, Some(v)) => human(v, mode, &units),
                    _ if series.error.is_some() => "No reading".into(),
                    _ if series.last.is_some() => "Waiting for a second reading…".into(),
                    _ if self.monitor.running => "Waiting for the first reading…".into(),
                    _ => "Paused".into(),
                };
                // Green is for a reading; a state such as Paused is not one.
                let reading = latest.is_some() || (mode == WatchMode::Value && !series.text.is_empty());
                let color = if reading && series.error.is_none() { theme::GREEN } else { theme::DIM };
                ui.label(RichText::new(shown).size(19.0).monospace().color(color));
                if let Some(e) = &series.error {
                    ui.add(egui::Label::new(RichText::new(e).color(theme::RED)).truncate()).on_hover_text(e);
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if finite.len() > 1 {
                        let (min, max) = finite.iter().fold((f64::MAX, f64::MIN), |(lo, hi), v| (lo.min(*v), hi.max(*v)));
                        let avg = finite.iter().sum::<f64>() / finite.len() as f64;
                        ui.label(
                            dim(format!(
                                "min {}   avg {}   max {}",
                                human(min, mode, &units),
                                human(avg, mode, &units),
                                human(max, mode, &units)
                            ))
                            .small(),
                        );
                    }
                });
            });
            if !finite.is_empty() {
                chart(ui, &series.points, now, window, mode, &units);
            }
        });
    }
}

/// A hand-painted line chart of one series.
fn chart(ui: &mut egui::Ui, points: &VecDeque<(f64, f64)>, now: f64, window: f64, mode: WatchMode, units: &str) {
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), 100.0), Sense::hover());
    let painter = ui.painter_at(rect);
    let plot = egui::Rect::from_min_max(pos2(rect.left() + 74.0, rect.top() + 6.0), pos2(rect.right() - 8.0, rect.bottom() - 18.0));
    let first = points.front().map(|p| p.0).unwrap_or(now);
    // Until there is a full period of history, start at the first reading so the line fills the width.
    let t0 = if window > 0.0 { (now - window).max(first.min(now - 10.0)) } else { first.min(now - 1.0) };
    let span = (now - t0).max(1.0);
    let start = points.partition_point(|p| p.0 < t0);
    let visible = || points.iter().skip(start);
    let (mut lo, mut hi) =
        visible().map(|p| p.1).filter(|v| v.is_finite()).fold((f64::MAX, f64::MIN), |(lo, hi), v| (lo.min(v), hi.max(v)));
    if lo > hi {
        painter.text(plot.center(), Align2::CENTER_CENTER, "No readings in this period", FontId::proportional(12.0), theme::DIM);
        return;
    }
    // Rates read best from zero; a value such as a temperature reads best around its own range.
    if lo >= 0.0 && (mode != WatchMode::Value || lo < hi * 0.5) {
        lo = 0.0;
    }
    if hi - lo < 1e-9 {
        hi = lo + lo.abs().max(1.0) * 0.5;
        lo -= if lo > 0.0 { lo.abs().max(1.0) * 0.5 } else { 0.0 };
    }
    let pad = (hi - lo) * 0.08;
    hi += pad;
    if lo != 0.0 {
        lo -= pad;
    }
    let x = |t: f64| plot.left() + ((t - t0) / span) as f32 * plot.width();
    let y = |v: f64| plot.bottom() - ((v - lo) / (hi - lo)) as f32 * plot.height();
    for f in [0.0, 0.5, 1.0] {
        let v = lo + (hi - lo) * f;
        let yy = y(v);
        painter.line_segment([pos2(plot.left(), yy), pos2(plot.right(), yy)], egui::Stroke::new(1.0, theme::BORDER.gamma_multiply(0.6)));
        painter.text(pos2(plot.left() - 8.0, yy), Align2::RIGHT_CENTER, human(v, mode, units), FontId::proportional(10.5), theme::DIM);
    }
    painter.text(pos2(plot.left(), rect.bottom() - 2.0), Align2::LEFT_BOTTOM, clock(t0), FontId::proportional(10.5), theme::DIM);
    painter.text(pos2(plot.right(), rect.bottom() - 2.0), Align2::RIGHT_BOTTOM, clock(now), FontId::proportional(10.5), theme::DIM);

    // More points than pixels gain nothing; skip evenly when there are.
    let count = points.len() - start;
    let stride = (count / (plot.width().max(1.0) as usize * 2)).max(1);
    let stroke = egui::Stroke::new(1.6, theme::ACCENT);
    let mut run: Vec<egui::Pos2> = Vec::new();
    let flush = |run: &mut Vec<egui::Pos2>| {
        match run.len() {
            0 => {}
            1 => {
                painter.circle_filled(run[0], 2.0, theme::ACCENT);
            }
            _ => {
                painter.add(egui::Shape::line(std::mem::take(run), stroke));
            }
        }
        run.clear();
    };
    for (i, (t, v)) in visible().enumerate() {
        if !v.is_finite() {
            flush(&mut run);
        } else if i % stride == 0 || i + 1 == count {
            run.push(pos2(x(*t), y(*v)));
        }
    }
    if let Some(last) = run.last().copied() {
        painter.circle_filled(last, 3.0, theme::ACCENT);
    }
    flush(&mut run);

    // The reading nearest the pointer.
    if let Some(pointer) = resp.hover_pos().filter(|p| plot.expand(4.0).contains(*p)) {
        let nearest =
            visible().filter(|p| p.1.is_finite()).min_by(|a, b| (x(a.0) - pointer.x).abs().total_cmp(&(x(b.0) - pointer.x).abs()));
        if let Some((t, v)) = nearest {
            let at = pos2(x(*t), y(*v));
            painter.line_segment([pos2(at.x, plot.top()), pos2(at.x, plot.bottom())], egui::Stroke::new(1.0, theme::DIM));
            painter.circle_filled(at, 3.5, egui::Color32::WHITE);
            let text = format!("{}   {}", human(*v, mode, units), clock(*t));
            let right = at.x < plot.center().x;
            let anchor = if right { Align2::LEFT_TOP } else { Align2::RIGHT_TOP };
            let origin = pos2(at.x + if right { 8.0 } else { -8.0 }, plot.top());
            let galley = painter.layout_no_wrap(text, FontId::proportional(11.5), theme::TEXT);
            let bounds = anchor.anchor_size(origin, galley.size()).expand2(vec2(5.0, 2.0));
            painter.rect_filled(bounds, 4, theme::RAISED);
            painter.galley(bounds.min + vec2(5.0, 2.0), galley, theme::TEXT);
        }
    }
}
