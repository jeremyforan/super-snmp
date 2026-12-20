//! The Traps tab: a receiver for traps and informs, decoded with the loaded MIBs.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui::{self, Align, Layout, RichText, Sense};
use egui_extras::{Column, TableBuilder};
use super_snmp_core::trap::{Kind, Notification, Outcome};
use super_snmp_core::{Oid, discover, export};

use crate::monitor::date_time;
use crate::theme::{self, dim, section};
use crate::{App, Tab};

/// Notifications kept; older ones are dropped.
const MAX_ROWS: usize = 10_000;

enum Entry {
    Notification(Box<Notification>),
    /// Something arrived that was not accepted, and why.
    Rejected(String),
}

struct Row {
    received: SystemTime,
    time: String,
    /// The sender: a configured host's name, or its address.
    source: String,
    entry: Entry,
    /// Lower-case text the filter is matched against.
    haystack: String,
}

enum Listening {
    Off,
    Starting,
    On(u16),
    Failed(String),
}

pub struct TrapsUi {
    rows: Vec<Row>,
    state: Listening,
    session: Option<(u64, Arc<AtomicBool>)>,
    next_session: u64,
    /// Identifies the SNMPv3 users the running listener was started with.
    users_key: u64,
    selected: Option<usize>,
    filter: String,
    autostart_done: bool,
    /// Notifications that arrived while another tab was open.
    pub unread: usize,
    /// What "Clear" removed, kept for a few seconds so it can be undone.
    cleared: Option<(Vec<Row>, Instant)>,
}

/// How long a clear can be undone.
const UNDO_WINDOW: Duration = Duration::from_secs(10);

impl TrapsUi {
    /// The port the receiver is listening on, if it is.
    pub fn listening(&self) -> Option<u16> {
        match self.state {
            Listening::On(port) => Some(port),
            _ => None,
        }
    }
}

impl Default for TrapsUi {
    fn default() -> Self {
        TrapsUi {
            rows: Vec::new(),
            state: Listening::Off,
            session: None,
            next_session: 1,
            users_key: 0,
            selected: None,
            filter: String::new(),
            autostart_done: false,
            unread: 0,
            cleared: None,
        }
    }
}

impl App {
    fn trap_users_key(&self) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        // Hashed, never shown.
        format!("{:?}", self.config.v3_users()).hash(&mut h);
        h.finish()
    }

    pub fn start_traps(&mut self) {
        self.stop_traps();
        let cancel = Arc::new(AtomicBool::new(false));
        let session = self.traps.next_session;
        self.traps.next_session += 1;
        self.traps.session = Some((session, cancel.clone()));
        self.traps.state = Listening::Starting;
        self.traps.users_key = self.trap_users_key();
        self.workers.listen(session, self.config.settings.trap_port, self.config.v3_users(), cancel);
    }

    pub fn stop_traps(&mut self) {
        if let Some((_, cancel)) = self.traps.session.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        self.traps.state = Listening::Off;
    }

    /// Starts the receiver at launch if asked to, and restarts it when the
    /// SNMPv3 users it accepts change. Called every frame.
    pub fn ensure_traps(&mut self) {
        if !std::mem::replace(&mut self.traps.autostart_done, true) && self.config.settings.trap_listen {
            self.start_traps();
        }
        if matches!(self.traps.state, Listening::On(_)) && self.traps.users_key != self.trap_users_key() {
            self.start_traps();
        }
    }

    pub fn on_trap_status(&mut self, session: u64, status: Result<u16, String>) {
        if self.traps.session.as_ref().map(|s| s.0) != Some(session) {
            return;
        }
        self.traps.state = match status {
            Ok(port) => Listening::On(port),
            Err(e) => {
                self.traps.session = None;
                Listening::Failed(e)
            }
        };
    }

    pub fn on_trap(&mut self, session: u64, outcome: Outcome) {
        if self.traps.session.as_ref().map(|s| s.0) != Some(session) {
            return;
        }
        let (from, entry) = match outcome {
            Outcome::Notification(n) => (n.from, Entry::Notification(n)),
            Outcome::Rejected { from, reason } => (from, Entry::Rejected(reason)),
            Outcome::Ignored => return,
        };
        let address = from.ip().to_string();
        let source = self
            .config
            .hosts
            .iter()
            .find(|h| self.config.bare_address(h.id).as_deref() == Some(address.as_str()))
            .map(|h| if h.name.trim().is_empty() { address.clone() } else { format!("{} ({address})", h.name) })
            .unwrap_or(address);
        let received = match &entry {
            Entry::Notification(n) => n.received,
            Entry::Rejected(_) => SystemTime::now(),
        };
        let mut row = Row { received, time: date_time(received)[11..].to_string(), source, entry, haystack: String::new() };
        row.haystack = format!("{} {} {}", row.source, self.trap_name(&row.entry), self.trap_summary(&row.entry)).to_lowercase();
        self.traps.rows.push(row);
        if self.tab != Tab::Traps {
            self.traps.unread += 1;
        }
        if self.traps.rows.len() > MAX_ROWS {
            let extra = self.traps.rows.len() - MAX_ROWS;
            self.traps.rows.drain(..extra);
            self.traps.selected = self.traps.selected.and_then(|s| s.checked_sub(extra));
        }
    }

    /// For scripted screenshots: selects the nth newest notification.
    #[cfg(debug_assertions)]
    pub fn select_trap(&mut self, nth: usize) {
        self.traps.selected = self.traps.rows.len().checked_sub(nth + 1);
    }

    fn trap_name(&self, entry: &Entry) -> String {
        match entry {
            Entry::Notification(n) => n.trap_oid.as_ref().map(|o| self.view.format_oid(o)).unwrap_or_else(|| "(no trap OID)".into()),
            Entry::Rejected(_) => "Not accepted".into(),
        }
    }

    fn trap_summary(&self, entry: &Entry) -> String {
        match entry {
            Entry::Notification(n) => n
                .varbinds
                .iter()
                .map(|vb| format!("{} = {}", self.view.format_oid(&vb.oid), self.view.format_value(&vb.oid, &vb.value).replace('\n', " ")))
                .collect::<Vec<_>>()
                .join("   "),
            Entry::Rejected(reason) => reason.clone(),
        }
    }

    fn traps_csv(&self) -> String {
        let rows = self.traps.rows.iter().map(|r| {
            let (version, kind) = match &r.entry {
                Entry::Notification(n) => (n.version.label(), if n.kind == Kind::Inform { "inform" } else { "trap" }),
                Entry::Rejected(_) => ("", "not accepted"),
            };
            let oid = match &r.entry {
                Entry::Notification(n) => n.trap_oid.as_ref().map(Oid::to_string).unwrap_or_default(),
                Entry::Rejected(_) => String::new(),
            };
            vec![
                date_time(r.received),
                r.source.clone(),
                version.to_string(),
                kind.to_string(),
                self.trap_name(&r.entry),
                oid,
                self.trap_summary(&r.entry),
            ]
        });
        export::csv(&["Time", "From", "Version", "Kind", "Notification", "Trap OID", "Details"], rows)
    }

    pub fn traps_tab(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        if self.traps.cleared.as_ref().is_some_and(|c| c.1.elapsed() > UNDO_WINDOW) {
            self.traps.cleared = None;
        }
        // Like the Query tab's details: there only while something is selected.
        if self.traps.selected.is_some_and(|i| i < self.traps.rows.len()) {
            egui::Panel::right("trap_details")
                .default_size(340.0)
                .size_range(240.0..=560.0)
                .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(14)))
                .show(ui, |ui| self.trap_details(ui));
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(16))).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Traps").size(20.0).strong());
                ui.add_space(10.0);
                match &self.traps.state {
                    Listening::On(port) => {
                        let port = *port;
                        if ui.button("Stop").clicked() {
                            self.stop_traps();
                            changed |= std::mem::replace(&mut self.config.settings.trap_listen, false);
                        }
                        ui.label(RichText::new("●").color(theme::GREEN).small());
                        ui.label(format!("Listening on UDP port {port}"));
                    }
                    Listening::Starting => {
                        ui.spinner();
                        ui.label(dim("Starting…"));
                    }
                    Listening::Off | Listening::Failed(_) => {
                        if ui.add(theme::primary_button("Start listening")).clicked() {
                            self.start_traps();
                        }
                        ui.label(dim("on UDP port"));
                        changed |= ui
                            .add(egui::DragValue::new(&mut self.config.settings.trap_port).range(1..=65535).speed(1.0))
                            .on_hover_text("162 is the standard trap port. Some systems only let an administrator use ports below 1024.")
                            .changed();
                        // Say so before the attempt fails, on the systems where it will.
                        if cfg!(target_os = "linux") && self.config.settings.trap_port < 1024 {
                            ui.label(dim("needs administrator rights; try 1162").small());
                        }
                    }
                }
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let any = !self.traps.rows.is_empty();
                    if ui.add_enabled(any, egui::Button::new("Export CSV…")).clicked() {
                        self.workers.save_text("super-snmp-traps.csv".into(), self.traps_csv());
                    }
                    if self.traps.cleared.is_some() {
                        if ui.add(theme::primary_button("Undo clear")).clicked()
                            && let Some((mut old, _)) = self.traps.cleared.take()
                        {
                            // What has arrived since stays after what comes back.
                            self.traps.selected = self.traps.selected.map(|s| s + old.len());
                            old.append(&mut self.traps.rows);
                            self.traps.rows = old;
                        }
                        ui.ctx().request_repaint_after(Duration::from_millis(500));
                    } else if ui
                        .add_enabled(any, egui::Button::new("Clear"))
                        .on_hover_text("Empty the list. Can be undone for a few seconds.")
                        .clicked()
                    {
                        self.traps.cleared = Some((std::mem::take(&mut self.traps.rows), Instant::now()));
                        self.traps.selected = None;
                    }
                    ui.add(
                        egui::TextEdit::singleline(&mut self.traps.filter)
                            .hint_text("Filter")
                            .background_color(theme::PANEL)
                            .desired_width(180.0),
                    );
                });
            });
            if let Listening::Failed(e) = &self.traps.state {
                ui.add_space(4.0);
                ui.label(RichText::new(format!("Could not start: {e}")).color(theme::RED));
            }
            ui.add_space(10.0);
            if self.traps.rows.is_empty() {
                self.traps_empty(ui);
            } else {
                self.traps_list(ui);
            }
        });
        self.config_dirty |= changed;
    }

    fn traps_empty(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.22).max(20.0));
            let port = self.config.settings.trap_port;
            if let Listening::On(port) = self.traps.state {
                ui.label(RichText::new("Waiting for traps").size(18.0).strong());
                ui.add_space(4.0);
                let address = discover::local_address().map(|a| a.to_string()).unwrap_or_else(|| "this computer's address".into());
                ui.label(dim(format!("Configure your devices to send traps or informs to {address}, UDP port {port}.")));
            } else {
                ui.label(RichText::new("Receive traps and informs").size(18.0).strong());
                ui.add_space(4.0);
                ui.label(dim(format!("Press Start listening, then point your devices at this computer on UDP port {port}.")));
            }
            ui.add_space(4.0);
            ui.label(dim("SNMPv1 and v2c notifications are accepted from anyone. SNMPv3 ones are accepted for the users"));
            ui.label(dim("of your v3 connection profiles, and are named and decoded with the MIBs you have loaded."));
            ui.add_space(10.0);
            if self.config.v3_users().is_empty() && ui.button("Set up a v3 profile").clicked() {
                self.tab = Tab::Hosts;
            }
            ui.add_space(6.0);
            ui.label(dim("Traps arrive only while Super SNMP is open. Options can start the receiver with the app.").small());
        });
    }

    fn traps_list(&mut self, ui: &mut egui::Ui) {
        let filter = self.traps.filter.trim().to_lowercase();
        // Newest first.
        let shown: Vec<usize> =
            (0..self.traps.rows.len()).rev().filter(|i| filter.is_empty() || self.traps.rows[*i].haystack.contains(&filter)).collect();
        if shown.is_empty() {
            ui.label(dim("Nothing matches the filter."));
            return;
        }
        let selected = self.traps.selected;
        let mut select = None;
        // A new width starts the columns afresh, so opening the details does not push Kind out of view.
        let salt = ("traps", ui.available_width().round() as i32);
        TableBuilder::new(ui)
            .id_salt(salt)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(70.0).at_least(60.0).clip(true))
            .column(Column::initial(170.0).at_least(80.0).clip(true))
            .column(Column::initial(210.0).at_least(90.0).clip(true))
            .column(Column::remainder().at_least(120.0).clip(true))
            .column(Column::initial(64.0).at_least(40.0).clip(true))
            .header(24.0, |mut h| {
                for title in ["Time", "From", "Notification", "Details", "Kind"] {
                    h.col(|ui| section(ui, title));
                }
            })
            .body(|body| {
                body.rows(23.0, shown.len(), |mut row| {
                    let i = shown[row.index()];
                    let r = &self.traps.rows[i];
                    let rejected = matches!(r.entry, Entry::Rejected(_));
                    row.set_selected(selected == Some(i));
                    let cell = |ui: &mut egui::Ui, text: RichText| {
                        ui.add(egui::Label::new(text).truncate().selectable(false));
                    };
                    row.col(|ui| cell(ui, dim(&r.time).monospace()));
                    row.col(|ui| cell(ui, RichText::new(&r.source)));
                    row.col(|ui| {
                        let color = if rejected { theme::RED } else { theme::TEXT };
                        cell(ui, RichText::new(self.trap_name(&r.entry)).color(color).strong());
                    });
                    row.col(|ui| cell(ui, dim(self.trap_summary(&r.entry))));
                    row.col(|ui| {
                        let text = match &r.entry {
                            Entry::Notification(n) if n.kind == Kind::Inform => format!("{} inform", n.version.label()),
                            Entry::Notification(n) => n.version.label().to_string(),
                            Entry::Rejected(_) => String::new(),
                        };
                        cell(ui, dim(text).small());
                    });
                    if row.response().clicked() {
                        select = Some(i);
                    }
                });
            });
        if select.is_some() {
            self.traps.selected = select;
        }
    }

    fn trap_details(&mut self, ui: &mut egui::Ui) {
        let Some(row) = self.traps.selected.and_then(|i| self.traps.rows.get(i)) else {
            ui.add_space(6.0);
            section(ui, "Details");
            ui.add_space(4.0);
            ui.label(dim("Select a notification to see everything it carried."));
            return;
        };
        let view = self.view.clone();
        let mut copy: Option<String> = None;
        let mut jump: Option<Oid> = None;
        let mut close = false;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    close = theme::close_button(ui).on_hover_text("Hide the details").clicked();
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(self.trap_name(&row.entry)).size(18.0).strong()).truncate());
                    });
                });
            });
            ui.label(dim(format!("{}   from {}", date_time(row.received), row.source)));
            ui.add_space(8.0);
            let n = match &row.entry {
                Entry::Rejected(reason) => {
                    section(ui, "Why it was not accepted");
                    ui.add(egui::Label::new(RichText::new(reason).color(theme::RED)).wrap());
                    return;
                }
                Entry::Notification(n) => n,
            };
            if let Some(oid) = &n.trap_oid {
                section(ui, "Trap OID");
                if ui
                    .add(egui::Label::new(RichText::new(oid.to_string()).monospace()).wrap().sense(Sense::click()))
                    .on_hover_text("Click to copy")
                    .clicked()
                {
                    copy = Some(oid.to_string());
                }
                let node = view.lookup_oid(oid).map(|id| view.node(id));
                match node {
                    Some(node) => {
                        if ui.small_button("Show in the MIB tree").clicked() {
                            jump = Some(oid.clone());
                        }
                        if !node.description.is_empty() {
                            ui.add_space(6.0);
                            section(ui, "Meaning");
                            ui.add(egui::Label::new(&node.description).wrap());
                        }
                    }
                    None => {
                        ui.label(dim("No loaded MIB names this notification.").small());
                    }
                }
                ui.add_space(8.0);
            }
            section(ui, "Sent as");
            let mut how = format!("SNMP{} {}", n.version.label(), if n.kind == Kind::Inform { "inform (acknowledged)" } else { "trap" });
            if !n.user.is_empty() {
                let security = match (n.authenticated, n.encrypted) {
                    (true, true) => "authenticated and encrypted",
                    (true, false) => "authenticated, not encrypted",
                    _ => "not authenticated",
                };
                how.push_str(&format!(", user {}, {security}", n.user));
            }
            ui.add(egui::Label::new(how).wrap());
            if let Some(t) = n.uptime {
                ui.label(dim(format!("Sender up for {}", super_snmp_core::mib::view::format_timeticks(t))).small());
            }
            if let Some(a) = n.agent_address {
                ui.label(dim(format!("Agent address in the trap: {}.{}.{}.{}", a[0], a[1], a[2], a[3])).small());
            }
            ui.add_space(8.0);
            section(ui, if n.varbinds.is_empty() { "No objects were sent with it" } else { "Objects" });
            for vb in &n.varbinds {
                let value = view.format_value(&vb.oid, &vb.value);
                ui.add_space(4.0);
                ui.label(RichText::new(view.format_oid(&vb.oid)).color(theme::ACCENT)).on_hover_text(vb.oid.to_string());
                if ui
                    .add(egui::Label::new(RichText::new(&value).monospace()).wrap().sense(Sense::click()))
                    .on_hover_text("Click to copy")
                    .clicked()
                {
                    copy = Some(value.clone());
                }
            }
        });
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
        }
        if let Some(oid) = jump {
            self.jump_to(oid);
        }
        if close {
            self.traps.selected = None;
        }
    }
}
