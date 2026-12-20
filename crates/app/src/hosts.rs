//! The Hosts & Profiles tab, laid out as a list and a detail pane.
//!
//! The list on the left shows hosts grouped under their device type, which is
//! how a request resolves (host -> device type -> connection profile), with
//! the connection profiles below. Whatever is selected there is edited on the
//! right. Deleting is one click on a row and can be undone, so it does not ask
//! for confirmation.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use eframe::egui::{self, Align, Align2, Color32, FontId, Layout, RichText, Sense, pos2, vec2};
use super_snmp_core::store::{Config, DeviceType, Host, Id, Version};
use super_snmp_core::v3::{AuthProtocol, PrivProtocol};

use crate::theme::{self, dim, section};
use crate::{App, Tab};

/// How long a deletion can be undone.
const UNDO_WINDOW: Duration = Duration::from_secs(10);

/// The entry open in the detail pane.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sel {
    Host(Id),
    Type(Id),
    Profile(Id),
    /// The device discovery pane.
    Discover,
}

/// The settings as they were before the last deletion.
struct Undo {
    config: Config,
    label: String,
    at: Instant,
}

#[derive(Default)]
pub struct HostsUi {
    pub sel: Option<Sel>,
    /// The "add a host" field of each device type group.
    add: HashMap<Option<Id>, String>,
    filter: String,
    mib_filter: String,
    show_secrets: bool,
    undo: Option<Undo>,
}

/// What the user asked for during a frame; applied once drawing is done.
enum Act {
    Select(Sel),
    Delete(Sel),
    Ping(Id),
    PingAll,
    Query(Id),
    AddHost(Option<Id>, String),
    NewType,
    NewProfile,
    Undo,
}

fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    egui::Frame::new()
        .fill(theme::PANEL)
        .corner_radius(10)
        .inner_margin(egui::Margin::same(16))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
        .inner
}

fn field(ui: &mut egui::Ui, label: &str, add: impl FnOnce(&mut egui::Ui) -> bool) -> bool {
    ui.label(dim(label).small());
    let changed = add(ui);
    ui.add_space(6.0);
    changed
}

fn text(ui: &mut egui::Ui, value: &mut String, hint: &str) -> bool {
    ui.add(egui::TextEdit::singleline(value).hint_text(hint).desired_width(f32::INFINITY)).changed()
}

fn secret(ui: &mut egui::Ui, value: &mut String, show: bool) -> bool {
    ui.add(egui::TextEdit::singleline(value).password(!show).desired_width(f32::INFINITY)).changed()
}

fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

fn paint_trash(painter: &egui::Painter, c: egui::Pos2, color: Color32) {
    let s = egui::Stroke::new(1.3, color);
    painter.line_segment([pos2(c.x - 5.5, c.y - 4.0), pos2(c.x + 5.5, c.y - 4.0)], s);
    painter.line_segment([pos2(c.x - 2.0, c.y - 6.0), pos2(c.x + 2.0, c.y - 6.0)], s);
    painter.add(egui::Shape::line(
        vec![pos2(c.x - 4.0, c.y - 4.0), pos2(c.x - 3.2, c.y + 6.0), pos2(c.x + 3.2, c.y + 6.0), pos2(c.x + 4.0, c.y - 4.0)],
        s,
    ));
    painter.line_segment([pos2(c.x - 1.4, c.y - 1.2), pos2(c.x - 1.4, c.y + 3.4)], s);
    painter.line_segment([pos2(c.x + 1.4, c.y - 1.2), pos2(c.x + 1.4, c.y + 3.4)], s);
}

struct Row<'a> {
    selected: bool,
    indent: f32,
    /// Availability dot in front of the title.
    dot: Option<Color32>,
    title: &'a str,
    subtitle: &'a str,
    /// Shown at the right edge while the row is not hovered.
    note: &'a str,
    delete_tip: &'a str,
}

/// One line of the list. Returns the row's response and whether its delete
/// button, which appears on hover and on the selected row, was pressed.
fn nav_row(ui: &mut egui::Ui, id: egui::Id, row: Row<'_>) -> (egui::Response, bool) {
    let height = if row.subtitle.is_empty() { 30.0 } else { 42.0 };
    let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), height), Sense::click());
    let inside = ui.rect_contains_pointer(rect);
    let painter = ui.painter_at(rect);
    if row.selected {
        painter.rect_filled(rect, 7, theme::ACCENT_DARK);
    } else if inside {
        painter.rect_filled(rect, 7, theme::RAISED);
    }
    let mut x = rect.left() + 10.0 + row.indent;
    let title_y = if row.subtitle.is_empty() { rect.center().y } else { rect.top() + 14.0 };
    if let Some(color) = row.dot {
        painter.circle_filled(pos2(x + 4.0, title_y), 4.0, color);
        x += 16.0;
    }
    let title_color = if row.selected { Color32::WHITE } else { theme::TEXT };
    painter.text(pos2(x, title_y), Align2::LEFT_CENTER, row.title, FontId::proportional(13.5), title_color);
    if !row.subtitle.is_empty() {
        let color = if row.selected { theme::TEXT.gamma_multiply(0.75) } else { theme::DIM };
        painter.text(pos2(x, rect.top() + 30.0), Align2::LEFT_CENTER, row.subtitle, FontId::proportional(11.0), color);
    }
    let mut delete = false;
    let trash = egui::Rect::from_center_size(pos2(rect.right() - 18.0, rect.center().y), vec2(26.0, 26.0));
    if inside || row.selected {
        let press = ui.interact(trash, id.with("delete"), Sense::click()).on_hover_text(row.delete_tip);
        if press.hovered() {
            painter.rect_filled(trash, 6, theme::RED.gamma_multiply(0.22));
        }
        let idle = if row.selected { theme::TEXT.gamma_multiply(0.75) } else { theme::DIM };
        paint_trash(&painter, trash.center(), if press.hovered() { theme::RED } else { idle });
        delete = press.clicked();
    } else if !row.note.is_empty() {
        painter.text(pos2(rect.right() - 10.0, rect.center().y), Align2::RIGHT_CENTER, row.note, FontId::proportional(11.0), theme::DIM);
    }
    (resp, delete)
}

impl App {
    pub fn hosts_tab(&mut self, ui: &mut egui::Ui) {
        // Keep something open: a pane that says "select something" helps nobody.
        let exists = match self.hosts_ui.sel {
            Some(Sel::Host(id)) => self.config.host(id).is_some(),
            Some(Sel::Type(id)) => self.config.device_type(id).is_some(),
            Some(Sel::Profile(id)) => self.config.profile(id).is_some(),
            Some(Sel::Discover) => true,
            None => false,
        };
        if !exists {
            let current = self.host.filter(|h| self.config.host(*h).is_some());
            self.hosts_ui.sel = current.or(self.config.hosts.first().map(|h| h.id)).map(Sel::Host);
        }
        if self.hosts_ui.undo.as_ref().is_some_and(|u| u.at.elapsed() > UNDO_WINDOW) {
            self.hosts_ui.undo = None;
        }

        let mut acts: Vec<Act> = Vec::new();
        // Delete removes the selected entry, unless the key is being typed into a field.
        if let Some(sel) = self.hosts_ui.sel.filter(|s| *s != Sel::Discover)
            && ui.memory(|m| m.focused().is_none())
            && ui.input(|i| i.key_pressed(egui::Key::Delete) || i.key_pressed(egui::Key::Backspace))
        {
            acts.push(Act::Delete(sel));
        }

        egui::Panel::left("hosts_nav")
            .default_size(340.0)
            .size_range(280.0..=520.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(12)))
            .show(ui, |ui| self.hosts_nav(ui, &mut acts));

        let mut changed = false;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(24))).show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width(640.0);
                changed = match self.hosts_ui.sel {
                    Some(Sel::Host(id)) => self.host_detail(ui, id, &mut acts),
                    Some(Sel::Type(id)) => self.type_detail(ui, id, &mut acts),
                    Some(Sel::Profile(id)) => self.profile_detail(ui, id, &mut acts),
                    Some(Sel::Discover) => {
                        self.discovery_pane(ui);
                        false
                    }
                    None => {
                        self.getting_started(ui, &mut acts);
                        false
                    }
                };
            });
        });
        if changed {
            // Undoing now would also throw away this edit.
            self.hosts_ui.undo = None;
            self.config_dirty = true;
        }
        for act in acts {
            self.apply(act);
        }
    }

    /// For scripted screenshots: delete the first host as the trash button would.
    #[cfg(debug_assertions)]
    pub fn delete_first_host(&mut self) {
        if let Some(id) = self.config.hosts.first().map(|h| h.id) {
            self.apply(Act::Delete(Sel::Host(id)));
        }
    }

    fn apply(&mut self, act: Act) {
        match act {
            Act::Select(sel) => self.hosts_ui.sel = Some(sel),
            Act::Ping(id) => self.ping_host(id),
            Act::PingAll => {
                for id in self.config.hosts.iter().map(|h| h.id).collect::<Vec<_>>() {
                    self.ping_host(id);
                }
            }
            Act::Query(id) => {
                self.host = Some(id);
                self.tab = Tab::Query;
            }
            Act::AddHost(device_type_id, address) => {
                let id = self.config.new_id();
                self.config.hosts.push(Host { id, name: String::new(), address, device_type_id });
                self.hosts_ui.sel = Some(Sel::Host(id));
                if self.host.is_none() {
                    self.host = Some(id);
                }
                self.hosts_ui.undo = None;
                self.config_dirty = true;
            }
            Act::NewType => {
                let id = self.config.new_id();
                let profile_id = self.config.profiles.first().map(|p| p.id);
                self.config.device_types.push(DeviceType { id, name: "New device type".into(), profile_id, active_mibs: Vec::new() });
                self.hosts_ui.sel = Some(Sel::Type(id));
                self.hosts_ui.undo = None;
                self.config_dirty = true;
            }
            Act::NewProfile => {
                let id = self.config.new_id();
                let profile = self.config.settings.new_profile(id, "New profile");
                self.config.profiles.push(profile);
                self.hosts_ui.sel = Some(Sel::Profile(id));
                self.hosts_ui.undo = None;
                self.config_dirty = true;
            }
            Act::Delete(sel) => {
                let before = self.config.clone();
                let label = match sel {
                    Sel::Host(id) => {
                        let Some(h) = self.config.host(id) else { return };
                        let label = format!("host {}", h.label());
                        self.config.remove_host(id);
                        label
                    }
                    Sel::Type(id) => {
                        let Some(d) = self.config.device_type(id) else { return };
                        let label = format!("device type {}", d.name);
                        self.config.remove_device_type(id);
                        label
                    }
                    Sel::Profile(id) => {
                        let Some(p) = self.config.profile(id) else { return };
                        let label = format!("profile {}", p.name);
                        self.config.remove_profile(id);
                        label
                    }
                    Sel::Discover => return,
                };
                if self.hosts_ui.sel == Some(sel) {
                    self.hosts_ui.sel = None;
                }
                if self.host.is_some_and(|h| self.config.host(h).is_none()) {
                    self.host = self.config.hosts.first().map(|h| h.id);
                }
                self.hosts_ui.undo = Some(Undo { config: before, label, at: Instant::now() });
                self.config_dirty = true;
            }
            Act::Undo => {
                if let Some(undo) = self.hosts_ui.undo.take() {
                    self.config = undo.config;
                    if self.host.is_none() {
                        self.host = self.config.hosts.first().map(|h| h.id);
                    }
                    self.config_dirty = true;
                }
            }
        }
    }

    fn hosts_nav(&mut self, ui: &mut egui::Ui, acts: &mut Vec<Act>) {
        if let Some(undo) = &self.hosts_ui.undo {
            egui::Panel::bottom("hosts_undo")
                .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(0, 6)))
                .show_separator_line(false)
                .show(ui, |ui| {
                    egui::Frame::new().fill(theme::RAISED).corner_radius(8).inner_margin(egui::Margin::symmetric(10, 6)).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add(theme::primary_button("Undo")).clicked() {
                                    acts.push(Act::Undo);
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    ui.add(egui::Label::new(format!("Deleted {}", undo.label)).truncate());
                                });
                            });
                        });
                    });
                });
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new("Hosts").size(16.0).strong());
            ui.label(dim(self.config.hosts.len().to_string()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let on = self.hosts_ui.sel == Some(Sel::Discover);
                let discover = egui::Button::new(RichText::new("Discover…").small()).small().selected(on);
                if ui.add(discover).on_hover_text("Scan a network for SNMP devices and add them as hosts").clicked() {
                    acts.push(Act::Select(Sel::Discover));
                }
                if !self.config.hosts.is_empty()
                    && ui.small_button("Ping all").on_hover_text("Check every host with an ICMP ping and an SNMP request").clicked()
                {
                    acts.push(Act::PingAll);
                }
            });
        });
        if self.config.hosts.len() > 6 {
            ui.add(egui::TextEdit::singleline(&mut self.hosts_ui.filter).hint_text("Filter hosts").desired_width(f32::INFINITY));
        } else {
            self.hosts_ui.filter.clear();
        }
        let needle = self.hosts_ui.filter.trim().to_lowercase();
        ui.add_space(2.0);

        // Everything the list shows, gathered up front so drawing does not hold `self.config`.
        struct HostLine {
            id: Id,
            title: String,
            subtitle: String,
            dot: Color32,
            tip: String,
        }
        struct Group {
            id: Option<Id>,
            name: String,
            subtitle: String,
            hosts: Vec<HostLine>,
            total: usize,
        }
        let known_type = |t: Option<Id>| t.filter(|t| self.config.device_type(*t).is_some());
        let mut groups: Vec<Group> = self
            .config
            .device_types
            .iter()
            .map(|d| {
                let profile = d.profile_id.and_then(|p| self.config.profile(p)).map(|p| p.name.as_str()).unwrap_or("no connection profile");
                let mibs = if d.active_mibs.is_empty() { "all MIBs".to_string() } else { plural(d.active_mibs.len(), "MIB") };
                Group { id: Some(d.id), name: d.name.clone(), subtitle: format!("{profile} · {mibs}"), hosts: Vec::new(), total: 0 }
            })
            .collect();
        groups.push(Group {
            id: None,
            name: "No device type".into(),
            subtitle: "Cannot be queried yet".into(),
            hosts: Vec::new(),
            total: 0,
        });
        for h in &self.config.hosts {
            let Some(group) = groups.iter_mut().find(|g| g.id == known_type(h.device_type_id)) else { continue };
            group.total += 1;
            if !needle.is_empty() && !h.label().to_lowercase().contains(&needle) && !h.address.to_lowercase().contains(&needle) {
                continue;
            }
            let ping = self.ping_summary(h.id);
            let mut parts: Vec<String> = Vec::new();
            if h.label() != h.address {
                parts.push(h.address.clone());
            }
            let (dot, tip) = match ping {
                Some((color, summary, detail)) => {
                    parts.push(summary);
                    (color, detail)
                }
                None => (theme::BORDER, "Not checked yet. Ping the host to see whether it answers.".to_string()),
            };
            group.hosts.push(HostLine { id: h.id, title: h.label().to_string(), subtitle: parts.join("  ·  "), dot, tip });
        }

        let sel = self.hosts_ui.sel;
        let profiles: Vec<(Id, String, String, usize)> = self
            .config
            .profiles
            .iter()
            .map(|p| (p.id, p.name.clone(), p.summary(), self.config.device_types.iter().filter(|d| d.profile_id == Some(p.id)).count()))
            .collect();
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            for group in &groups {
                let filtered_out = !needle.is_empty() && group.hosts.is_empty();
                if (group.id.is_none() && group.total == 0) || filtered_out {
                    continue;
                }
                ui.add_space(6.0);
                match group.id {
                    Some(type_id) => {
                        let row = Row {
                            selected: sel == Some(Sel::Type(type_id)),
                            indent: 0.0,
                            dot: None,
                            title: &group.name,
                            subtitle: &group.subtitle,
                            note: &plural(group.total, "host"),
                            delete_tip: "Delete this device type. Its hosts are kept.",
                        };
                        let (resp, delete) = nav_row(ui, ui.scope_id().with(("type", type_id)), row);
                        if resp.on_hover_text("Device type: the connection profile and MIBs its hosts share").clicked() {
                            acts.push(Act::Select(Sel::Type(type_id)));
                        }
                        if delete {
                            acts.push(Act::Delete(Sel::Type(type_id)));
                        }
                    }
                    None => {
                        ui.horizontal(|ui| {
                            ui.add_space(10.0);
                            section(ui, &group.name);
                        });
                    }
                }
                for h in &group.hosts {
                    let row = Row {
                        selected: sel == Some(Sel::Host(h.id)),
                        indent: 14.0,
                        dot: Some(h.dot),
                        title: &h.title,
                        subtitle: &h.subtitle,
                        note: "",
                        delete_tip: "Delete this host",
                    };
                    let (resp, delete) = nav_row(ui, ui.scope_id().with(("host", h.id)), row);
                    if resp.clicked() {
                        acts.push(Act::Select(Sel::Host(h.id)));
                    }
                    if resp.double_clicked() {
                        acts.push(Act::Query(h.id));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Query this host").clicked() {
                            acts.push(Act::Query(h.id));
                            ui.close();
                        }
                        if ui.button("Ping").clicked() {
                            acts.push(Act::Ping(h.id));
                            ui.close();
                        }
                        ui.separator();
                        if ui.button(RichText::new("Delete").color(theme::RED)).clicked() {
                            acts.push(Act::Delete(Sel::Host(h.id)));
                            ui.close();
                        }
                    });
                    let resp = resp.on_hover_text(&h.tip);
                    let _ = resp;
                    if delete {
                        acts.push(Act::Delete(Sel::Host(h.id)));
                    }
                }
                // Adding another device of this kind is one address.
                if needle.is_empty() {
                    let buffer = self.hosts_ui.add.entry(group.id).or_default();
                    ui.horizontal(|ui| {
                        ui.add_space(24.0);
                        let edit = ui.add(
                            egui::TextEdit::singleline(buffer)
                                .hint_text("+ Add a host: address, then Enter")
                                .desired_width(f32::INFINITY)
                                .margin(egui::Margin::symmetric(8, 5)),
                        );
                        if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                            let address = buffer.trim().to_string();
                            if !address.is_empty() {
                                acts.push(Act::AddHost(group.id, address));
                                buffer.clear();
                                // Stay in the field so several can be added in a row.
                                edit.request_focus();
                            }
                        }
                    });
                }
            }
            ui.add_space(8.0);
            if ui
                .button("+ New device type")
                .on_hover_text("A device type groups identical devices, such as \"UniFi AP\" or \"Core switch\"")
                .clicked()
            {
                acts.push(Act::NewType);
            }

            ui.add_space(14.0);
            ui.separator();
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Connection profiles").size(16.0).strong());
                ui.label(dim(profiles.len().to_string()));
            });
            if profiles.is_empty() {
                ui.label(dim("A profile holds the SNMP version and credentials.").small());
            }
            for (id, name, summary, used) in &profiles {
                let row = Row {
                    selected: sel == Some(Sel::Profile(*id)),
                    indent: 0.0,
                    dot: None,
                    title: name,
                    subtitle: summary,
                    note: &if *used == 0 { "unused".to_string() } else { plural(*used, "type") },
                    delete_tip: "Delete this connection profile",
                };
                let (resp, delete) = nav_row(ui, ui.scope_id().with(("profile", *id)), row);
                if resp.clicked() {
                    acts.push(Act::Select(Sel::Profile(*id)));
                }
                if delete {
                    acts.push(Act::Delete(Sel::Profile(*id)));
                }
            }
            ui.add_space(8.0);
            if ui.button("+ New connection profile").clicked() {
                acts.push(Act::NewProfile);
            }
            ui.add_space(8.0);
        });
    }

    /// Shown when there is nothing to select yet: the three steps, in order.
    fn getting_started(&mut self, ui: &mut egui::Ui, acts: &mut Vec<Act>) {
        ui.label(RichText::new("Set up your first host").size(22.0).strong());
        ui.label(dim("Three small pieces, so that the next device of the same kind takes one address."));
        ui.add_space(12.0);
        let (profiles, types) = (self.config.profiles.len(), self.config.device_types.len());
        let step = |ui: &mut egui::Ui, n: u8, done: bool, title: &str, body: &str, button: Option<&str>| -> bool {
            let mut clicked = false;
            card(ui, |ui| {
                ui.horizontal(|ui| {
                    let (rect, _) = ui.allocate_exact_size(vec2(28.0, 28.0), Sense::hover());
                    ui.painter().circle_filled(rect.center(), 13.0, if done { theme::GREEN.gamma_multiply(0.35) } else { theme::RAISED });
                    let mark = if done { "✔".to_string() } else { n.to_string() };
                    ui.painter().text(rect.center(), Align2::CENTER_CENTER, mark, FontId::proportional(13.5), theme::TEXT);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(title).strong());
                        ui.label(dim(body));
                        if let Some(label) = button {
                            ui.add_space(4.0);
                            clicked = if done { ui.button(label).clicked() } else { ui.add(theme::primary_button(label)).clicked() };
                        }
                    });
                });
            });
            ui.add_space(8.0);
            clicked
        };
        if step(
            ui,
            1,
            profiles > 0,
            "Connection profile",
            "How to log in: the SNMP version and its community or v3 credentials.",
            Some("New connection profile"),
        ) {
            acts.push(Act::NewProfile);
        }
        if step(
            ui,
            2,
            types > 0,
            "Device type",
            "A kind of device, such as \"UniFi AP\". It picks a profile and the MIBs that apply.",
            Some("New device type"),
        ) {
            acts.push(Act::NewType);
        }
        step(ui, 3, false, "Hosts", "Type an address under a device type in the list on the left and press Enter.", None);
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            ui.label(dim("Or let Super SNMP look for devices:"));
            if ui.button("Find devices on my network").clicked() {
                acts.push(Act::Select(Sel::Discover));
            }
        });
    }

    fn detail_header(&mut self, ui: &mut egui::Ui, kind: &str, title: &str, sel: Sel, acts: &mut Vec<Act>) {
        section(ui, kind);
        ui.horizontal(|ui| {
            ui.label(RichText::new(if title.trim().is_empty() { "(unnamed)" } else { title }).size(22.0).strong());
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button(RichText::new("Delete").color(theme::RED)).on_hover_text("Can be undone for a few seconds").clicked() {
                    acts.push(Act::Delete(sel));
                }
            });
        });
    }

    fn host_detail(&mut self, ui: &mut egui::Ui, id: Id, acts: &mut Vec<Act>) -> bool {
        let Some(host) = self.config.host(id).cloned() else { return false };
        let mut changed = false;
        self.detail_header(ui, "Host", host.label(), Sel::Host(id), acts);
        ui.horizontal(|ui| match self.ping_summary(id) {
            Some((color, summary, detail)) => {
                if detail.is_empty() {
                    ui.spinner();
                } else {
                    ui.label(RichText::new("●").color(color).small());
                }
                ui.label(dim(summary)).on_hover_text(detail);
            }
            None => {
                ui.label(RichText::new("●").color(theme::BORDER).small());
                ui.label(dim("Not checked yet"));
            }
        });
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.add(theme::primary_button("Query this host")).clicked() {
                acts.push(Act::Query(id));
            }
            if ui.button("Ping").on_hover_text("Check that it answers an ICMP ping and an SNMP request").clicked() {
                acts.push(Act::Ping(id));
            }
        });
        ui.add_space(12.0);

        let types: Vec<(Id, String)> = self.config.device_types.iter().map(|d| (d.id, d.name.clone())).collect();
        card(ui, |ui| {
            let h = self.config.hosts.iter_mut().find(|h| h.id == id).unwrap();
            changed |= field(ui, "Address", |ui| text(ui, &mut h.address, "10.0.0.1 or switch.example.net:161"));
            changed |= field(ui, "Display name (optional)", |ui| text(ui, &mut h.name, "Shown instead of the address"));
            changed |= field(ui, "Device type", |ui| {
                let before = h.device_type_id;
                let current = h.device_type_id.and_then(|t| types.iter().find(|(id, _)| *id == t)).map(|t| t.1.clone());
                egui::ComboBox::from_id_salt("host_type").width(260.0).selected_text(current.unwrap_or_else(|| "None".into())).show_ui(
                    ui,
                    |ui| {
                        ui.selectable_value(&mut h.device_type_id, None, "None");
                        for (id, name) in &types {
                            ui.selectable_value(&mut h.device_type_id, Some(*id), name);
                        }
                    },
                );
                before != h.device_type_id
            });
        });
        ui.add_space(10.0);

        // Where the connection settings come from, each a jump to its editor.
        let device_type = host.device_type_id.and_then(|t| self.config.device_type(t)).cloned();
        let profile = device_type.as_ref().and_then(|d| d.profile_id).and_then(|p| self.config.profile(p)).cloned();
        card(ui, |ui| {
            section(ui, "How this host connects");
            ui.add_space(4.0);
            egui::Grid::new("host_chain").num_columns(2).spacing([16.0, 8.0]).show(ui, |ui| {
                ui.label(dim("Device type"));
                match &device_type {
                    Some(d) => {
                        if ui.link(&d.name).on_hover_text("Open this device type").clicked() {
                            acts.push(Act::Select(Sel::Type(d.id)));
                        }
                    }
                    None => {
                        ui.label(RichText::new("None. Choose one above so this host can be queried.").color(theme::YELLOW));
                    }
                }
                ui.end_row();
                if let Some(d) = &device_type {
                    ui.label(dim("Connection profile"));
                    match &profile {
                        Some(p) => {
                            ui.horizontal(|ui| {
                                if ui.link(&p.name).on_hover_text("Open this connection profile").clicked() {
                                    acts.push(Act::Select(Sel::Profile(p.id)));
                                }
                                ui.label(dim(p.summary()));
                            });
                        }
                        None => {
                            ui.label(RichText::new("None. The device type has no connection profile.").color(theme::YELLOW));
                        }
                    }
                    ui.end_row();
                    ui.label(dim("Active MIBs"));
                    ui.label(if d.active_mibs.is_empty() {
                        "All installed".to_string()
                    } else {
                        format!("{} selected", d.active_mibs.len())
                    });
                    ui.end_row();
                }
            });
        });
        changed
    }

    fn type_detail(&mut self, ui: &mut egui::Ui, id: Id, acts: &mut Vec<Act>) -> bool {
        let Some(name) = self.config.device_type(id).map(|d| d.name.clone()) else { return false };
        let mut changed = false;
        self.detail_header(ui, "Device type", &name, Sel::Type(id), acts);
        let members = self.config.hosts.iter().filter(|h| h.device_type_id == Some(id)).count();
        ui.label(dim(format!("{} use these settings. Deleting the type keeps them, without a device type.", plural(members, "host"))));
        ui.add_space(12.0);

        let profiles: Vec<(Id, String)> = self.config.profiles.iter().map(|p| (p.id, p.name.clone())).collect();
        let installed: Vec<String> = self.installed.iter().map(|m| m.name.clone()).collect();
        card(ui, |ui| {
            let d = self.config.device_types.iter_mut().find(|d| d.id == id).unwrap();
            changed |= field(ui, "Name", |ui| text(ui, &mut d.name, "e.g. UniFi AP"));
            ui.label(dim("Connection profile").small());
            ui.horizontal(|ui| {
                let before = d.profile_id;
                let current = d.profile_id.and_then(|p| profiles.iter().find(|(id, _)| *id == p)).map(|p| p.1.clone());
                egui::ComboBox::from_id_salt("type_profile").width(260.0).selected_text(current.unwrap_or_else(|| "None".into())).show_ui(
                    ui,
                    |ui| {
                        ui.selectable_value(&mut d.profile_id, None, "None");
                        for (id, name) in &profiles {
                            ui.selectable_value(&mut d.profile_id, Some(*id), name);
                        }
                    },
                );
                changed |= before != d.profile_id;
                match d.profile_id.filter(|p| profiles.iter().any(|(id, _)| id == p)) {
                    Some(p) => {
                        if ui.link("Edit").clicked() {
                            acts.push(Act::Select(Sel::Profile(p)));
                        }
                    }
                    None => {
                        if ui.link("New profile").clicked() {
                            acts.push(Act::NewProfile);
                        }
                    }
                }
            });
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            let filter = &mut self.hosts_ui.mib_filter;
            let d = self.config.device_types.iter_mut().find(|d| d.id == id).unwrap();
            section(ui, "Active MIBs");
            ui.label(dim("Which MIBs the tree, search and name translation use for hosts of this type.").small());
            ui.add_space(4.0);
            let mut all = d.active_mibs.is_empty();
            ui.horizontal(|ui| {
                if ui.radio_value(&mut all, true, "All installed").clicked() && !d.active_mibs.is_empty() {
                    d.active_mibs.clear();
                    changed = true;
                }
                let pick = ui.radio(!d.active_mibs.is_empty(), "Only these").on_hover_text("MIBs they import are included automatically.");
                if pick.clicked() && d.active_mibs.is_empty() {
                    if let Some(first) = installed.first() {
                        d.active_mibs.push(first.clone())
                    }
                    changed = !d.active_mibs.is_empty();
                }
            });
            if !d.active_mibs.is_empty() {
                ui.add(egui::TextEdit::singleline(filter).hint_text("Filter MIBs").desired_width(f32::INFINITY));
                let needle = filter.to_lowercase();
                // Selected first, then the rest; names no longer installed stay listed so they can be unticked.
                let mut names: Vec<String> = d.active_mibs.clone();
                names.sort();
                names.extend(installed.iter().filter(|n| !d.active_mibs.contains(n)).cloned());
                names.retain(|n| needle.is_empty() || n.to_lowercase().contains(&needle));
                egui::ScrollArea::vertical().id_salt("active_mibs").max_height(300.0).auto_shrink([false, true]).show_rows(
                    ui,
                    20.0,
                    names.len(),
                    |ui, range| {
                        for name in &names[range] {
                            let mut on = d.active_mibs.contains(name);
                            let label = if installed.contains(name) {
                                RichText::new(name)
                            } else {
                                RichText::new(format!("{name} (not installed)")).color(theme::YELLOW)
                            };
                            if ui.checkbox(&mut on, label).changed() {
                                if on {
                                    d.active_mibs.push(name.clone());
                                } else {
                                    d.active_mibs.retain(|m| m != name);
                                }
                                changed = true;
                            }
                        }
                    },
                );
                ui.label(dim(format!("{} selected", d.active_mibs.len())).small());
            }
        });
        changed
    }

    fn profile_detail(&mut self, ui: &mut egui::Ui, id: Id, acts: &mut Vec<Act>) -> bool {
        let Some(name) = self.config.profile(id).map(|p| p.name.clone()) else { return false };
        let mut changed = false;
        self.detail_header(ui, "Connection profile", &name, Sel::Profile(id), acts);
        let users: Vec<(Id, String)> =
            self.config.device_types.iter().filter(|d| d.profile_id == Some(id)).map(|d| (d.id, d.name.clone())).collect();
        ui.horizontal_wrapped(|ui| {
            if users.is_empty() {
                ui.label(dim("Not used by any device type yet."));
            } else {
                ui.label(dim("Used by"));
                for (type_id, type_name) in &users {
                    if ui.link(type_name).clicked() {
                        acts.push(Act::Select(Sel::Type(*type_id)));
                    }
                }
            }
        });
        ui.add_space(12.0);

        card(ui, |ui| {
            let show = &mut self.hosts_ui.show_secrets;
            let p = self.config.profiles.iter_mut().find(|p| p.id == id).unwrap();
            changed |= field(ui, "Name", |ui| text(ui, &mut p.name, "e.g. Access points (v3)"));
            changed |= field(ui, "SNMP version", |ui| {
                let before = p.version;
                ui.horizontal(|ui| {
                    for v in Version::ALL {
                        ui.selectable_value(&mut p.version, v, v.label());
                    }
                });
                before != p.version
            });
            if p.version == Version::V3 {
                changed |= field(ui, "User name", |ui| text(ui, &mut p.username, ""));
                changed |= field(ui, "Authentication", |ui| {
                    let before = p.auth_protocol;
                    egui::ComboBox::from_id_salt("auth")
                        .width(260.0)
                        .selected_text(p.auth_protocol.map(AuthProtocol::label).unwrap_or("None"))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut p.auth_protocol, None, "None");
                            for a in AuthProtocol::ALL {
                                ui.selectable_value(&mut p.auth_protocol, Some(a), a.label());
                            }
                        });
                    before != p.auth_protocol
                });
                if p.auth_protocol.is_some() {
                    changed |= field(ui, "Authentication password", |ui| secret(ui, &mut p.auth_password, *show));
                    if !p.auth_password.is_empty() && p.auth_password.len() < 8 {
                        ui.label(
                            RichText::new("SNMPv3 passwords must be at least 8 characters; most agents reject shorter ones.")
                                .color(theme::YELLOW)
                                .small(),
                        );
                    }
                    changed |= field(ui, "Privacy (encryption)", |ui| {
                        let before = p.priv_protocol;
                        egui::ComboBox::from_id_salt("priv")
                            .width(260.0)
                            .selected_text(p.priv_protocol.map(PrivProtocol::label).unwrap_or("None"))
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut p.priv_protocol, None, "None");
                                for a in PrivProtocol::ALL {
                                    ui.selectable_value(&mut p.priv_protocol, Some(a), a.label());
                                }
                            });
                        before != p.priv_protocol
                    });
                    if p.priv_protocol.is_some() {
                        changed |= field(ui, "Privacy password", |ui| secret(ui, &mut p.priv_password, *show));
                    }
                }
                changed |= field(ui, "Context name (optional)", |ui| text(ui, &mut p.context_name, ""));
            } else {
                changed |= field(ui, "Community", |ui| secret(ui, &mut p.community, *show));
            }
            ui.checkbox(show, "Show secrets");
            // Said where the secrets are typed, not at the foot of the window.
            ui.add(
                egui::Label::new(
                    dim(format!("Credentials are saved unencrypted in {}, readable only by you.", self.paths.config_file.display()))
                        .small(),
                )
                .wrap(),
            );
        });
        ui.add_space(10.0);

        card(ui, |ui| {
            let p = self.config.profiles.iter_mut().find(|p| p.id == id).unwrap();
            section(ui, "Transport");
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label(dim("Port"));
                changed |= ui.add(egui::DragValue::new(&mut p.port).range(1..=65535)).changed();
                ui.add_space(10.0);
                ui.label(dim("Timeout"));
                changed |= ui.add(egui::DragValue::new(&mut p.timeout_ms).range(100..=60000).suffix(" ms").speed(50)).changed();
                ui.add_space(10.0);
                ui.label(dim("Retries"));
                changed |= ui.add(egui::DragValue::new(&mut p.retries).range(0..=10)).changed();
            });
        });
        changed
    }
}
