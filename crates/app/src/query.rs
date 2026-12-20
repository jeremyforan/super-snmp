//! The Query tab: MIB browser and search on the left, the request bar and
//! results in the middle, object details on the right.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, pos2, vec2};
use egui_extras::{Column, TableBuilder};
use super_snmp_core::mib::view::SetType;
use super_snmp_core::mib::{NodeId, NodeKind};
use super_snmp_core::search::MatchedOn;
use super_snmp_core::{Oid, VarBind, export, poll, table};

use crate::catalog_essentials;
use crate::theme::{self, dim, section};
use crate::worker::{Cmd, Op, RunRequest};
use crate::{App, ENTERPRISES, Running, Status, Tab};

const TREE_ROW: f32 = 22.0;
const HIT_ROW: f32 = 40.0;

enum RowAction {
    Select(usize),
    Copy(String),
    Run(Op, Oid),
    Monitor(Oid),
}

impl App {
    pub fn query_tab(&mut self, ui: &mut egui::Ui) {
        // What the pointer was over during the last frame is previewed in this one.
        self.hover_oid = self.hover_next.take();
        if self.browser_open {
            egui::Panel::left("browser")
                .default_size(330.0)
                .size_range(240.0..=560.0)
                .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(10)))
                .show(ui, |ui| self.browser(ui));
        }
        // The details take room from the results, so they appear only with a selection.
        if self.selected.is_some() && !self.details_dismissed {
            egui::Panel::right("details")
                .default_size(310.0)
                .size_range(220.0..=520.0)
                .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(14)))
                .show(ui, |ui| self.details(ui));
        }
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(12))).show(ui, |ui| {
            self.request_bar(ui);
            ui.add_space(6.0);
            egui::Panel::bottom("status")
                .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(2, 6)))
                .show_separator_line(false)
                .show(ui, |ui| self.status_bar(ui));
            egui::CentralPanel::default().frame(egui::Frame::new()).show(ui, |ui| self.results_ui(ui));
        });
        if self.hover_next != self.hover_oid {
            ui.ctx().request_repaint();
        }
    }

    /// Copies an OID to the clipboard and confirms it in the status bar.
    fn copy_oid(&mut self, ctx: &egui::Context, oid: &Oid) {
        let text = oid.to_string();
        ctx.copy_text(text.clone());
        self.copied = Some((text, Instant::now()));
    }

    /// The same, when the user only clicked the object and has not turned
    /// "copy on click" off.
    fn copy_clicked(&mut self, ctx: &egui::Context, oid: &Oid) {
        if self.config.ui.copy_oid_on_click {
            self.copy_oid(ctx, oid);
        }
    }

    /// Shows the tree with `oid` opened, selected and scrolled to the top.
    pub fn jump_to(&mut self, oid: Oid) {
        self.tab = Tab::Query;
        self.browser_open = true;
        self.search.clear();
        self.search_hits = None;
        self.reveal(&oid);
        self.expanded.insert(oid.clone());
        self.tree_scroll_to = Some(oid.clone());
        self.select_object(oid);
    }

    pub fn refresh_search(&mut self) {
        if self.search.trim().is_empty() {
            self.search_hits = None;
        } else {
            self.search_seq += 1;
            self.workers.search(self.search_seq, self.search.clone(), self.index.clone());
        }
    }

    fn select_object(&mut self, oid: Oid) {
        if let Some(id) = self.view.lookup_oid(&oid) {
            let node = self.view.node(id);
            self.oid_input = if node.is_named() { node.name.clone() } else { oid.to_string() };
            self.set_type = self.view.set_type_for(&oid);
        }
        self.selected = Some(oid);
        self.selected_row = None;
        self.details_dismissed = false;
    }

    /// Expands every ancestor so the object is visible in the tree.
    fn reveal(&mut self, oid: &Oid) {
        for len in 1..oid.len() {
            self.expanded.insert(Oid(oid.arcs()[..len].to_vec()));
        }
        self.tree_dirty = true;
    }

    fn default_op(kind: NodeKind) -> Op {
        match kind {
            NodeKind::Scalar => Op::Get,
            NodeKind::Table | NodeKind::Row | NodeKind::Column => Op::Table,
            _ => Op::Walk,
        }
    }

    fn browser(&mut self, ui: &mut egui::Ui) {
        let hint = format!("Search names, OIDs, descriptions   {}", theme::shortcut("K"));
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.search).hint_text(hint).desired_width(f32::INFINITY).margin(egui::Margin::symmetric(8, 6)),
        );
        if std::mem::take(&mut self.focus_search) {
            edit.request_focus();
        }
        if edit.changed() {
            self.refresh_search();
        }
        ui.add_space(2.0);
        let mut jump: Option<&str> = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 4.0;
            ui.label(dim("Go to").small());
            let key = theme::shortcut("E");
            if ui.small_button("enterprises").on_hover_text(format!("Vendor MIBs, {ENTERPRISES}   {key}")).clicked() {
                jump = Some(ENTERPRISES);
            }
            if ui.small_button("mib-2").on_hover_text("Standard MIBs, 1.3.6.1.2.1").clicked() {
                jump = Some("1.3.6.1.2.1");
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.menu_button(dim("View").small(), |ui| {
                    let prefs = &mut self.config.ui;
                    let mut changed = ui.checkbox(&mut prefs.copy_oid_on_click, "Copy an object's OID when it is clicked").changed();
                    if ui.checkbox(&mut prefs.show_all_roots, "Show the ccitt (0) and joint-iso-ccitt (2) branches").changed() {
                        changed = true;
                        self.tree_dirty = true;
                    }
                    self.config_dirty |= changed;
                    ui.separator();
                    ui.label(dim("What the dots mean").small());
                    for (kind, meaning) in [
                        (NodeKind::Scalar, "A single value"),
                        (NodeKind::Table, "A table"),
                        (NodeKind::Column, "A table row or column"),
                        (NodeKind::Notification, "A trap or inform"),
                        (NodeKind::Node, "A branch that groups objects"),
                    ] {
                        ui.horizontal(|ui| {
                            let (rect, _) = ui.allocate_exact_size(vec2(12.0, 12.0), Sense::hover());
                            ui.painter().circle_filled(rect.center(), 3.5, theme::kind_color(kind));
                            ui.label(meaning);
                        });
                    }
                })
                .response
                .on_hover_text("Tree settings and what the coloured dots mean");
            });
        });
        if let Some(oid) = jump {
            self.jump_to(oid.parse().unwrap());
        }
        ui.add_space(4.0);
        if self.view_pending() && self.view.is_empty() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(dim("Loading MIBs…"));
            });
            return;
        }
        if self.search.trim().is_empty() {
            self.tree(ui);
        } else {
            self.search_results(ui);
        }
    }

    fn rebuild_tree(&mut self) {
        self.tree_rows.clear();
        let view = &self.view;
        // Everything SNMP uses is under iso (1); the other two roots are noise unless asked for.
        let all_roots = self.config.ui.show_all_roots;
        let mut stack: Vec<(NodeId, u16)> = view
            .node(view.root())
            .children
            .iter()
            .rev()
            .filter(|c| all_roots || view.node(**c).oid.arcs() == [1])
            .map(|c| (*c, 0))
            .collect();
        while let Some((id, depth)) = stack.pop() {
            self.tree_rows.push((id, depth));
            let node = view.node(id);
            if !node.children.is_empty() && self.expanded.contains(&node.oid) {
                stack.extend(node.children.iter().rev().map(|c| (*c, depth + 1)));
            }
        }
        self.tree_dirty = false;
    }

    fn tree(&mut self, ui: &mut egui::Ui) {
        if self.tree_dirty {
            self.rebuild_tree();
        }
        let view = self.view.clone();
        let mut toggle: Option<Oid> = None;
        let mut select: Option<Oid> = None;
        let mut run: Option<(Op, Oid)> = None;
        ui.spacing_mut().item_spacing.y = 0.0;
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]);
        if let Some(target) = self.tree_scroll_to.take()
            && let Some(row) = self.tree_rows.iter().position(|(id, _)| view.node(*id).oid == target)
        {
            area = area.vertical_scroll_offset(row as f32 * TREE_ROW);
        }
        area.show_rows(ui, TREE_ROW, self.tree_rows.len(), |ui, range| {
            for i in range {
                let (id, depth) = self.tree_rows[i];
                let node = view.node(id);
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), TREE_ROW), Sense::click());
                let indent = rect.left() + 4.0 + depth as f32 * 14.0;
                let is_selected = self.selected.as_ref() == Some(&node.oid);
                let painter = ui.painter_at(rect);
                if is_selected {
                    painter.rect_filled(rect, 5, theme::ACCENT_DARK);
                } else if resp.hovered() {
                    painter.rect_filled(rect, 5, theme::RAISED);
                }
                let has_children = !node.children.is_empty();
                if has_children {
                    let open = self.expanded.contains(&node.oid);
                    let c = pos2(indent + 6.0, rect.center().y);
                    let pts = if open {
                        vec![pos2(c.x - 4.0, c.y - 2.5), pos2(c.x + 4.0, c.y - 2.5), pos2(c.x, c.y + 3.5)]
                    } else {
                        vec![pos2(c.x - 2.5, c.y - 4.0), pos2(c.x + 3.5, c.y), pos2(c.x - 2.5, c.y + 4.0)]
                    };
                    painter.add(egui::Shape::convex_polygon(pts, theme::DIM, egui::Stroke::NONE));
                }
                painter.circle_filled(pos2(indent + 22.0, rect.center().y), 3.5, theme::kind_color(node.kind));
                let color = match node.kind {
                    NodeKind::Implicit | NodeKind::Conformance => theme::DIM,
                    _ => theme::TEXT,
                };
                let text_rect = painter.text(
                    pos2(indent + 32.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    node.label(),
                    FontId::proportional(13.0),
                    color,
                );
                if node.is_named() {
                    let arc = node.oid.arcs().last().copied().unwrap_or(0);
                    painter.text(
                        pos2(text_rect.right() + 6.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        arc,
                        FontId::monospace(10.5),
                        theme::BORDER.gamma_multiply(1.8),
                    );
                }
                if resp.double_clicked() {
                    if has_children && node.kind != NodeKind::Table {
                        toggle = Some(node.oid.clone());
                    } else {
                        run = Some((Self::default_op(node.kind), node.oid.clone()));
                    }
                } else if resp.clicked() {
                    let on_arrow = resp.interact_pointer_pos().is_some_and(|p| p.x < indent + 15.0);
                    if has_children && on_arrow {
                        toggle = Some(node.oid.clone());
                    } else {
                        select = Some(node.oid.clone());
                    }
                }
            }
        });
        if let Some(oid) = toggle {
            if !self.expanded.remove(&oid) {
                self.expanded.insert(oid);
            }
            self.tree_dirty = true;
        }
        if let Some(oid) = select {
            self.copy_clicked(ui.ctx(), &oid);
            self.select_object(oid);
        }
        if let Some((op, oid)) = run {
            self.select_object(oid);
            self.op = op;
            self.run();
        }
    }

    fn search_results(&mut self, ui: &mut egui::Ui) {
        let Some(hits) = &self.search_hits else {
            ui.label(dim("Searching…"));
            return;
        };
        if hits.is_empty() {
            ui.add_space(8.0);
            ui.label(dim("Nothing matches in the loaded MIBs."));
            ui.add_space(4.0);
            if ui.button("Search the MIB catalog instead").clicked() {
                self.catalog_query = self.search.clone();
                self.run_catalog_search();
                self.tab = Tab::Library;
            }
            return;
        }
        let view = self.view.clone();
        let mut select: Option<Oid> = None;
        let mut run: Option<(Op, Oid)> = None;
        ui.label(dim(format!("{}{} matches, best first", hits.len(), if hits.len() >= 500 { "+" } else { "" })).small());
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, HIT_ROW, hits.len(), |ui, range| {
            for hit in &hits[range] {
                let node = view.node(hit.node);
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), HIT_ROW), Sense::click());
                let painter = ui.painter_at(rect);
                if self.selected.as_ref() == Some(&node.oid) {
                    painter.rect_filled(rect, 6, theme::ACCENT_DARK);
                } else if resp.hovered() {
                    painter.rect_filled(rect, 6, theme::RAISED);
                }
                let (x, top) = (rect.left() + 8.0, rect.top());
                painter.circle_filled(pos2(x + 4.0, top + 13.0), 3.5, theme::kind_color(node.kind));
                let name =
                    painter.text(pos2(x + 14.0, top + 13.0), Align2::LEFT_CENTER, &node.name, FontId::proportional(13.5), theme::TEXT);
                painter.text(
                    pos2(name.right() + 8.0, top + 13.0),
                    Align2::LEFT_CENTER,
                    &node.module,
                    FontId::proportional(11.0),
                    theme::DIM,
                );
                let second = match hit.matched {
                    MatchedOn::Description => {
                        let d = &node.description;
                        let lower = d.to_lowercase();
                        let term = self.search.split_whitespace().map(str::to_lowercase).find(|t| lower.contains(t.as_str()));
                        let at = term.and_then(|t| lower.find(&t)).unwrap_or(0);
                        let start = (0..=at.saturating_sub(24)).rev().find(|i| d.is_char_boundary(*i)).unwrap_or(0);
                        format!("{}{}", if start > 0 { "…" } else { "" }, d[start..].chars().take(70).collect::<String>())
                    }
                    _ => node.oid.to_string(),
                };
                let font = if hit.matched == MatchedOn::Description { FontId::proportional(11.0) } else { FontId::monospace(10.5) };
                painter.text(pos2(x + 14.0, top + 29.0), Align2::LEFT_CENTER, second, font, theme::DIM);
                if resp.double_clicked() {
                    run = Some((Self::default_op(node.kind), node.oid.clone()));
                } else if resp.clicked() {
                    select = Some(node.oid.clone());
                }
            }
        });
        if let Some(oid) = select {
            self.copy_clicked(ui.ctx(), &oid);
            self.reveal(&oid);
            self.select_object(oid);
        }
        if let Some((op, oid)) = run {
            self.reveal(&oid);
            self.select_object(oid);
            self.op = op;
            self.run();
        }
    }

    fn request_bar(&mut self, ui: &mut egui::Ui) {
        let mut go = false;
        // The six operations sit in the row when there is room for them, and fold into a list when not.
        let width = ui.available_width();
        let (wide, roomy) = (width >= 1000.0, width >= 1180.0);
        ui.horizontal(|ui| {
            let tip = format!("{} the MIB tree and search   {}", if self.browser_open { "Hide" } else { "Show" }, theme::shortcut("B"));
            if theme::sidebar_button(ui, self.browser_open).on_hover_text(tip).clicked() {
                self.browser_open = !self.browser_open;
            }
            let current = self.host.and_then(|h| self.config.host(h)).map(|h| h.label().to_string());
            egui::ComboBox::from_id_salt("host")
                .width(if wide { 180.0 } else { 150.0 })
                .selected_text(current.unwrap_or_else(|| "Select a host".into()))
                .show_ui(ui, |ui| {
                    if self.config.hosts.is_empty() {
                        ui.label(dim("No hosts yet"));
                    }
                    for h in &self.config.hosts {
                        let kind =
                            h.device_type_id.and_then(|d| self.config.device_type(d)).map(|d| d.name.as_str()).unwrap_or("no device type");
                        let text = format!("{}   ·   {kind}", h.label());
                        ui.selectable_value(&mut self.host, Some(h.id), text);
                    }
                    ui.separator();
                    if ui.button("Manage hosts…").clicked() {
                        self.tab = Tab::Hosts;
                    }
                });
            if let Some(host) = self.host.filter(|h| self.config.host(*h).is_some()) {
                if ui.button("Ping").on_hover_text("Check that this host answers an ICMP ping and an SNMP request").clicked() {
                    self.ping_host(host);
                }
                if let Some((color, summary, detail)) = self.ping_summary(host) {
                    if detail.is_empty() {
                        ui.spinner();
                    } else if roomy {
                        ui.label(RichText::new("●").color(color).small());
                        ui.label(dim(summary).small()).on_hover_text(detail);
                    } else {
                        ui.label(RichText::new("●").color(color).small()).on_hover_text(format!("{summary}\n{detail}"));
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if self.running.is_some() {
                    if ui.add_sized([72.0, 30.0], egui::Button::new("Stop")).clicked()
                        && let Some(r) = &self.running
                    {
                        r.cancel.store(true, Ordering::Relaxed);
                    }
                } else if ui
                    .add_sized([72.0, 30.0], theme::primary_button("Run"))
                    .on_hover_text(format!("Send the request   Enter or {}", theme::shortcut("R")))
                    .clicked()
                {
                    go = true;
                }
                if wide {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    for op in Op::ALL.into_iter().rev() {
                        let on = self.op == op;
                        let text = RichText::new(op.label()).color(if on { egui::Color32::WHITE } else { theme::DIM });
                        if ui.add(egui::Button::new(text).fill(if on { theme::ACCENT_DARK } else { theme::PANEL })).clicked() {
                            self.op = op;
                        }
                    }
                    ui.spacing_mut().item_spacing.x = 8.0;
                } else {
                    egui::ComboBox::from_id_salt("op").width(84.0).selected_text(self.op.label()).show_ui(ui, |ui| {
                        for op in Op::ALL {
                            ui.selectable_value(&mut self.op, op, op.label());
                        }
                    });
                }
                let edit = ui.add_sized(
                    [ui.available_width(), 30.0],
                    egui::TextEdit::singleline(&mut self.oid_input)
                        .hint_text(if ui.available_width() > 330.0 {
                            "Object name or OID, e.g. sysDescr.0 or 1.3.6.1.2.1.1"
                        } else {
                            "Object name or OID"
                        })
                        .font(egui::TextStyle::Monospace)
                        .background_color(theme::PANEL)
                        .margin(egui::Margin::symmetric(8, 7)),
                );
                if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    go = true;
                }
            });
        });
        // A second row only for the operations that need something more.
        match self.op {
            Op::GetBulk => {
                ui.horizontal(|ui| {
                    ui.label(dim("Rows per request"));
                    ui.add(egui::DragValue::new(&mut self.max_repetitions).range(1..=200))
                        .on_hover_text("Max repetitions: how many rows one GETBULK asks for. Walk and Table use the value from Options.");
                });
            }
            Op::Set => {
                ui.horizontal(|ui| {
                    ui.label(dim("Set to"));
                    egui::ComboBox::from_id_salt("set_type").selected_text(self.set_type.label()).show_ui(ui, |ui| {
                        for t in SetType::ALL {
                            ui.selectable_value(&mut self.set_type, t, t.label());
                        }
                    });
                    let edit = ui.add(
                        egui::TextEdit::singleline(&mut self.set_value)
                            .hint_text("New value")
                            .background_color(theme::PANEL)
                            .desired_width(f32::INFINITY),
                    );
                    if edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        go = true;
                    }
                });
            }
            _ => {}
        }
        if go && self.running.is_none() {
            self.run();
        }
    }

    pub fn run(&mut self) {
        if self.running.is_some() {
            return;
        }
        let prepared = (|| -> Result<RunRequest, String> {
            let host =
                self.host.filter(|h| self.config.host(*h).is_some()).ok_or("Select a host first (or add one under Hosts & Profiles).")?;
            let target = self.config.target(host)?;
            let mut oid = self.view.parse_oid(&self.oid_input)?;
            let node = self.view.lookup_oid(&oid).map(|id| self.view.node(id));
            // A scalar's value lives at instance .0; add it rather than fail.
            if matches!(self.op, Op::Get | Op::Set) && node.is_some_and(|n| n.kind == NodeKind::Scalar) {
                oid = oid.child(0);
            }
            if self.op == Op::Table {
                oid = table::table_oid_for(&self.view, &oid).unwrap_or(oid);
            }
            let set_value = match self.op {
                Op::Set => Some(self.view.parse_value(&oid, self.set_type, &self.set_value)?),
                _ => None,
            };
            Ok(RunRequest {
                run: self.next_run,
                target,
                op: self.op,
                oid,
                set_value,
                max_repetitions: self.max_repetitions,
                cancel: Arc::new(AtomicBool::new(false)),
            })
        })();
        match prepared {
            Ok(req) => {
                self.next_run += 1;
                self.results.clear();
                self.table = None;
                self.selected_row = None;
                self.status = Status::Idle;
                self.running = Some(Running {
                    run: req.run,
                    op: req.op,
                    cancel: req.cancel.clone(),
                    started: Instant::now(),
                    table_oid: (req.op == Op::Table).then(|| req.oid.clone()),
                    hit_limit: false,
                });
                self.workers.run(req);
            }
            Err(e) => self.status = Status::Error(e),
        }
    }

    pub fn build_table(&mut self, table_oid: Oid) {
        let vbs: Vec<VarBind> = self.results.iter().map(|r| r.vb.clone()).collect();
        let data = table::build(&self.view, &table_oid, &vbs);
        let cells = data
            .rows
            .iter()
            .map(|r| {
                r.cells
                    .iter()
                    .map(|c| c.as_ref().map(|vb| self.view.format_value(&vb.oid, &vb.value).replace('\n', " ")).unwrap_or_default())
                    .collect()
            })
            .collect();
        self.table = (!data.rows.is_empty()).then_some((data, cells));
    }

    fn status_bar(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            if let Some(r) = &self.running {
                ui.spinner();
                ui.label(dim(format!(
                    "{} running… {} results, {:.1} s",
                    r.op.label(),
                    self.results.len(),
                    r.started.elapsed().as_secs_f32()
                )));
            } else {
                match &self.status {
                    Status::Idle => {}
                    Status::Ok(s) => {
                        ui.label(RichText::new("●").color(theme::GREEN).small());
                        ui.label(dim(s));
                    }
                    Status::Error(e) => {
                        ui.label(RichText::new("●").color(theme::RED).small());
                        ui.label(RichText::new(e).color(theme::RED));
                    }
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if let Some((text, at)) = &self.copied {
                    if at.elapsed().as_secs_f32() < 2.5 {
                        ui.label(RichText::new(format!("Copied {text}")).color(theme::GREEN).small());
                        ui.ctx().request_repaint_after(std::time::Duration::from_millis(300));
                    } else {
                        self.copied = None;
                    }
                }
                if !self.results.is_empty() && self.running.is_none() {
                    if ui.small_button("Export CSV…").on_hover_text("Save the results as a CSV file for a spreadsheet").clicked() {
                        let name =
                            format!("{}.csv", self.oid_input.trim().replace(|c: char| !c.is_alphanumeric() && c != '-' && c != '.', "_"));
                        self.workers.save_text(if name.len() > 4 { name } else { "results.csv".into() }, self.results_csv());
                    }
                    if ui
                        .small_button("Copy all")
                        .on_hover_text("Copy the results as tab-separated text, ready to paste into a spreadsheet")
                        .clicked()
                    {
                        let (headers, rows) = self.results_grid();
                        let mut text = headers.join("\t") + "\n";
                        for row in rows {
                            text.push_str(&row.iter().map(|c| c.replace(['\t', '\n'], " ")).collect::<Vec<_>>().join("\t"));
                            text.push('\n');
                        }
                        ui.ctx().copy_text(text);
                    }
                }
            });
        });
    }

    /// The results as headers and rows of text: the table when one is shown,
    /// otherwise one row per result.
    fn results_grid(&self) -> (Vec<String>, Vec<Vec<String>>) {
        match &self.table {
            Some((data, cells)) => {
                let mut headers = vec!["Index".to_string()];
                headers.extend(data.columns.iter().map(|c| c.name.clone()));
                let rows = data
                    .rows
                    .iter()
                    .zip(cells)
                    .map(|(row, cells)| {
                        let mut out = vec![row.index.clone()];
                        out.extend(cells.iter().cloned());
                        out
                    })
                    .collect();
                (headers, rows)
            }
            None => (
                ["Object", "OID", "Type", "Value"].map(String::from).to_vec(),
                self.results
                    .iter()
                    .map(|r| vec![r.name.clone(), r.vb.oid.to_string(), r.vb.value.type_name().to_string(), r.value.clone()])
                    .collect(),
            ),
        }
    }

    pub fn results_csv(&self) -> String {
        let (headers, rows) = self.results_grid();
        export::csv(&headers.iter().map(String::as_str).collect::<Vec<_>>(), rows)
    }

    fn empty_state(&mut self, ui: &mut egui::Ui) {
        ui.vertical_centered(|ui| {
            ui.add_space((ui.available_height() * 0.28).max(20.0));
            if self.config.hosts.is_empty() {
                ui.label(RichText::new("Add a host to get started").size(18.0).strong());
                ui.add_space(4.0);
                ui.label(dim("A host needs an address, and a device type that says how to connect."));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 346.0).max(0.0) / 2.0);
                    if ui.add(theme::primary_button("Set up a host")).clicked() {
                        self.tab = Tab::Hosts;
                    }
                    if ui.button("Find devices on my network").on_hover_text("Scan for devices that answer SNMP and add them").clicked() {
                        self.tab = Tab::Hosts;
                        self.hosts_ui.sel = Some(crate::hosts::Sel::Discover);
                    }
                });
            } else if self.library_loaded && self.installed.is_empty() {
                ui.label(RichText::new("No MIBs installed yet").size(18.0).strong());
                ui.add_space(4.0);
                ui.label(dim("Queries work with numeric OIDs, but MIBs give you names, descriptions and tables."));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 330.0).max(0.0) / 2.0);
                    if ui.add_enabled(self.installing.is_none(), theme::primary_button("Install the essential MIBs")).clicked() {
                        self.workers.send(Cmd::Install(catalog_essentials()));
                        self.installing = Some("essentials".into());
                    }
                    if ui.button("Browse the catalog").clicked() {
                        self.tab = Tab::Library;
                    }
                });
            } else {
                ui.label(RichText::new("Ready").size(18.0).strong());
                ui.add_space(4.0);
                ui.label(dim("Pick an object in the tree or type an OID, choose an operation, and press Enter."));
                ui.label(dim("Double-click an object to run its natural operation: Get for scalars, Table for tables."));
            }
        });
    }

    fn results_ui(&mut self, ui: &mut egui::Ui) {
        if self.results.is_empty() {
            if self.running.is_none() {
                self.empty_state(ui);
            }
            return;
        }
        if self.table.is_some() {
            self.table_grid(ui);
            return;
        }
        let mut action: Option<RowAction> = None;
        let (results, selected, hovered) = (&self.results, self.selected_row, self.hover_row);
        let mut hover_now: Option<usize> = None;
        let header = |ui: &mut egui::Ui, text: &str| {
            section(ui, text);
        };
        // Names take what they need and no more, so the values get the rest.
        let longest = results.iter().take(400).map(|r| r.name.len()).max().unwrap_or(0);
        let name_width = (longest as f32 * 7.4 + 20.0).clamp(120.0, 340.0);
        // Column widths are remembered per id; a new width for the list starts them afresh, or the
        // value column would keep its size when the details panel opens and push Type out of view.
        let salt = ("results", self.next_run, ui.available_width().round() as i32);
        TableBuilder::new(ui)
            .id_salt(salt)
            .striped(true)
            .resizable(true)
            .sense(Sense::click())
            .cell_layout(Layout::left_to_right(Align::Center))
            .column(Column::initial(name_width).at_least(90.0).clip(true))
            .column(Column::remainder().at_least(140.0).clip(true))
            .column(Column::initial(92.0).at_least(60.0).clip(true))
            .header(24.0, |mut h| {
                h.col(|ui| header(ui, "Object"));
                h.col(|ui| header(ui, "Value"));
                h.col(|ui| header(ui, "Type"));
            })
            .body(|body| {
                body.rows(23.0, results.len(), |mut row| {
                    let i = row.index();
                    let r = &results[i];
                    row.set_selected(selected == Some(i));
                    row.col(|ui| {
                        ui.add(egui::Label::new(RichText::new(&r.name).color(theme::TEXT)).truncate().selectable(false));
                    });
                    row.col(|ui| {
                        let color = if r.vb.value.is_exception() { theme::YELLOW } else { theme::TEXT };
                        let shown = if r.value.contains('\n') { r.value.replace('\n', " ") } else { r.value.clone() };
                        ui.add(egui::Label::new(RichText::new(shown).monospace().color(color)).truncate().selectable(false));
                    });
                    row.col(|ui| {
                        // The row under the pointer offers the action that is otherwise a right-click away.
                        if hovered == Some(i) && poll::numeric(&r.vb.value).is_some() {
                            if ui.small_button("Monitor").on_hover_text("Poll this value and graph it on the Monitor tab").clicked() {
                                action = Some(RowAction::Monitor(r.vb.oid.clone()));
                            }
                        } else {
                            ui.add(egui::Label::new(dim(r.vb.value.type_name())).truncate().selectable(false));
                        }
                    });
                    let resp = row.response();
                    if resp.contains_pointer() {
                        hover_now = Some(i);
                    }
                    if resp.clicked() {
                        action = Some(RowAction::Select(i));
                    }
                    resp.context_menu(|ui| {
                        if ui.button("Copy value").clicked() {
                            action = Some(RowAction::Copy(r.value.clone()));
                            ui.close();
                        }
                        if ui.button("Copy OID").clicked() {
                            action = Some(RowAction::Copy(r.vb.oid.to_string()));
                            ui.close();
                        }
                        if ui.button("Copy name = value").clicked() {
                            action = Some(RowAction::Copy(format!("{} = {}", r.name, r.value)));
                            ui.close();
                        }
                        if ui.button("Copy row").on_hover_text("Name, OID, type and value, tab-separated").clicked() {
                            let value = r.value.replace(['\t', '\n'], " ");
                            action = Some(RowAction::Copy(format!("{}\t{}\t{}\t{value}", r.name, r.vb.oid, r.vb.value.type_name())));
                            ui.close();
                        }
                        ui.separator();
                        if ui.button("Monitor this value").on_hover_text("Poll it and graph it on the Monitor tab").clicked() {
                            action = Some(RowAction::Monitor(r.vb.oid.clone()));
                            ui.close();
                        }
                        if ui.button("Get this instance").clicked() {
                            action = Some(RowAction::Run(Op::Get, r.vb.oid.clone()));
                            ui.close();
                        }
                        if ui.button("Set this instance…").clicked() {
                            action = Some(RowAction::Run(Op::Set, r.vb.oid.clone()));
                            ui.close();
                        }
                    });
                });
            });
        if hover_now != self.hover_row {
            self.hover_row = hover_now;
            ui.ctx().request_repaint();
        }
        match action {
            Some(RowAction::Select(i)) => {
                let oid = self.results[i].vb.oid.clone();
                self.copy_clicked(ui.ctx(), &oid);
                self.selected_row = Some(i);
                self.selected = Some(oid);
                self.details_dismissed = false;
            }
            Some(RowAction::Copy(text)) => ui.ctx().copy_text(text),
            Some(RowAction::Monitor(oid)) => self.add_watch(oid),
            Some(RowAction::Run(op, oid)) => {
                self.oid_input = self.view.format_oid(&oid);
                self.set_type = self.view.set_type_for(&oid);
                self.op = op;
                if op == Op::Set {
                    // Let the user type the value before anything is sent.
                    self.set_value.clear();
                    self.selected = Some(oid);
                    self.details_dismissed = false;
                } else {
                    self.run();
                }
            }
            None => {}
        }
    }

    fn table_grid(&mut self, ui: &mut egui::Ui) {
        let Some((data, cells)) = &self.table else { return };
        let view = self.view.clone();
        let previewed = self.hover_oid.clone();
        let mut copy = None;
        let mut monitor: Option<Oid> = None;
        let mut hover: Option<Oid> = None;
        let mut select: Option<(Oid, bool)> = None;
        // Each column starts as wide as its content, so more of them fit on screen.
        let fit = |chars: usize| (chars as f32 * 7.7 + 18.0).clamp(46.0, 260.0);
        let sample = data.rows.len().min(300);
        let index_width = fit(data.rows[..sample].iter().map(|r| r.index.len()).max().unwrap_or(0).max(5));
        let widths: Vec<f32> = data
            .columns
            .iter()
            .enumerate()
            .map(|(j, c)| fit(cells[..sample].iter().map(|row| row.get(j).map_or(0, String::len)).max().unwrap_or(0).max(c.name.len())))
            .collect();
        egui::ScrollArea::horizontal().auto_shrink([false, false]).show(ui, |ui| {
            let mut builder = TableBuilder::new(ui)
                .id_salt(("table", self.next_run))
                .striped(true)
                .resizable(true)
                .cell_layout(Layout::left_to_right(Align::Center))
                .column(Column::initial(index_width).at_least(40.0).clip(true));
            for w in &widths {
                builder = builder.column(Column::initial(*w).at_least(40.0).clip(true));
            }
            builder
                .header(24.0, |mut h| {
                    h.col(|ui| section(ui, "Index"));
                    for c in &data.columns {
                        h.col(|ui| {
                            let color = if previewed.as_ref() == Some(&c.oid) { theme::ACCENT } else { theme::DIM };
                            let resp = ui.add(
                                egui::Label::new(RichText::new(&c.name).color(color).strong().size(11.5))
                                    .truncate()
                                    .selectable(false)
                                    .sense(Sense::click()),
                            );
                            if resp.hovered() {
                                hover = Some(c.oid.clone());
                            }
                            if resp.clicked() {
                                select = Some((c.oid.clone(), true));
                            }
                            resp.on_hover_ui(|ui| {
                                ui.set_max_width(380.0);
                                ui.label(RichText::new(&c.name).strong());
                                ui.label(dim(c.oid.to_string()).monospace().small());
                                let node = view.lookup_oid(&c.oid).map(|id| view.node(id));
                                match node.filter(|n| !n.description.is_empty()) {
                                    Some(n) => {
                                        let d = &n.description;
                                        let short: String = d.chars().take(480).collect();
                                        ui.add_space(4.0);
                                        ui.label(if short.len() < d.len() { format!("{short}…") } else { short });
                                    }
                                    None => {
                                        ui.label(dim("No loaded MIB describes this column."));
                                    }
                                }
                            });
                        });
                    }
                })
                .body(|body| {
                    body.rows(23.0, data.rows.len(), |mut row| {
                        let i = row.index();
                        row.col(|ui| {
                            ui.add(egui::Label::new(RichText::new(&data.rows[i].index).monospace().color(theme::ACCENT)).truncate());
                        });
                        for (j, cell) in cells[i].iter().enumerate() {
                            row.col(|ui| {
                                let resp = ui.add(
                                    egui::Label::new(RichText::new(cell).monospace()).truncate().selectable(false).sense(Sense::click()),
                                );
                                if resp.clicked()
                                    && let Some(vb) = data.rows[i].cells.get(j).and_then(|c| c.as_ref())
                                {
                                    select = Some((vb.oid.clone(), false));
                                }
                                resp.context_menu(|ui| {
                                    if ui.button("Copy value").clicked() {
                                        copy = Some(cell.clone());
                                        ui.close();
                                    }
                                    if ui.button("Copy row").on_hover_text("The whole row, tab-separated").clicked() {
                                        copy = Some(format!("{}\t{}", data.rows[i].index, cells[i].join("\t")));
                                        ui.close();
                                    }
                                    if let Some(vb) = data.rows[i].cells.get(j).and_then(|c| c.as_ref()) {
                                        ui.separator();
                                        if ui
                                            .button("Monitor this value")
                                            .on_hover_text("Poll it and graph it on the Monitor tab")
                                            .clicked()
                                        {
                                            monitor = Some(vb.oid.clone());
                                            ui.close();
                                        }
                                    }
                                });
                            });
                        }
                    });
                });
        });
        if let Some(text) = copy {
            ui.ctx().copy_text(text);
        }
        self.hover_next = hover;
        if let Some(oid) = monitor {
            self.add_watch(oid);
        }
        if let Some((oid, is_header)) = select {
            // A header is an object, so it follows the copy-on-click setting; a cell is a value.
            if is_header {
                self.copy_clicked(ui.ctx(), &oid);
            }
            self.selected_row = None;
            self.selected = Some(oid);
            self.details_dismissed = false;
        }
    }

    fn details(&mut self, ui: &mut egui::Ui) {
        let Some(oid) = self.hover_oid.clone().or_else(|| self.selected.clone()) else {
            ui.add_space(6.0);
            section(ui, "Details");
            ui.add_space(4.0);
            ui.label(dim("Select an object or a result to see its definition."));
            return;
        };
        let view = self.view.clone();
        let Some((id, suffix)) = view.closest(&oid) else {
            ui.horizontal(|ui| {
                section(ui, "OID");
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if theme::close_button(ui).on_hover_text("Hide the details").clicked() {
                        self.details_dismissed = true;
                    }
                });
            });
            ui.label(RichText::new(oid.to_string()).monospace());
            ui.add_space(6.0);
            ui.label(dim("No loaded MIB describes this OID."));
            if ui.button("Search the catalog for a MIB").clicked() {
                self.catalog_query = oid.to_string();
                self.run_catalog_search();
                self.tab = Tab::Library;
            }
            return;
        };
        let node = view.node(id);
        let mut run: Option<Op> = None;
        let mut monitor = false;
        let mut copy_shown = false;
        let mut close = false;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    close = theme::close_button(ui).on_hover_text("Hide the details").clicked();
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        ui.add(egui::Label::new(RichText::new(&node.name).size(18.0).strong()).truncate()).on_hover_text(&node.name);
                    });
                });
            });
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 6.0;
                let chip = |ui: &mut egui::Ui, text: &str, color: egui::Color32| {
                    egui::Frame::new().fill(theme::RAISED).corner_radius(10).inner_margin(egui::Margin::symmetric(8, 2)).show(ui, |ui| {
                        ui.label(RichText::new(text).color(color).size(11.0));
                    });
                };
                if !node.kind.label().is_empty() {
                    chip(ui, node.kind.label(), theme::kind_color(node.kind));
                }
                if !node.access.is_empty() {
                    chip(ui, &node.access, theme::TEXT);
                }
                if !node.status.is_empty() && node.status != "current" && node.status != "mandatory" {
                    chip(ui, &node.status, theme::YELLOW);
                }
            });
            ui.add_space(8.0);

            if let Some(row) = self.selected_row.and_then(|i| self.results.get(i)).filter(|r| r.vb.oid == oid) {
                section(ui, "Value");
                ui.add(egui::Label::new(RichText::new(&row.value).monospace().color(theme::GREEN)).wrap());
                ui.label(
                    dim(format!(
                        "{} · instance {}",
                        row.vb.value.type_name(),
                        if suffix.is_empty() { "-".into() } else { Oid(suffix.to_vec()).to_string() }
                    ))
                    .small(),
                );
                ui.add_space(8.0);
            }

            section(ui, "OID");
            let full = oid.to_string();
            if ui
                .add(egui::Label::new(RichText::new(&full).monospace()).wrap().sense(Sense::click()))
                .on_hover_text("Click to copy")
                .clicked()
            {
                copy_shown = true;
            }
            ui.label(dim(format!("{}::{}", node.module, view.format_oid(&oid))).small());
            ui.add_space(8.0);

            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                for op in [Op::Get, Op::Walk, Op::Table] {
                    let fits = match op {
                        Op::Table => matches!(node.kind, NodeKind::Table | NodeKind::Row | NodeKind::Column),
                        Op::Get => matches!(node.kind, NodeKind::Scalar | NodeKind::Column) || !suffix.is_empty(),
                        _ => true,
                    };
                    if fits && ui.small_button(op.label()).clicked() {
                        run = Some(op);
                    }
                }
                // Only a single value can be graphed: a scalar, or one instance of a column.
                if (node.kind == NodeKind::Scalar || !suffix.is_empty())
                    && ui.small_button("Monitor").on_hover_text("Poll this value and graph it on the Monitor tab").clicked()
                {
                    monitor = true;
                }
            });
            ui.add_space(8.0);

            if let Some(s) = &node.syntax {
                section(ui, "Syntax");
                ui.label(RichText::new(&s.declared).monospace());
                if s.base != s.declared && !s.declared.starts_with(&s.base) {
                    ui.label(dim(format!("base type {}", s.base)).small());
                }
                if !node.units.is_empty() {
                    ui.label(dim(format!("units: {}", node.units)).small());
                }
                if !s.enums.is_empty() {
                    ui.add_space(4.0);
                    egui::Grid::new("enums").num_columns(2).spacing([10.0, 2.0]).show(ui, |ui| {
                        for (label, n) in s.enums.iter().take(64) {
                            ui.label(RichText::new(n.to_string()).monospace().color(theme::ACCENT));
                            ui.label(label);
                            ui.end_row();
                        }
                    });
                    if s.enums.len() > 64 {
                        ui.label(dim(format!("…and {} more", s.enums.len() - 64)).small());
                    }
                }
                ui.add_space(8.0);
            }
            if !node.index.is_empty() || node.augments.is_some() {
                section(ui, if node.augments.is_some() { "Augments" } else { "Index" });
                ui.label(node.augments.clone().unwrap_or_else(|| node.index.join(", ")));
                ui.add_space(8.0);
            }
            if !node.objects.is_empty() {
                section(ui, "Objects");
                ui.label(node.objects.join(", "));
                ui.add_space(8.0);
            }
            if !node.description.is_empty() {
                section(ui, "Description");
                ui.add(egui::Label::new(&node.description).wrap());
            }
        });
        if close {
            self.details_dismissed = true;
        }
        if copy_shown {
            self.copy_oid(ui.ctx(), &oid);
        }
        if monitor {
            let scalar = suffix.is_empty();
            self.add_watch(if scalar { oid.child(0) } else { oid.clone() });
        }
        if let Some(op) = run {
            self.oid_input = view.format_oid(&oid);
            self.op = op;
            self.run();
        }
    }
}
