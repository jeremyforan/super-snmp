//! The MIB Library tab: search the online catalog and install with one
//! click on the left, manage what is installed on the right.

use std::collections::HashSet;

use eframe::egui::{self, Align, Align2, FontId, Layout, RichText, Sense, pos2, vec2};
use super_snmp_core::catalog::{Catalog, ESSENTIALS, mib_name, mib_vendor};

use crate::theme::{self, dim};
use crate::worker::Cmd;
use crate::{App, catalog_essentials, group_digits};

const ROW: f32 = 44.0;

/// A line of the installed list: a group heading (built in or not) or a module.
enum ListRow {
    Heading(bool),
    Module(usize),
}

impl App {
    pub fn run_catalog_search(&mut self) {
        self.catalog_results = Catalog::bundled().search(&self.catalog_query, 400);
    }

    fn install(&mut self, mibs: Vec<usize>) {
        if self.installing.is_none() && !mibs.is_empty() {
            self.installing = Some(mib_name(&Catalog::bundled().mibs[mibs[0]]).to_string());
            self.workers.send(Cmd::Install(mibs));
        }
    }

    pub fn library_tab(&mut self, ui: &mut egui::Ui) {
        egui::Panel::right("installed")
            .default_size(380.0)
            .size_range(280.0..=560.0)
            .frame(egui::Frame::new().fill(theme::PANEL).inner_margin(egui::Margin::same(14)))
            .show(ui, |ui| self.installed_panel(ui));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(18))).show(ui, |ui| {
            // Capped, so each Install button stays within reach of the name it belongs to on a wide window.
            let size = vec2(ui.available_width().min(820.0), ui.available_height());
            ui.allocate_ui_with_layout(size, Layout::top_down(Align::Min), |ui| self.catalog_panel(ui));
        });
    }

    fn catalog_panel(&mut self, ui: &mut egui::Ui) {
        let catalog = Catalog::bundled();
        let installed: HashSet<String> = self.installed.iter().map(|m| m.name.clone()).collect();
        ui.label(RichText::new("Find MIBs for your device").size(20.0).strong());
        ui.label(dim(format!(
            "Search {} MIBs from the {} repository by device, vendor, MIB name or sysObjectID.",
            group_digits(catalog.mibs.len()),
            catalog.source
        )));
        ui.add_space(8.0);
        let edit = ui.add(
            egui::TextEdit::singleline(&mut self.catalog_query)
                .hint_text("Try \"Cisco 3850\", \"juniper\", \"unifi\", \"IF-MIB\" or 1.3.6.1.4.1.9.1.2683")
                .desired_width(f32::INFINITY)
                .font(FontId::proportional(15.0))
                .background_color(theme::PANEL)
                .margin(egui::Margin::symmetric(12, 9)),
        );
        if edit.changed() {
            self.run_catalog_search();
        }
        ui.add_space(8.0);

        if self.catalog_query.trim().is_empty() {
            let missing: Vec<&str> = ESSENTIALS.iter().copied().filter(|m| !installed.contains(*m)).collect();
            if !missing.is_empty() {
                egui::Frame::new().fill(theme::PANEL).corner_radius(10).inner_margin(egui::Margin::same(14)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new("Essential MIBs").strong());
                    ui.label(dim(
                        "The standard MIBs nearly every device answers: system, interfaces, IP, entity, bridge, LLDP and friends.",
                    ));
                    ui.label(dim(missing.join(" · ")).small());
                    ui.add_space(4.0);
                    if ui
                        .add_enabled(self.installing.is_none(), theme::primary_button(&format!("Install {} essential MIBs", missing.len())))
                        .clicked()
                    {
                        self.install(catalog_essentials());
                    }
                });
            } else {
                ui.label(dim("The standard MIBs are built in. Search above to add the MIBs for your devices."));
            }
            return;
        }

        let results = self.catalog_results.clone();
        if results.hits.is_empty() {
            ui.label(dim("No MIB matches. Try the vendor name on its own, or import a MIB file on the right."));
            return;
        }
        let suggested: Vec<usize> = results
            .hits
            .iter()
            .filter(|h| h.reason.starts_with("Used by") && !installed.contains(mib_name(&catalog.mibs[h.mib])))
            .map(|h| h.mib)
            .collect();
        ui.horizontal_wrapped(|ui| {
            if !results.devices.is_empty() {
                ui.label(dim("Matched devices"));
                for d in results.devices.iter().take(6) {
                    egui::Frame::new().fill(theme::RAISED).corner_radius(10).inner_margin(egui::Margin::symmetric(9, 3)).show(ui, |ui| {
                        ui.label(RichText::new(&catalog.devices[*d].text).color(theme::ACCENT).size(12.0));
                    });
                }
            }
            if !suggested.is_empty()
                && ui
                    .add_enabled(self.installing.is_none(), theme::primary_button(&format!("Install the {} suggested", suggested.len())))
                    .clicked()
            {
                self.install(suggested.clone());
            }
        });
        ui.add_space(4.0);

        let mut install: Option<usize> = None;
        let busy = self.installing.is_some();
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, ROW, results.hits.len(), |ui, range| {
            for hit in &results.hits[range] {
                let path = &catalog.mibs[hit.mib];
                let (name, vendor) = (mib_name(path), mib_vendor(path));
                let (rect, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
                let painter = ui.painter_at(rect);
                if resp.hovered() {
                    painter.rect_filled(rect.shrink2(vec2(0.0, 1.0)), 8, theme::PANEL);
                }
                let x = rect.left() + 12.0;
                let strong = hit.reason.starts_with("Used by");
                painter.circle_filled(pos2(x, rect.top() + 15.0), 3.5, if strong { theme::GREEN } else { theme::BORDER });
                painter.text(pos2(x + 12.0, rect.top() + 15.0), Align2::LEFT_CENTER, name, FontId::proportional(14.0), theme::TEXT);
                let sub = if vendor.is_empty() || hit.reason.contains(vendor) {
                    hit.reason.clone()
                } else {
                    format!("{} · {vendor}", hit.reason)
                };
                painter.text(pos2(x + 12.0, rect.top() + 31.0), Align2::LEFT_CENTER, sub, FontId::proportional(11.5), theme::DIM);
                let button = egui::Rect::from_center_size(pos2(rect.right() - 58.0, rect.center().y), vec2(92.0, 26.0));
                if installed.contains(name) {
                    painter.text(button.center(), Align2::CENTER_CENTER, "Installed", FontId::proportional(12.5), theme::GREEN);
                } else {
                    let press = ui.interact(button, ui.scope_id().with(("install", hit.mib)), Sense::click());
                    let fill = if press.hovered() && !busy { theme::HOVER } else { theme::RAISED };
                    painter.rect_filled(button, 6, fill);
                    painter.text(
                        button.center(),
                        Align2::CENTER_CENTER,
                        "Install",
                        FontId::proportional(13.0),
                        if busy { theme::DIM } else { theme::TEXT },
                    );
                    if press.clicked() && !busy {
                        install = Some(hit.mib);
                    }
                }
            }
        });
        if let Some(mib) = install {
            self.install(vec![mib]);
        }
    }

    fn installed_panel(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Installed").size(16.0).strong());
            ui.label(dim(group_digits(self.installed.len())));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.button("Import files…").on_hover_text("Add MIB files from this computer").clicked() {
                    self.workers.pick_and_import();
                }
            });
        });
        ui.add(egui::TextEdit::singleline(&mut self.installed_filter).hint_text("Filter installed MIBs").desired_width(f32::INFINITY));
        ui.add_space(4.0);
        if !self.library_loaded {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(dim("Reading installed MIBs…"));
            });
            return;
        }
        if self.installed.is_empty() {
            ui.label(dim("Nothing installed yet. Install from the catalog, or import files you already have."));
            return;
        }
        let filter = self.installed_filter.to_lowercase();
        let matches = |m: &crate::worker::ModuleInfo| filter.is_empty() || m.name.to_lowercase().contains(&filter);
        // Added MIBs first, then the built-in standard ones, each under a heading.
        let mut rows: Vec<ListRow> = Vec::new();
        for bundled in [false, true] {
            let group: Vec<usize> =
                (0..self.installed.len()).filter(|i| self.installed[*i].bundled == bundled && matches(&self.installed[*i])).collect();
            if !group.is_empty() {
                rows.push(ListRow::Heading(bundled));
                rows.extend(group.into_iter().map(ListRow::Module));
            }
        }
        let mut remove: Option<String> = None;
        let mut toggle: Vec<(String, bool)> = Vec::new();
        egui::Panel::bottom("library_notes")
            .frame(egui::Frame::new().inner_margin(egui::Margin::symmetric(0, 6)))
            .show_separator_line(false)
            .show(ui, |ui| {
                if !self.view.issues.is_empty() {
                    egui::CollapsingHeader::new(dim(format!("{} notes about the loaded MIBs", self.view.issues.len())))
                        .id_salt("view_issues")
                        .show(ui, |ui| {
                            egui::ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                                for issue in &self.view.issues {
                                    ui.label(dim(issue).small());
                                }
                            });
                        });
                }
                ui.label(dim("Untick a MIB to keep it installed but leave its objects out of the tree and search.").small());
                ui.label(dim(format!("Added MIBs are stored in {}", self.paths.mib_dir.display())).small());
                let scope = if self.view_active.is_empty() { "every MIB that is on" } else { "the selected host's device type" };
                ui.label(
                    dim(format!(
                        "The Query tab has {} modules and {} objects loaded, for {scope}.",
                        group_digits(self.view.modules.len()),
                        group_digits(self.index.len())
                    ))
                    .small(),
                );
            });
        ui.spacing_mut().item_spacing.y = 2.0;
        egui::ScrollArea::vertical().auto_shrink([false, false]).show_rows(ui, 26.0, rows.len(), |ui, range| {
            for row in &rows[range] {
                ui.horizontal(|ui| {
                    ui.set_height(26.0);
                    match *row {
                        ListRow::Heading(bundled) => {
                            let group: Vec<&str> =
                                self.installed.iter().filter(|m| m.bundled == bundled).map(|m| m.name.as_str()).collect();
                            let on = group.iter().filter(|n| self.config.mib_enabled(n)).count();
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.add_enabled(on > 0, egui::Button::new("All off").small()).clicked() {
                                    toggle.extend(group.iter().map(|n| (n.to_string(), false)));
                                }
                                if ui.add_enabled(on < group.len(), egui::Button::new("All on").small()).clicked() {
                                    toggle.extend(group.iter().map(|n| (n.to_string(), true)));
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    theme::section(ui, if bundled { "Standard · built in" } else { "Added" });
                                    ui.label(dim(format!("{on} of {} on", group.len())).small());
                                });
                            });
                        }
                        ListRow::Module(i) => {
                            let m = &self.installed[i];
                            let mut on = self.config.mib_enabled(&m.name);
                            if ui.checkbox(&mut on, "").on_hover_text("Show this MIB's objects in the tree and in search").changed() {
                                toggle.push((m.name.clone(), on));
                            }
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if m.bundled {
                                    ui.label(dim("Built in").small())
                                        .on_hover_text("A standard MIB that ships with Super SNMP. It can be turned off but not removed.");
                                } else if ui.small_button("Remove").clicked() {
                                    remove = Some(m.name.clone());
                                }
                                ui.label(dim(group_digits(m.objects)).small()).on_hover_text("Objects defined");
                                if !on && self.view.modules.binary_search(&m.name).is_ok() {
                                    ui.label(RichText::new("in use").color(theme::YELLOW).small()).on_hover_text(
                                        "Hidden from the tree and search, but still loaded because a MIB that is on imports from it.",
                                    );
                                }
                                if !m.issues.is_empty() || !m.missing_imports.is_empty() {
                                    let mut tip = String::new();
                                    if !m.missing_imports.is_empty() {
                                        tip.push_str(&format!(
                                            "Imports from MIBs that are not installed: {}\n",
                                            m.missing_imports.join(", ")
                                        ));
                                    }
                                    for issue in m.issues.iter().take(12) {
                                        tip.push_str(&format!("{issue}\n"));
                                    }
                                    ui.label(RichText::new("!").color(theme::YELLOW).strong()).on_hover_text(tip.trim_end().to_string());
                                }
                                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                                    let text = RichText::new(&m.name).color(if on { theme::TEXT } else { theme::DIM });
                                    ui.add(egui::Label::new(text).truncate());
                                });
                            });
                        }
                    }
                });
            }
        });
        for (name, on) in toggle {
            self.config.set_mib_enabled(&name, on);
            self.config_dirty = true;
        }
        if let Some(name) = remove {
            self.workers.send(Cmd::Remove(name));
        }
    }
}
