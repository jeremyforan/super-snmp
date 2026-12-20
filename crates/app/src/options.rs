//! The Options tab: program-wide settings, one row each, saved as they change.

use eframe::egui::{self, Align, Layout, RichText};
use super_snmp_core::store::{Settings, UiPrefs};

use crate::App;
use crate::theme::{self, dim, section};

const ZOOMS: [f32; 7] = [0.8, 0.9, 1.0, 1.1, 1.25, 1.5, 1.75];

/// A group of settings under a heading.
fn group(ui: &mut egui::Ui, title: &str, add: impl FnOnce(&mut egui::Ui)) {
    section(ui, title);
    ui.add_space(2.0);
    egui::Frame::new().fill(theme::PANEL).corner_radius(10).inner_margin(egui::Margin::symmetric(16, 6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        add(ui);
    });
    ui.add_space(16.0);
}

/// One setting: what it is on the left, its control on the right.
fn row(ui: &mut egui::Ui, first: bool, title: &str, help: &str, control: impl FnOnce(&mut egui::Ui) -> bool) -> bool {
    if !first {
        ui.separator();
    }
    let mut changed = false;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            changed = control(ui);
            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                ui.label(title);
                ui.add(egui::Label::new(dim(help).small()).wrap());
            });
        });
    });
    ui.add_space(4.0);
    changed
}

impl App {
    pub fn options_tab(&mut self, ui: &mut egui::Ui) {
        let mut changed = false;
        let mut apply_to_profiles = false;
        let mut reset = false;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(theme::BG).inner_margin(egui::Margin::same(24))).show(ui, |ui| {
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                ui.set_max_width(680.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Options").size(22.0).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        reset = ui.button("Reset to defaults").on_hover_text("Restores every option on this page. Hosts, profiles and MIBs are not touched.").clicked();
                    });
                });
                ui.label(dim("Changes are saved as you make them."));
                ui.add_space(14.0);

                let s = &mut self.config.settings;
                group(ui, "Queries", |ui| {
                    changed |= row(
                        ui,
                        true,
                        "Rows per bulk request",
                        "Max repetitions for Get Bulk, Walk and Table. Higher is faster; lower is gentler on slow devices.",
                        |ui| ui.add(egui::DragValue::new(&mut s.max_repetitions).range(1..=200)).changed(),
                    );
                    changed |= row(
                        ui,
                        false,
                        "Stop a walk after",
                        "Ends Walk and Table once this many results have arrived, so walking a huge subtree by mistake cannot run away. 0 means no limit.",
                        |ui| ui.add(egui::DragValue::new(&mut s.max_results).range(0..=10_000_000).speed(100).suffix(" results")).changed(),
                    );
                });

                group(ui, "New connection profiles", |ui| {
                    changed |= row(ui, true, "Timeout", "How long to wait for a reply before trying again.", |ui| {
                        ui.add(egui::DragValue::new(&mut s.default_timeout_ms).range(100..=60000).speed(50).suffix(" ms")).changed()
                    });
                    changed |= row(ui, false, "Retries", "Extra attempts after the first request goes unanswered.", |ui| {
                        ui.add(egui::DragValue::new(&mut s.default_retries).range(0..=10)).changed()
                    });
                    changed |= row(ui, false, "Port", "The UDP port agents listen on. The standard is 161.", |ui| {
                        ui.add(egui::DragValue::new(&mut s.default_port).range(1..=65535)).changed()
                    });
                    let count = self.config.profiles.len();
                    row(
                        ui,
                        false,
                        "Existing profiles",
                        "Each profile keeps its own timeout, retries and port, set under Hosts & Profiles. This copies the three values above into all of them.",
                        |ui| {
                            let label = format!("Apply to {count} profile{}", if count == 1 { "" } else { "s" });
                            apply_to_profiles = ui.add_enabled(count > 0, egui::Button::new(label)).clicked();
                            false
                        },
                    );
                });

                group(ui, "Ping", |ui| {
                    changed |= row(
                        ui,
                        true,
                        "Timeout",
                        "How long the availability check waits for the ICMP reply and for the SNMP answer.",
                        |ui| ui.add(egui::DragValue::new(&mut s.ping_timeout_ms).range(500..=30000).speed(50).suffix(" ms")).changed(),
                    );
                });

                group(ui, "Monitor, traps and discovery", |ui| {
                    changed |= row(ui, true, "Polling interval", "How often the Monitor tab asks each device for its values.", |ui| {
                        ui.add(egui::DragValue::new(&mut s.poll_interval_s).range(1..=3600).suffix(" s")).changed()
                    });
                    changed |= row(
                        ui,
                        false,
                        "Trap port",
                        "The UDP port the Traps tab listens on. 162 is the standard; some systems reserve ports below 1024 for administrators. Takes effect the next time listening starts.",
                        |ui| ui.add(egui::DragValue::new(&mut s.trap_port).range(1..=65535)).changed(),
                    );
                    changed |= row(ui, false, "Listen for traps at startup", "Start the trap receiver whenever Super SNMP opens.", |ui| {
                        ui.checkbox(&mut s.trap_listen, "").changed()
                    });
                    changed |= row(
                        ui,
                        false,
                        "Discovery timeout",
                        "How long a network scan waits for each address to answer, per connection profile tried.",
                        |ui| ui.add(egui::DragValue::new(&mut s.discovery_timeout_ms).range(200..=10000).speed(50).suffix(" ms")).changed(),
                    );
                });

                let prefs = &mut self.config.ui;
                let mut roots_changed = false;
                group(ui, "Interface", |ui| {
                    changed |= row(ui, true, "Text size", "Scales the whole window.", |ui| {
                        let before = prefs.zoom;
                        egui::ComboBox::from_id_salt("zoom").width(90.0).selected_text(format!("{:.0}%", prefs.zoom * 100.0)).show_ui(ui, |ui| {
                            for z in ZOOMS {
                                ui.selectable_value(&mut prefs.zoom, z, format!("{:.0}%", z * 100.0));
                            }
                        });
                        before != prefs.zoom
                    });
                    changed |= row(
                        ui,
                        false,
                        "Copy an OID when it is clicked",
                        "Clicking an object in the tree, a search hit, a result or a table header puts its numeric OID on the clipboard.",
                        |ui| ui.checkbox(&mut prefs.copy_oid_on_click, "").changed(),
                    );
                    roots_changed = row(
                        ui,
                        false,
                        "Show the ccitt and joint-iso-ccitt branches",
                        "The tree normally starts at iso, where everything SNMP uses lives.",
                        |ui| ui.checkbox(&mut prefs.show_all_roots, "").changed(),
                    );
                });
                if roots_changed {
                    self.tree_dirty = true;
                    changed = true;
                }

                group(ui, "Storage", |ui| {
                    for (i, (title, help, path)) in [
                        ("Settings file", "Hosts, profiles and these options. Credentials in it are not encrypted.", &self.paths.config_file),
                        ("MIB folder", "MIBs you install or import. The standard MIBs are built in and are not stored here.", &self.paths.mib_dir),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let text = path.display().to_string();
                        row(ui, i == 0, title, help, |ui| {
                            if ui.button("Copy path").on_hover_text(&text).clicked() {
                                ui.ctx().copy_text(text.clone());
                            }
                            false
                        });
                        ui.label(dim(&text).monospace().small());
                        ui.add_space(4.0);
                    }
                });
                ui.label(dim(format!("Super SNMP {}", crate::VERSION)).small());
                ui.add_space(12.0);
            });
        });

        if reset {
            self.config.settings = Settings::default();
            self.config.ui = UiPrefs::default();
            self.tree_dirty = true;
            changed = true;
        }
        if apply_to_profiles {
            let s = self.config.settings.clone();
            for p in &mut self.config.profiles {
                (p.timeout_ms, p.retries, p.port) = (s.default_timeout_ms, s.default_retries, s.default_port);
            }
            self.notify(format!("Timeout, retries and port applied to {} profiles", self.config.profiles.len()), false);
            changed = true;
        }
        if changed {
            // The Query tab's own field follows the option until it is edited there again.
            self.max_repetitions = self.config.settings.max_repetitions;
            self.config_dirty = true;
        }
    }
}
