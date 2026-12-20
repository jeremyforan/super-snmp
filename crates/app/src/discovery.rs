//! Discovering devices: scan a network for anything that answers SNMP, say
//! what it is, and add it as a host with one click. Shown inside Hosts & Profiles.

use std::collections::HashSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use eframe::egui::{self, Align, Layout, RichText};
use super_snmp_core::catalog::Catalog;
use super_snmp_core::discover::{self, Found, Probe};
use super_snmp_core::store::{DeviceType, Host, Id, Version};
use super_snmp_core::{Credentials, export};

use crate::hosts::Sel;
use crate::theme::{self, dim, section};
use crate::worker::ScanProgress;
use crate::{App, Tab};

/// Name of the profile made for devices found with the default community.
const PUBLIC_PROFILE: &str = "public (v2c)";
const UNIDENTIFIED: &str = "Unidentified devices";

struct FoundRow {
    found: Found,
    /// The catalog's device entry this looks like.
    device: Option<usize>,
}

#[derive(Default)]
pub struct DiscoverUi {
    range: String,
    range_suggested: bool,
    /// Connection profiles left out of the scan.
    skip: HashSet<Id>,
    scan: Option<(u64, Arc<AtomicBool>)>,
    next_scan: u64,
    total: usize,
    done: usize,
    /// The profile behind each probe of the current scan; `None` is the default community.
    probes: Vec<Option<Id>>,
    found: Vec<FoundRow>,
    error: Option<String>,
}

impl App {
    pub fn start_scan(&mut self) {
        self.stop_scan();
        let d = &mut self.discovery;
        d.error = None;
        let addresses = match discover::parse_ranges(&d.range) {
            Ok(a) => a,
            Err(e) => {
                d.error = Some(e);
                return;
            }
        };
        let mut probes = Vec::new();
        d.probes.clear();
        for p in self.config.profiles.iter().filter(|p| !d.skip.contains(&p.id)) {
            probes.push(Probe { credentials: p.credentials(), port: p.port });
            d.probes.push(Some(p.id));
        }
        if self.config.profiles.is_empty() {
            probes.push(Probe { credentials: Credentials::V2c { community: "public".into() }, port: self.config.settings.default_port });
            d.probes.push(None);
        }
        if probes.is_empty() {
            d.error = Some("Tick at least one connection profile to try.".into());
            return;
        }
        d.found.clear();
        d.total = addresses.len();
        d.done = 0;
        d.next_scan += 1;
        let cancel = Arc::new(AtomicBool::new(false));
        d.scan = Some((d.next_scan, cancel.clone()));
        let timeout = Duration::from_millis(self.config.settings.discovery_timeout_ms.clamp(100, 30_000));
        self.workers.scan(d.next_scan, addresses, probes, timeout, cancel);
    }

    #[cfg(debug_assertions)]
    pub fn set_scan_range(&mut self, range: &str) {
        self.discovery.range = range.to_string();
    }

    pub fn stop_scan(&mut self) {
        if let Some((_, cancel)) = self.discovery.scan.take() {
            cancel.store(true, Ordering::Relaxed);
        }
    }

    pub fn on_scan(&mut self, scan: u64, progress: ScanProgress) {
        let d = &mut self.discovery;
        if d.scan.as_ref().map(|s| s.0) != Some(scan) {
            return;
        }
        match progress {
            ScanProgress::Found(found) => {
                let device = Catalog::bundled().identify(found.sys_object_id.as_ref(), &found.sys_descr);
                let at = d.found.partition_point(|r| r.found.address < found.address);
                d.found.insert(at, FoundRow { found, device });
            }
            ScanProgress::Done(n) => d.done = n,
            ScanProgress::Finished => d.scan = None,
        }
    }

    fn is_known(&self, address: &str) -> bool {
        self.config.hosts.iter().any(|h| self.config.bare_address(h.id).as_deref() == Some(address))
    }

    /// Adds a found device as a host, creating the device type (named after
    /// what the catalog says it is) and, if needed, the profile that reached it.
    pub fn add_found(&mut self, index: usize) -> bool {
        let Some(row) = self.discovery.found.get(index) else { return false };
        let address = row.found.address.to_string();
        if self.is_known(&address) {
            return false;
        }
        let name = row.found.sys_name.clone();
        let type_name = row.device.map(|d| Catalog::bundled().devices[d].text.clone()).unwrap_or_else(|| UNIDENTIFIED.to_string());
        let probe_profile = self.discovery.probes.get(row.found.probe).copied().flatten().filter(|id| self.config.profile(*id).is_some());
        let profile_id = match probe_profile {
            Some(id) => id,
            None => {
                let existing = self.config.profiles.iter().find(|p| p.name == PUBLIC_PROFILE && p.version == Version::V2c).map(|p| p.id);
                existing.unwrap_or_else(|| {
                    let id = self.config.new_id();
                    let profile = self.config.settings.new_profile(id, PUBLIC_PROFILE);
                    self.config.profiles.push(profile);
                    id
                })
            }
        };
        let existing = self.config.device_types.iter().find(|d| d.name == type_name && d.profile_id == Some(profile_id)).map(|d| d.id);
        let type_id = existing.unwrap_or_else(|| {
            let id = self.config.new_id();
            self.config.device_types.push(DeviceType { id, name: type_name, profile_id: Some(profile_id), active_mibs: Vec::new() });
            id
        });
        let id = self.config.new_id();
        self.config.hosts.push(Host { id, name, address, device_type_id: Some(type_id) });
        if self.host.is_none() {
            self.host = Some(id);
        }
        self.config_dirty = true;
        true
    }

    pub fn add_all_found(&mut self) {
        let added = (0..self.discovery.found.len()).filter(|i| self.add_found(*i)).count();
        if added > 0 {
            self.notify(format!("Added {added} {}.", if added == 1 { "host" } else { "hosts" }), false);
        }
    }

    fn discovery_csv(&self) -> String {
        let catalog = Catalog::bundled();
        let rows = self.discovery.found.iter().map(|r| {
            vec![
                r.found.address.to_string(),
                r.found.sys_name.clone(),
                r.device.map(|d| catalog.devices[d].text.clone()).unwrap_or_default(),
                r.found.sys_object_id.as_ref().map(|o| o.to_string()).unwrap_or_default(),
                r.found.sys_descr.clone(),
            ]
        });
        export::csv(&["Address", "Name", "Device", "sysObjectID", "Description"], rows)
    }

    /// The discovery pane of the Hosts tab.
    pub fn discovery_pane(&mut self, ui: &mut egui::Ui) {
        if !std::mem::replace(&mut self.discovery.range_suggested, true) && self.discovery.range.is_empty() {
            self.discovery.range = discover::local_subnet().unwrap_or_default();
        }
        ui.label(RichText::new("Discover devices").size(22.0).strong());
        ui.label(dim("Scans a network for devices that answer SNMP, works out what they are, and adds the ones you choose as hosts."));
        ui.add_space(12.0);

        let scanning = self.discovery.scan.is_some();
        let mut start = false;
        egui::Frame::new().fill(theme::PANEL).corner_radius(10).inner_margin(egui::Margin::same(16)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(dim("Network to scan").small());
            let edit = ui.add_enabled(
                !scanning,
                egui::TextEdit::singleline(&mut self.discovery.range)
                    .hint_text("192.168.1.0/24, or a range such as 10.0.0.10-50")
                    .desired_width(f32::INFINITY),
            );
            start |= edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.add_space(8.0);
            ui.label(dim("Connection profiles to try, in this order").small());
            if self.config.profiles.is_empty() {
                ui.label("There are no connection profiles yet, so the scan will try SNMP v2c with the community \"public\".");
            }
            for p in &self.config.profiles {
                let mut on = !self.discovery.skip.contains(&p.id);
                let label = format!("{}   ·   {}", p.name, p.summary());
                if ui.add_enabled(!scanning, egui::Checkbox::new(&mut on, label)).changed() {
                    if on {
                        self.discovery.skip.remove(&p.id);
                    } else {
                        self.discovery.skip.insert(p.id);
                    }
                }
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if scanning {
                    if ui.button("Stop").clicked() {
                        self.stop_scan();
                    }
                    let d = &self.discovery;
                    let fraction = if d.total == 0 { 0.0 } else { d.done as f32 / d.total as f32 };
                    ui.add(egui::ProgressBar::new(fraction).desired_width(220.0).fill(theme::ACCENT_DARK));
                    ui.label(dim(format!("{} of {} addresses", d.done, d.total)));
                } else {
                    start |= ui.add(theme::primary_button("Scan")).clicked();
                    if self.discovery.total > 0 {
                        let d = &self.discovery;
                        let stopped = if d.done < d.total { " (stopped early)" } else { "" };
                        ui.label(dim(format!("Checked {} of {} addresses{stopped}", d.done, d.total)));
                    }
                }
            });
            if let Some(e) = &self.discovery.error {
                ui.add_space(4.0);
                ui.label(RichText::new(e).color(theme::RED));
            }
        });
        if start && !scanning {
            self.start_scan();
        }
        if self.discovery.total == 0 {
            return;
        }

        ui.add_space(16.0);
        let catalog = Catalog::bundled();
        let new: Vec<usize> =
            (0..self.discovery.found.len()).filter(|i| !self.is_known(&self.discovery.found[*i].found.address.to_string())).collect();
        let mut add: Option<usize> = None;
        let mut add_all = false;
        let mut open: Option<String> = None;
        let mut find_mibs: Option<String> = None;
        ui.horizontal(|ui| {
            let n = self.discovery.found.len();
            section(ui, &format!("{n} {} found", if n == 1 { "device" } else { "devices" }));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if !new.is_empty() && ui.add(theme::primary_button(&format!("Add all {}", new.len()))).clicked() {
                    add_all = true;
                }
                if n > 0 && ui.button("Export CSV…").clicked() {
                    self.workers.save_text("super-snmp-devices.csv".into(), self.discovery_csv());
                }
            });
        });
        ui.add_space(4.0);
        if self.discovery.found.is_empty() && !scanning {
            ui.label(dim("Nothing answered. Check the network, and that the profiles above match the devices' SNMP settings."));
        }
        for (i, row) in self.discovery.found.iter().enumerate() {
            let address = row.found.address.to_string();
            let known = !new.contains(&i);
            egui::Frame::new().fill(theme::PANEL).corner_radius(8).inner_margin(egui::Margin::symmetric(14, 9)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&address).monospace().strong());
                    if !row.found.sys_name.is_empty() {
                        ui.label(&row.found.sys_name);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if known {
                            if ui.small_button("Open").clicked() {
                                open = Some(address.clone());
                            }
                            ui.label(RichText::new("Added").color(theme::GREEN).small());
                        } else if ui.button("Add").clicked() {
                            add = Some(i);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    match row.device {
                        Some(d) => {
                            let text = &catalog.devices[d].text;
                            ui.label(RichText::new(text).color(theme::ACCENT));
                            if ui.small_button("Find MIBs").on_hover_text("Search the catalog for this kind of device").clicked() {
                                find_mibs = Some(text.clone());
                            }
                        }
                        None => {
                            ui.label(dim("Not recognised by the catalog"));
                        }
                    }
                    let via = self
                        .discovery
                        .probes
                        .get(row.found.probe)
                        .copied()
                        .flatten()
                        .and_then(|id| self.config.profile(id))
                        .map(|p| p.name.clone())
                        .unwrap_or_else(|| "community public".into());
                    ui.label(dim(format!("answered {via}")).small());
                });
                if !row.found.sys_descr.is_empty() {
                    let short: String = row.found.sys_descr.split_whitespace().collect::<Vec<_>>().join(" ");
                    ui.add(egui::Label::new(dim(short).small()).truncate()).on_hover_text(&row.found.sys_descr);
                }
            });
            ui.add_space(4.0);
        }
        if let Some(i) = add
            && self.add_found(i)
        {
            let label = self.discovery.found[i].found.address.to_string();
            self.notify(format!("Added {label}."), false);
        }
        if add_all {
            self.add_all_found();
        }
        if let Some(address) = open
            && let Some(id) =
                self.config.hosts.iter().find(|h| self.config.bare_address(h.id).as_deref() == Some(address.as_str())).map(|h| h.id)
        {
            self.hosts_ui.sel = Some(Sel::Host(id));
        }
        if let Some(query) = find_mibs {
            self.catalog_query = query;
            self.run_catalog_search();
            self.tab = Tab::Library;
        }
    }
}
