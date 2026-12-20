//! Scripted screenshots for development and visual checks (debug builds only).
//!
//! ```sh
//! SUPER_SNMP_SHOT=/tmp/out.png \
//! SUPER_SNMP_SCRIPT='tab=query;oid=system;op=walk;run' \
//! SUPER_SNMP_SHOT_AFTER=2500 cargo run
//! ```
//!
//! Script steps, separated by `;`: `tab=query|library|hosts`, `oid=<text>`,
//! `op=get|next|bulk|walk|table|set`, `run`, `search=<text>`,
//! `catalog=<text>`, `install` (the catalog's suggested MIBs), `ping` (every host), `select=<object name>`, `host=<index>`, `edit` (open the
//! first host, device type and profile editors).
//! More steps: `tab=monitor|traps|options`, `watch=<instance>` (monitor it), `listen=<port>` (start the
//! trap receiver), `trap=<n>` (select the nth newest), `discover=<range>` (scan), `add_found`, `export=<csv path>`,
//! `tree=off` (hide the MIB tree), `add_value=<text>` (the Monitor tab's add row).
//! `SUPER_SNMP_THEN` holds a second script that runs half-way to the screenshot, for steps that need the
//! results of the first.
//! The window closes once the image is written.

use std::time::{Duration, Instant};

use eframe::egui;

use crate::worker::Op;
use crate::{App, Tab};

pub struct Shot {
    path: String,
    script: Option<String>,
    then: Option<String>,
    delay: Duration,
    applied_at: Option<Instant>,
    requested: bool,
}

impl Shot {
    pub fn from_env() -> Option<Shot> {
        let path = std::env::var("SUPER_SNMP_SHOT").ok().filter(|p| !p.is_empty())?;
        Some(Shot {
            path,
            script: Some(std::env::var("SUPER_SNMP_SCRIPT").unwrap_or_default()),
            then: std::env::var("SUPER_SNMP_THEN").ok().filter(|s| !s.is_empty()),
            delay: Duration::from_millis(std::env::var("SUPER_SNMP_SHOT_AFTER").ok().and_then(|v| v.parse().ok()).unwrap_or(1500)),
            applied_at: None,
            requested: false,
        })
    }
}

impl App {
    fn devshot_steps(&mut self, script: &str) {
        for step in script.split(';').map(str::trim).filter(|s| !s.is_empty()) {
            let (key, value) = step.split_once('=').unwrap_or((step, ""));
            match key {
                "tab" => {
                    self.tab = match value {
                        "library" => Tab::Library,
                        "hosts" => Tab::Hosts,
                        "options" => Tab::Options,
                        "monitor" => Tab::Monitor,
                        "traps" => Tab::Traps,
                        _ => Tab::Query,
                    }
                }
                "oid" => self.oid_input = value.to_string(),
                "op" => {
                    self.op = match value {
                        "get" => Op::Get,
                        "next" => Op::GetNext,
                        "bulk" => Op::GetBulk,
                        "table" => Op::Table,
                        "set" => Op::Set,
                        _ => Op::Walk,
                    }
                }
                "run" => self.run(),
                "search" => {
                    self.search = value.to_string();
                    self.refresh_search();
                }
                "catalog" => {
                    self.catalog_query = value.to_string();
                    self.run_catalog_search();
                }
                "install" => {
                    let wanted: Vec<usize> =
                        self.catalog_results.hits.iter().filter(|h| h.reason.starts_with("Used by")).map(|h| h.mib).collect();
                    self.installing = Some("…".into());
                    self.workers.send(crate::worker::Cmd::Install(wanted));
                }
                "import" => self.workers.pick_and_import(),
                // Writes the current results as CSV without a dialog.
                "export" => {
                    if let Err(e) = std::fs::write(value, self.results_csv()) {
                        eprintln!("devshot: cannot write {value}: {e}");
                    }
                }
                "watch" => match self.view.parse_oid(value) {
                    Ok(oid) => self.add_watch(oid),
                    Err(e) => eprintln!("devshot: {e}"),
                },
                "listen" => {
                    if let Ok(port) = value.parse() {
                        self.config.settings.trap_port = port;
                    }
                    self.start_traps();
                }
                "trap" => self.select_trap(value.parse().unwrap_or(0)),
                "discover" => {
                    self.tab = Tab::Hosts;
                    self.hosts_ui.sel = Some(crate::hosts::Sel::Discover);
                    self.set_scan_range(value);
                    self.start_scan();
                }
                "add_found" => self.add_all_found(),
                "tree" => self.browser_open = value != "off",
                // Opens the Monitor tab's "add a value" row with this text typed in.
                "add_value" => self.monitor_type(value),
                "delete_host" => self.delete_first_host(),
                "jump" => {
                    if let Ok(oid) = value.parse() {
                        self.jump_to(oid);
                    }
                }
                "mib_off" => {
                    self.config.set_mib_enabled(value, false);
                }
                "ping" => {
                    for id in self.config.hosts.iter().map(|h| h.id).collect::<Vec<_>>() {
                        self.ping_host(id);
                    }
                }
                "select" => {
                    if let Ok(oid) = self.view.parse_oid(value) {
                        for len in 1..oid.len() {
                            self.expanded.insert(super_snmp_core::Oid(oid.arcs()[..len].to_vec()));
                        }
                        self.tree_dirty = true;
                        self.selected = Some(oid);
                    }
                }
                "host" => self.host = value.parse::<usize>().ok().and_then(|i| self.config.hosts.get(i)).map(|h| h.id),
                "edit" => {
                    use crate::hosts::Sel;
                    self.hosts_ui.sel = match value {
                        "type" => self.config.device_types.first().map(|d| Sel::Type(d.id)),
                        "profile" => self.config.profiles.first().map(|p| Sel::Profile(p.id)),
                        "none" => None,
                        _ => self.config.hosts.first().map(|h| Sel::Host(h.id)),
                    };
                }
                other => eprintln!("devshot: unknown step '{other}'"),
            }
        }
    }

    pub fn devshot(&mut self, ctx: &egui::Context) {
        let Some(mut shot) = self.shot.take() else { return };
        ctx.request_repaint_after(Duration::from_millis(50));
        if shot.script.is_some() && !self.view_pending() {
            let script = shot.script.take().unwrap();
            self.devshot_steps(&script);
            shot.applied_at = Some(Instant::now());
        }
        // A second script, run half-way to the screenshot: for steps that need the first ones' results.
        if shot.then.is_some() && shot.applied_at.is_some_and(|t| t.elapsed() >= shot.delay / 2) {
            let script = shot.then.take().unwrap();
            self.devshot_steps(&script);
        }
        if !shot.requested && shot.applied_at.is_some_and(|t| t.elapsed() >= shot.delay) {
            let (path, ctx2) = (shot.path.clone(), ctx.clone());
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(move |image| {
                let rgba: Vec<u8> = image.pixels().iter().flat_map(|p| p.to_array()).collect();
                match std::fs::write(&path, png(image.resolution()[0] as u32, image.resolution()[1] as u32, &rgba)) {
                    Ok(()) => eprintln!("devshot: wrote {path}"),
                    Err(e) => eprintln!("devshot: cannot write {path}: {e}"),
                }
                ctx2.send_viewport_cmd(egui::ViewportCommand::Close);
            })));
            shot.requested = true;
        }
        self.shot = Some(shot);
    }
}

/// Minimal PNG writer (uncompressed deflate), to avoid an image dependency.
fn png(width: u32, height: u32, rgba: &[u8]) -> Vec<u8> {
    fn crc(data: &[u8]) -> u32 {
        let mut c = !0u32;
        for b in data {
            c ^= *b as u32;
            for _ in 0..8 {
                c = if c & 1 != 0 { 0xedb8_8320 ^ (c >> 1) } else { c >> 1 };
            }
        }
        !c
    }
    fn chunk(out: &mut Vec<u8>, kind: &[u8; 4], data: &[u8]) {
        out.extend((data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        out.extend(&body);
        out.extend(crc(&body).to_be_bytes());
    }
    let stride = width as usize * 4;
    let mut raw = Vec::with_capacity((stride + 1) * height as usize);
    for row in rgba.chunks(stride) {
        raw.push(0);
        raw.extend_from_slice(row);
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (i, block) in blocks.iter().enumerate() {
        z.push((i == blocks.len() - 1) as u8);
        z.extend((block.len() as u16).to_le_bytes());
        z.extend((!(block.len() as u16)).to_le_bytes());
        z.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for byte in &raw {
        a = (a + *byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    z.extend(((b << 16) | a).to_be_bytes());
    let mut out = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr = Vec::new();
    ihdr.extend(width.to_be_bytes());
    ihdr.extend(height.to_be_bytes());
    ihdr.extend([8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}
