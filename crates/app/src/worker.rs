//! Background work. egui is immediate mode, so nothing here may run on the
//! UI thread: MIB parsing, view building, search, downloads and SNMP I/O all
//! happen on worker threads that report back through one event channel.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use eframe::egui;
use super_snmp_core::catalog::{self, Catalog, InstallReport};
use super_snmp_core::mib::{Library, MibView};
use super_snmp_core::search::{SearchHit, SearchIndex};
use super_snmp_core::v3::V3Params;
use super_snmp_core::{Oid, Session, SnmpError, Target, Value, VarBind, discover, poll, trap};

#[derive(Clone, Debug)]
pub struct ModuleInfo {
    pub name: String,
    pub objects: usize,
    pub issues: Vec<String>,
    pub missing_imports: Vec<String>,
    /// A standard MIB compiled into the program: it can be turned off but not removed.
    pub bundled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Get,
    GetNext,
    GetBulk,
    Walk,
    Table,
    Set,
}

impl Op {
    pub const ALL: [Op; 6] = [Op::Get, Op::GetNext, Op::GetBulk, Op::Walk, Op::Table, Op::Set];
    pub fn label(self) -> &'static str {
        match self {
            Op::Get => "Get",
            Op::GetNext => "Get Next",
            Op::GetBulk => "Get Bulk",
            Op::Walk => "Walk",
            Op::Table => "Table",
            Op::Set => "Set",
        }
    }
}

pub struct RunRequest {
    pub run: u64,
    pub target: Target,
    pub op: Op,
    pub oid: Oid,
    pub set_value: Option<Value>,
    pub max_repetitions: u32,
    pub cancel: Arc<AtomicBool>,
}

pub enum Cmd {
    /// Build a view of the given active modules (empty = all installed),
    /// leaving out the ones the user turned off.
    BuildView {
        key: u64,
        active: Vec<String>,
        disabled: Vec<String>,
    },
    Install(Vec<usize>),
    ImportFiles(Vec<PathBuf>),
    Remove(String),
}

pub enum Event {
    /// The installed library changed (also sent once at startup).
    Library(Vec<ModuleInfo>),
    View {
        key: u64,
        view: Arc<MibView>,
        index: Arc<SearchIndex>,
    },
    InstallProgress(String),
    InstallDone(InstallReport),
    ImportDone {
        installed: Vec<String>,
        failed: Vec<(String, String)>,
    },
    Notice(String),
    Ping {
        host: u64,
        report: super_snmp_core::ping::PingReport,
    },
    Search {
        seq: u64,
        hits: Vec<SearchHit>,
    },
    Rows {
        run: u64,
        rows: Vec<VarBind>,
    },
    Done {
        run: u64,
        result: Result<(), String>,
        elapsed: Duration,
    },
    /// One round of readings for the Monitor tab, by watch id.
    Samples {
        poll: u64,
        at: SystemTime,
        values: Vec<(u64, Result<Value, String>)>,
    },
    /// The trap receiver started (with its port), or could not.
    TrapStatus {
        session: u64,
        status: Result<u16, String>,
    },
    Trap {
        session: u64,
        outcome: trap::Outcome,
    },
    Scan {
        scan: u64,
        progress: ScanProgress,
    },
    /// A file chosen in a save dialog was written, or could not be.
    Saved(Result<PathBuf, String>),
}

pub enum ScanProgress {
    Found(discover::Found),
    Done(usize),
    Finished,
}

#[derive(Clone)]
pub struct Workers {
    cmd: Sender<Cmd>,
    events: Sender<Event>,
    ctx: egui::Context,
    search: Arc<Mutex<Option<(u64, String, Arc<SearchIndex>)>>>,
    search_wake: Sender<()>,
    /// Set while the import file dialog is open, so it cannot be opened twice.
    picking: Arc<AtomicBool>,
}

fn library_info(lib: &Library) -> Vec<ModuleInfo> {
    lib.modules()
        .map(|m| ModuleInfo {
            name: m.name.clone(),
            objects: m.defs.len(),
            issues: m.issues.iter().map(|i| format!("line {}: {}", i.line, i.message)).collect(),
            missing_imports: lib.missing_imports(&m.name),
            bundled: lib.is_bundled(&m.name),
        })
        .collect()
}

impl Workers {
    pub fn start(ctx: egui::Context, mib_dir: PathBuf) -> (Workers, Receiver<Event>) {
        let (cmd_tx, cmd_rx) = channel::<Cmd>();
        let (ev_tx, ev_rx) = channel::<Event>();
        let (wake_tx, wake_rx) = channel::<()>();
        let search = Arc::new(Mutex::new(None));

        // Library thread: owns the installed MIBs and serialises changes to them.
        {
            let (ev, ctx) = (ev_tx.clone(), ctx.clone());
            let send = move |e: Event| {
                let _ = ev.send(e);
                ctx.request_repaint();
            };
            std::thread::Builder::new()
                .name("library".into())
                .spawn(move || {
                    let mut lib = match Library::open_with_standard(&mib_dir) {
                        Ok(l) => l,
                        Err(e) => {
                            send(Event::Notice(format!("Cannot open the MIB folder {}: {e}", mib_dir.display())));
                            let mut lib = Library::default();
                            lib.add_standard();
                            lib
                        }
                    };
                    send(Event::Library(library_info(&lib)));
                    while let Ok(mut cmd) = cmd_rx.recv() {
                        // Only the newest view request matters.
                        while matches!(cmd, Cmd::BuildView { .. }) {
                            match cmd_rx.try_recv() {
                                Ok(next @ Cmd::BuildView { .. }) => cmd = next,
                                Ok(other) => {
                                    // Run the non-view command first; views are rebuilt after library changes anyway.
                                    cmd = other;
                                }
                                Err(_) => break,
                            }
                        }
                        match cmd {
                            Cmd::BuildView { key, active, disabled } => {
                                let mut view = MibView::build(&lib.select_enabled(&active, &disabled));
                                view.hide_modules(&disabled);
                                let view = Arc::new(view);
                                let index = Arc::new(SearchIndex::build(&view));
                                send(Event::View { key, view, index });
                            }
                            Cmd::Install(mibs) => {
                                let report = Catalog::bundled().install(&mut lib, &mibs, &catalog::http_fetch, &mut |name| {
                                    send(Event::InstallProgress(name.to_string()))
                                });
                                send(Event::Library(library_info(&lib)));
                                send(Event::InstallDone(report));
                            }
                            Cmd::ImportFiles(paths) => {
                                let (mut installed, mut failed) = (Vec::new(), Vec::new());
                                for p in paths {
                                    let label = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                                    match lib.install_file(&p) {
                                        Ok(names) => installed.extend(names),
                                        Err(e) => failed.push((label, e)),
                                    }
                                }
                                send(Event::Library(library_info(&lib)));
                                send(Event::ImportDone { installed, failed });
                            }
                            Cmd::Remove(name) => {
                                if let Err(e) = lib.remove(&name) {
                                    send(Event::Notice(format!("Could not remove {name}: {e}")));
                                }
                                send(Event::Library(library_info(&lib)));
                            }
                        }
                    }
                })
                .expect("spawn library thread");
        }

        // Search thread: always answers the most recent query only.
        {
            let (ev, ctx, slot) = (ev_tx.clone(), ctx.clone(), search.clone());
            std::thread::Builder::new()
                .name("search".into())
                .spawn(move || {
                    while wake_rx.recv().is_ok() {
                        let job: Option<(u64, String, Arc<SearchIndex>)> = slot.lock().unwrap().take();
                        if let Some((seq, query, index)) = job {
                            let hits = index.search(&query, 500);
                            let _ = ev.send(Event::Search { seq, hits });
                            ctx.request_repaint();
                        }
                    }
                })
                .expect("spawn search thread");
        }

        (Workers { cmd: cmd_tx, events: ev_tx, ctx, search, search_wake: wake_tx, picking: Arc::new(AtomicBool::new(false)) }, ev_rx)
    }

    /// Opens the "Import MIB files" dialog and queues the chosen files.
    ///
    /// The dialog must not be opened from inside a frame: on macOS its modal
    /// loop re-enters winit's event handler, which aborts the process. From
    /// another thread rfd hands the dialog to the main thread between events.
    pub fn pick_and_import(&self) {
        if self.picking.swap(true, Ordering::SeqCst) {
            return;
        }
        let (cmd, picking, ctx) = (self.cmd.clone(), self.picking.clone(), self.ctx.clone());
        let spawned = std::thread::Builder::new().name("file-dialog".into()).spawn(move || {
            if let Some(paths) = rfd::FileDialog::new().set_title("Import MIB files").pick_files() {
                let _ = cmd.send(Cmd::ImportFiles(paths));
            }
            picking.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
        if spawned.is_err() {
            self.picking.store(false, Ordering::SeqCst);
        }
    }

    pub fn send(&self, cmd: Cmd) {
        let _ = self.cmd.send(cmd);
    }

    pub fn search(&self, seq: u64, query: String, index: Arc<SearchIndex>) {
        *self.search.lock().unwrap() = Some((seq, query, index));
        let _ = self.search_wake.send(());
    }

    /// Checks a host's availability (ICMP and SNMP) on its own thread.
    pub fn ping(&self, host: u64, address: String, target: Option<Target>, timeout: Duration) {
        let (ev, ctx) = (self.events.clone(), self.ctx.clone());
        let _ = std::thread::Builder::new().name("ping".into()).spawn(move || {
            let report = super_snmp_core::ping::check(&address, target, timeout);
            let _ = ev.send(Event::Ping { host, report });
            ctx.request_repaint();
        });
    }

    /// Asks where to save and writes `text` there. Like every native dialog,
    /// this runs off the UI thread.
    pub fn save_text(&self, suggested_name: String, text: String) {
        if self.picking.swap(true, Ordering::SeqCst) {
            return;
        }
        let (ev, picking, ctx) = (self.events.clone(), self.picking.clone(), self.ctx.clone());
        let spawned = std::thread::Builder::new().name("file-dialog".into()).spawn(move || {
            if let Some(path) = rfd::FileDialog::new().set_title("Export").set_file_name(suggested_name).save_file() {
                let result =
                    std::fs::write(&path, text).map(|()| path.clone()).map_err(|e| format!("Cannot write {}: {e}", path.display()));
                let _ = ev.send(Event::Saved(result));
            }
            picking.store(false, Ordering::SeqCst);
            ctx.request_repaint();
        });
        if spawned.is_err() {
            self.picking.store(false, Ordering::SeqCst);
        }
    }

    /// Polls each host's watched objects every `interval` until `cancel` is
    /// set. Hosts get a thread each, so one that is down does not delay the others.
    pub fn poll(&self, poll: u64, interval: Duration, groups: Vec<(Target, Vec<(u64, Oid)>)>, cancel: Arc<AtomicBool>) {
        for (target, watches) in groups {
            let (ev, ctx, cancel) = (self.events.clone(), self.ctx.clone(), cancel.clone());
            let _ = std::thread::Builder::new().name("poll".into()).spawn(move || {
                let oids: Vec<Oid> = watches.iter().map(|(_, o)| o.clone()).collect();
                let mut session: Option<Session> = None;
                while !cancel.load(Ordering::Relaxed) {
                    let started = Instant::now();
                    let at = SystemTime::now();
                    if session.is_none() {
                        session = Session::open(target.clone()).ok();
                    }
                    let results = match session.as_mut() {
                        Some(s) => poll::get_many(s, &oids),
                        None => oids.iter().map(|_| Err("cannot reach the host".to_string())).collect(),
                    };
                    // Start afresh after a round with no answers at all: the device may have restarted.
                    if results.iter().all(|r| r.is_err()) {
                        session = None;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        break;
                    }
                    let values = watches.iter().map(|(id, _)| *id).zip(results).collect();
                    let _ = ev.send(Event::Samples { poll, at, values });
                    ctx.request_repaint();
                    while started.elapsed() < interval && !cancel.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(50).min(interval.saturating_sub(started.elapsed())));
                    }
                }
            });
        }
    }

    /// Receives traps and informs on `port` until `cancel` is set.
    pub fn listen(&self, session: u64, port: u16, users: Vec<V3Params>, cancel: Arc<AtomicBool>) {
        let (ev, ctx) = (self.events.clone(), self.ctx.clone());
        let _ = std::thread::Builder::new().name("traps".into()).spawn(move || {
            let send = |e: Event| {
                let _ = ev.send(e);
                ctx.request_repaint();
            };
            // A listener that was just stopped may hold the port for a moment longer.
            let mut bound = trap::Listener::bind(port, users.clone());
            for _ in 0..8 {
                if bound.is_ok() || cancel.load(Ordering::Relaxed) {
                    break;
                }
                std::thread::sleep(Duration::from_millis(150));
                bound = trap::Listener::bind(port, users.clone());
            }
            let mut listener = match bound {
                Ok(l) => l,
                Err(e) => return send(Event::TrapStatus { session, status: Err(e) }),
            };
            send(Event::TrapStatus { session, status: Ok(listener.port()) });
            while !cancel.load(Ordering::Relaxed) {
                match listener.poll(Duration::from_millis(200)) {
                    Some(trap::Outcome::Ignored) | None => {}
                    Some(outcome) => send(Event::Trap { session, outcome }),
                }
            }
        });
    }

    /// Looks for SNMP devices at the given addresses.
    pub fn scan(
        &self,
        scan: u64,
        addresses: Vec<std::net::Ipv4Addr>,
        probes: Vec<discover::Probe>,
        timeout: Duration,
        cancel: Arc<AtomicBool>,
    ) {
        let (ev, ctx) = (self.events.clone(), self.ctx.clone());
        let _ = std::thread::Builder::new().name("discover".into()).spawn(move || {
            let send = |progress: ScanProgress| {
                let _ = ev.send(Event::Scan { scan, progress });
                ctx.request_repaint();
            };
            discover::scan(&addresses, &probes, timeout, &cancel, |p| match p {
                discover::Progress::Found(f) => send(ScanProgress::Found(f)),
                discover::Progress::Done(n) => send(ScanProgress::Done(n)),
            });
            send(ScanProgress::Finished);
        });
    }

    /// Runs one SNMP operation on its own thread, streaming rows back.
    pub fn run(&self, req: RunRequest) {
        let (ev, ctx) = (self.events.clone(), self.ctx.clone());
        let spawned = std::thread::Builder::new().name("snmp".into()).spawn(move || {
            let send = |e: Event| {
                let _ = ev.send(e);
                ctx.request_repaint();
            };
            let start = Instant::now();
            let run = req.run;
            let result = (|| -> Result<(), SnmpError> {
                let mut s = Session::open(req.target)?;
                s.bulk_size = req.max_repetitions.clamp(1, 200);
                let one = std::slice::from_ref(&req.oid);
                match req.op {
                    Op::Get => send(Event::Rows { run, rows: s.get(one)? }),
                    Op::GetNext => send(Event::Rows { run, rows: s.get_next(one)? }),
                    Op::GetBulk => send(Event::Rows { run, rows: s.get_bulk(0, req.max_repetitions, one)? }),
                    Op::Set => {
                        let value = req.set_value.unwrap_or(Value::Null);
                        send(Event::Rows { run, rows: s.set(vec![VarBind::new(req.oid.clone(), value)])? })
                    }
                    Op::Walk | Op::Table => {
                        let mut batch = Vec::new();
                        let mut last_flush = Instant::now();
                        s.walk(&req.oid, &req.cancel, |vb| {
                            batch.push(vb);
                            if batch.len() >= 250 || last_flush.elapsed() > Duration::from_millis(120) {
                                send(Event::Rows { run, rows: std::mem::take(&mut batch) });
                                last_flush = Instant::now();
                            }
                        })?;
                        if !batch.is_empty() {
                            send(Event::Rows { run, rows: batch });
                        }
                    }
                }
                Ok(())
            })();
            let result = match result {
                Err(SnmpError::Cancelled) => Err("Stopped".to_string()),
                // If the user pressed Stop while a request was in flight, say so plainly.
                Err(_) if req.cancel.load(Ordering::Relaxed) => Err("Stopped".to_string()),
                other => other.map_err(|e| e.to_string()),
            };
            send(Event::Done { run, result, elapsed: start.elapsed() });
        });
        if spawned.is_err() {
            let _ =
                self.events.send(Event::Done { run: 0, result: Err("could not start a worker thread".into()), elapsed: Duration::ZERO });
        }
    }
}
