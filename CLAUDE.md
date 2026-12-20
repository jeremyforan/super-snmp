# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

**Super SNMP** (as in Super NES) is an open-source, cross-platform (macOS, Windows, Linux) desktop SNMP client in Rust, aimed at network admins. It sits between the rudimentary free tools and the complex, expensive commercial ones.

The differentiating feature is MIB handling: any number of MIBs loaded at once, fuzzy ranked search over names, OIDs and descriptions, and a catalog where typing "Cisco 3850" lists the relevant MIBs and installs them with one click, usable immediately.

## Commands

```sh
cargo run                                   # launch the GUI (default member is the app)
cargo test --workspace                      # everything; needs no SNMP software installed
cargo test -p super-snmp-core --test mib    # one test file
cargo test -p super-snmp-core rfc3414       # one test by name
cargo clippy --workspace --all-targets
cargo fmt --all                             # rustfmt.toml sets max_width = 140
```

Less obvious ones:

- `SUPER_SNMP_HOME=/some/dir cargo run` keeps config and MIBs under that directory instead of the per-OS locations. Use it for any manual testing so the real profile is not touched.
- **Scripted screenshots** (debug builds only, see `crates/app/src/devshot.rs`): drive the app to a state, write a PNG, exit. This is how to check UI changes without clicking.
  ```sh
  SUPER_SNMP_HOME=/tmp/ss SUPER_SNMP_SHOT=/tmp/out.png \
  SUPER_SNMP_SCRIPT='tab=library;catalog=Cisco 3850' SUPER_SNMP_SHOT_AFTER=500 cargo run
  ```
  `SUPER_SNMP_THEN='<more steps>'` runs a second script half-way to the screenshot, for steps that need the first ones' results (`add_found` after `discover=<range>`, `trap=<n>` after `listen=<port>`). The step list is at the top of `devshot.rs`.
- **Trap receiver check** against real senders: `cargo run -p super-snmp-core --example trapd -- 11162`, then `snmptrap`/`snmpinform` at that port.
- **Live interoperability tests** are `#[ignore]`d. Start a net-snmp `snmpd` on localhost with the users listed at the top of `crates/core/tests/live_agent.rs`, then:
  `SSNMP_LIVE_PORT=16161 cargo test -p super-snmp-core --test live_agent -- --ignored`
- **Parser health check** over a directory tree of MIBs (parse issues, unresolved objects, timings, optional search):
  `cargo run --release -p super-snmp-core --example mibstat -- <dir> [search terms]`
- **Regenerate the bundled catalog** from a LibreNMS checkout (a sparse, blobless clone with `resources/definitions` checked out is enough):
  `cargo run -p catalog-gen -- <librenms checkout>` rewrites `crates/core/assets/catalog.json`.

## Decisions already made

| Topic | Decision |
|---|---|
| UI | Pure Rust with `egui`/`eframe`. No webview, no Node toolchain. |
| Dependencies | "No external dependencies" means no runtime installs: no net-snmp, libsmi, OpenSSL or Python on the user's machine. Rust crates are fine. Prefer pure-Rust crates; TLS uses rustls with `ring` (not aws-lc) so contributors do not need cmake or NASM. |
| SNMP and MIB code | Written in this repo, not taken from crates: BER, PDUs, USM, the SMI parser. Only hashes and block ciphers come from RustCrypto crates. |
| Credentials | Plain TOML config file, created with mode 0600. No keychain, no master password. Keep secrets out of logs, error text and exports. |
| Scope | GET, GETNEXT, GETBULK, WALK, SET over v1/v2c/v3, the table view, host ping, CSV export, polling with live graphs (Monitor tab), a trap/inform receiver (Traps tab) and device discovery. Not built: a CLI, alerting, stored history. |

Open questions the user has not confirmed yet:

- **Device type as its own entity.** The user asked for "active MIBs for that type of host"; modelling that as `DeviceType` between host and profile is Claude's interpretation.
- **Catalog source.** Only LibreNMS is wired in. The user named Observium and Zabbix; neither was evaluated. LibreNMS knows operating systems ("Cisco IOS-XE"), not model numbers, so model matching relies on the hand-written `crates/catalog-gen/aliases.txt`. Licence terms of redistributing vendor MIBs have not been reviewed; the app downloads on demand and bundles only the index.

## Architecture

Three crates:

- `crates/core` (`super-snmp-core`): the engine. **Must not depend on egui** so it stays testable headlessly and reusable by a future CLI.
- `crates/app` (`super-snmp`): the eframe GUI.
- `crates/catalog-gen`: dev tool that builds the catalog index. Not shipped.

### Core

- `ber`, `pdu`, `oid`: wire format.
- `v3`: SNMPv3 message format and USM. HMAC, CFB and CBC are implemented by hand on top of raw digest and block-cipher primitives, so only `Digest` and block-encrypt traits are used from the crypto crates. `Usm` is symmetric: the mock agent in tests uses it for the agent side too.
- `client`: `Session` is a **blocking** UDP client (no async runtime). Callers put it on a thread. `walk` uses GETBULK, or GETNEXT on v1, and takes a cancel flag.
- `mib::parser`: tolerant SMIv1/v2 parser. It never fails a file: a bad definition becomes an `Issue` and parsing resumes at the next definition. It parses all 4,984 LibreNMS MIBs with no issues; rerun `mibstat` after touching it.
- `mib::library`: the installed MIB files on disk, plus the standard MIBs compiled in from `assets/mibs` (listed in `mib::bundled`; they win over a file of the same name and cannot be removed). `select(active)` returns the active modules plus their transitive imports; an empty list means all. `select_enabled` also drops the MIBs the user turned off (`Config::disabled_mibs`), except where a MIB that is on imports them; `MibView::hide_modules` then keeps those resolvable but out of the tree and search.
- `mib::view`: `MibView::build` resolves a set of modules into the merged OID tree and does name translation and MIB-aware value formatting. SMI roots and common textual conventions are built in, so SNMPv2-SMI/TC never need installing. A view is immutable; switching hosts or changing the library builds a new one.
- `search`: ranked search over a view (exact, prefix and substring matches on names, fuzzy via nucleo, OID prefix logic, description substrings). Every term must match.
- `catalog`: the bundled index (`assets/catalog.json`, compiled in with `include_str!`) and `install`, which follows IMPORTS transitively. `fetch` is injected, so install logic is tested offline.
- `store`: `Config` (profiles, device types, hosts, turned-off MIBs, UI preferences) and `Paths`. `Config::target(host)` resolves host → device type → profile.
- `table`: turns a table walk into a grid, with or without MIB knowledge.
- `export`: CSV text (RFC 4180, with spreadsheet formula injection defused). Every "Export CSV…" goes through it.
- `poll`: numeric readings and counter rates (32-bit wrap handled) and `get_many`, which reads many OIDs in few requests.
- `trap`: `Receiver::handle` is pure (bytes in, `Outcome` plus optional reply out) so it is tested without sockets; `Listener` wraps it in a UDP socket. For v3 traps the sender's engine is authoritative, for informs ours is: discovery is answered with a Report, and the acknowledgement must echo the inform's context and security level (net-snmp rejects it otherwise). The USM time window is not enforced. v1/v2c communities are neither checked nor shown.
- `discover`: `parse_ranges` and `scan`, a thread pool that probes each address with each profile. `Catalog::identify` names a device from sysObjectID and sysDescr and prefers no answer to a wrong one, because dozens of products report net-snmp's generic OID.
- `ping`: host availability as two independent checks, an ICMP echo and an SNMP GET of sysUpTime with the host's credentials. ICMP shells out to the OS `ping` command on purpose: raw ICMP sockets need administrator rights on Windows and some Linux setups. The host string is validated so it can never be read as a `ping` option.

### App

egui is immediate mode, so **nothing slow may run in `App::ui`**. `worker.rs` owns these kinds of threads that report through one `Event` channel and call `request_repaint`:

- the library thread owns the `Library` and serialises installs, imports, removals and view builds;
- the search thread answers only the newest query;
- each SNMP operation gets its own thread and streams rows back in batches;
- polling runs one thread per watched host, the trap listener and a discovery scan one thread each. Each is stopped through a cancel flag and tagged with a session number so late events from a stopped one are dropped.

`main.rs` holds `App` state, drains events in `pump_events`, and `ensure_view` requests a new view when the selected host's active MIBs or the library change (identified by a hash key, so stale views are dropped). Tabs live in `query.rs`, `monitor.rs`, `traps.rs`, `library.rs`, `hosts.rs` (with `discovery.rs` as one of its panes) and `options.rs` as `impl App` blocks. UI state that must survive a view rebuild is keyed by `Oid`, not `NodeId`, because node ids are only valid within one view.

Long lists (tree, search hits, results, catalog) are virtualised with `show_rows` or `TableBuilder::rows` and mostly painted by hand; keep it that way, since a full library is around a million objects.

Native dialogs (`rfd`) must be opened from a worker thread, never inside a frame: on macOS the modal loop re-enters winit and aborts the process.

Detail panels (Query, Traps) are shown only while something is selected, so the lists beside them change width. `TableBuilder` remembers column widths per id, so those tables salt their id with the available width; without it the last column is pushed out of view when a panel opens.

`theme.rs` defines the palette. Do not fall back to default egui visuals.

### egui version

This uses egui/eframe 0.38, whose API differs from most examples online: `App::ui(&mut self, ui, frame)` instead of `update(ctx)`, `egui::Panel::left/right/top/bottom(..).show(ui, ..)`, `Frame::new()`, `corner_radius`, `Id::unique`, `Ui::scope_id`, callback-based screenshots. Read the crate source under `~/.cargo/registry` when unsure.
