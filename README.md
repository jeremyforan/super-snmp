<p align="center">
  <img src="crates/app/assets/icons/128x128.png" width="96" alt="">
</p>

<h1 align="center">Super SNMP</h1>

<p align="center">
  A desktop SNMP client for network admins, with MIBs that are easy to find, install and search.<br>
  Open source, written in Rust, for macOS, Windows and Linux.
</p>

<p align="center">
  <a href="https://github.com/jeremyforan/super-snmp/releases/latest"><img src="https://img.shields.io/github/v/release/jeremyforan/super-snmp?label=download&color=6c5ce7" alt="Latest release"></a>
  <a href="https://github.com/jeremyforan/super-snmp/actions/workflows/ci.yml"><img src="https://github.com/jeremyforan/super-snmp/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/licence-MIT-blue" alt="MIT licence"></a>
</p>

<p align="center">
  <a href="#install">Install</a> ·
  <a href="#features">Features</a> ·
  <a href="#build-from-source">Build from source</a> ·
  <a href="#things-to-know">Things to know</a>
</p>

![The query screen: the MIB tree on the left, the request in the middle and the selected object's definition on the right](docs/screenshot-query.png)

Super SNMP sits between the bare-bones free tools and the large commercial ones. Nothing else needs installing: the SNMP engine and the MIB parser are part of the app. The name is a nod to the Super NES.

## Install

Download the file for your system from the [latest release](https://github.com/jeremyforan/super-snmp/releases/latest):

| System | File |
|---|---|
| Mac with Apple silicon (M1 or later) | `Super-SNMP_<version>_macOS-Apple-Silicon.dmg` |
| Mac with an Intel processor | `Super-SNMP_<version>_macOS-Intel.dmg` |
| Windows | `Super-SNMP_<version>_Windows-x64-setup.exe`, or the `.msi` |
| Linux | `Super-SNMP_<version>_Linux-amd64.deb`, or the `.AppImage` |

- **Which Mac do I have?** Apple menu > About This Mac. "Chip: Apple M…" means Apple silicon.
- **macOS** builds are signed and notarized, so they open normally.
- **Windows** builds are not signed yet. SmartScreen will ask you to confirm: choose More info, then Run anyway.
- `SHA256SUMS.txt` in each release lists the checksums.

## Features

### Find the right MIBs by typing the device

Type "Cisco 3850" and the catalog lists the MIBs that apply. One click installs them along with everything they import, and they are usable straight away.

![The MIB library: catalog results for "Cisco 3850" with install buttons, beside the list of installed MIBs](docs/screenshot-catalog.png)

- **Any number of MIBs at once.** A tolerant parser skips a broken definition instead of rejecting the whole file.
- **Ranked fuzzy search** over names, OIDs and descriptions.
- **Standard MIBs built in**: system, interfaces, IP, entity, bridge, LLDP and more.
- **Turn a MIB off** without removing it, to keep the tree uncluttered.

### Query

- **SNMP v1, v2c and v3**: Get, Get Next, Get Bulk, Walk and Set.
- **Table view** that turns a table walk into a grid, with column descriptions on hover.
- **SNMPv3 security**: MD5 and SHA-1 through SHA-512 for authentication; DES and AES-128/192/256 for privacy.
- **Room for the data.** The MIB tree collapses, object details appear only when you select something, and table columns size to their content.
- **Keyboard**: Ctrl/⌘+K search, Ctrl/⌘+R run, Ctrl/⌘+B show or hide the tree, Ctrl/⌘+1–6 switch tabs.
- **Click an OID to copy it.** Copy a row or the whole result, or **export it as CSV** for a spreadsheet.

### Monitor

- **Live graphs.** Right-click any value and choose "Monitor this value" to poll it and plot it.
- **Counters become rates** automatically (per second, or bits per second for octet counters), with counter wrap handled.
- Watched values are remembered between sessions, and the readings export as CSV.

### Traps

- **Trap and inform receiver** for v1, v2c and v3. Notifications are named and decoded with your MIBs.
- **SNMPv3 notifications are checked** against the users in your connection profiles; anything that fails is listed with the reason.

### Hosts

- **Set up a device once.** A connection profile holds the credentials, a device type picks a profile and the MIBs that apply, and a host is just an address. Adding a second access point is typing its IP.
- **Discovery.** Scan a subnet or range with your connection profiles; devices that answer are identified against the catalog and added as hosts with one click.
- **Ping** with both an ICMP echo and an SNMP request, so you can tell "the device is down" from "the credentials are wrong".

## Build from source

You need a recent Rust toolchain (1.95 or newer).

```sh
cargo run --release
```

To try it without touching your real settings, point it at a scratch directory:

```sh
SUPER_SNMP_HOME=/tmp/super-snmp cargo run
```

## Packaging and releases

Installers are built with [cargo-packager](https://github.com/crabnebula-dev/cargo-packager); the configuration is in `crates/app/Cargo.toml`.

```sh
cargo install cargo-packager --locked
cargo build --release -p super-snmp && cargo packager --release -p super-snmp
```

Pushing a tag such as `v0.2.0` (matching the version in `Cargo.toml`) runs `.github/workflows/release.yml`, which builds every installer and publishes a GitHub release.

## Tests

```sh
cargo test --workspace
```

The suite needs no SNMP software: it includes an in-process mock agent. A second set of tests runs against a real net-snmp agent and is ignored by default; see the top of `crates/core/tests/live_agent.rs`.

## Project layout

| Crate | Purpose |
|---|---|
| `crates/core` | The engine: wire format, SNMPv3, the client, the MIB parser and resolver, search, the catalog, settings. No GUI code. |
| `crates/app` | The desktop application, built with egui. |
| `crates/catalog-gen` | Developer tool that rebuilds the MIB catalog index. Not shipped. |

`CLAUDE.md` describes the architecture and conventions in more detail.

## Things to know

- **Credentials are stored in plain text** in the settings file, which is created readable only by you. The Options tab shows where it is.
- **Not in this version**: a command-line tool, alerting, and long-term storage of graphs (readings are kept only while the app is open).
- **The standard trap port, 162, is reserved for administrators** on Linux and some other systems. Pick a port above 1024 in the Traps tab or forward 162 to it.
- **The trap receiver accepts any v1/v2c sender**: community strings on notifications are not checked.
- **Discovery sends your profiles' community strings and v3 user names to every address in the range**, so scan only networks you trust.
- **Windows and Linux builds are untested.** They are built automatically, but so far the app has only been run on macOS.
- **SHA-2 and AES-192/256** have not yet been checked against a real device, only against this project's own implementation. AES-192/256 key handling differs between vendors.
- **ICMP ping uses the operating system's `ping` command**, because sending ICMP directly needs administrator rights on some systems.

## MIBs and third parties

- The catalog index is generated from the [LibreNMS](https://github.com/librenms/librenms) repository, and MIBs are downloaded from it on demand.
- The standard MIBs under `crates/core/assets/mibs` are IETF and IANA modules copied unchanged from that repository.
- MIB files belong to their authors and vendors. The MIT licence below covers this project's own code, not those files.

## Licence

MIT. See [LICENSE](LICENSE).
