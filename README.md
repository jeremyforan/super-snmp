# Super SNMP

An open-source desktop SNMP client for network admins, written in Rust. It runs on macOS, Windows and Linux and aims for the ground between the bare-bones free tools and the large commercial ones.

The name is a nod to the Super NES.

> **Status: early.** Version 0.1.0 has been developed and exercised on macOS only. The Windows and Linux builds have not been tried yet.

## What it does

- **SNMP v1, v2c and v3**: Get, Get Next, Get Bulk, Walk, Set, and a table view that turns a table walk into a grid.
- **SNMPv3 security**: MD5 and SHA-1 through SHA-512 for authentication; DES and AES-128/192/256 for privacy.
- **MIBs without the pain**
  - Load any number at once. A tolerant parser skips a broken definition instead of rejecting the file.
  - Ranked fuzzy search over names, OIDs and descriptions.
  - A built-in catalog: type "Cisco 3850", get the MIBs that apply, install them and their dependencies with one click.
  - The standard MIBs (system, interfaces, IP, entity, bridge, LLDP and more) are compiled in.
  - Turn any MIB off without removing it.
- **Hosts, device types and profiles**: a connection profile holds the credentials, a device type picks a profile and the MIBs that apply, and a host is just an address. Adding a second access point is typing its IP.
- **Ping**: an ICMP echo and an SNMP request, so you can tell "the device is down" from "the credentials are wrong".
- **No runtime dependencies**: no net-snmp, libsmi, OpenSSL or Python on the machine. The SNMP engine and the MIB parser are part of this project.

## Install

Download the installer for your system from the [latest release](https://github.com/jeremyforan/super-snmp/releases/latest):

| System | File |
|---|---|
| Mac with Apple silicon (M1 or later) | `Super-SNMP_<version>_macOS-Apple-Silicon.dmg` |
| Mac with an Intel processor | `Super-SNMP_<version>_macOS-Intel.dmg` |
| Windows | `Super-SNMP_<version>_Windows-x64-setup.exe`, or the `.msi` |
| Linux | `Super-SNMP_<version>_Linux-amd64.deb`, or the `.AppImage` |

Not sure which Mac you have? Apple menu > About This Mac: "Chip: Apple M…" means Apple silicon.

`SHA256SUMS.txt` in each release lists the checksums.

The installers are not code-signed yet. On macOS the first launch is blocked with "Apple could not verify…". Click Done, open System Settings > Privacy & Security, scroll to Security and click Open Anyway next to Super SNMP. Alternatively run `xattr -dr com.apple.quarantine "/Applications/Super SNMP.app"` once in Terminal. On Windows, SmartScreen will ask you to confirm.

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
- **Not in this version**: a trap receiver, polling and graphs, and a command-line tool.
- **SHA-2 and AES-192/256** have not yet been checked against a real device, only against this project's own implementation. AES-192/256 key handling differs between vendors.
- **ICMP ping uses the operating system's `ping` command**, because sending ICMP directly needs administrator rights on some systems.

## MIBs and third parties

- The catalog index is generated from the [LibreNMS](https://github.com/librenms/librenms) repository, and MIBs are downloaded from it on demand.
- The standard MIBs under `crates/core/assets/mibs` are IETF and IANA modules copied unchanged from that repository.
- MIB files belong to their authors and vendors. The MIT licence below covers this project's own code, not those files.

## Licence

MIT. See [LICENSE](LICENSE).
