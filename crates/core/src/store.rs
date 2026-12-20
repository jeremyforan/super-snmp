//! Persistent configuration: connection profiles, device types and hosts.
//!
//! Stored as a plain TOML file. Secrets are not encrypted (a product
//! decision), so the file is created readable by its owner only.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::client::{Credentials, Target};
use crate::v3::{AuthProtocol, PrivProtocol, V3Params};

pub type Id = u64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum Version {
    V1,
    #[default]
    V2c,
    V3,
}

impl Version {
    pub const ALL: [Version; 3] = [Version::V1, Version::V2c, Version::V3];
    pub fn label(self) -> &'static str {
        match self {
            Version::V1 => "v1",
            Version::V2c => "v2c",
            Version::V3 => "v3",
        }
    }
}

/// How to talk to a device: SNMP version, credentials and transport settings.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Profile {
    pub id: Id,
    pub name: String,
    pub version: Version,
    pub community: String,
    pub username: String,
    pub auth_protocol: Option<AuthProtocol>,
    pub auth_password: String,
    pub priv_protocol: Option<PrivProtocol>,
    pub priv_password: String,
    pub context_name: String,
    pub port: u16,
    pub timeout_ms: u64,
    pub retries: u32,
}

impl Default for Profile {
    fn default() -> Self {
        Profile {
            id: 0,
            name: String::new(),
            version: Version::V2c,
            community: "public".into(),
            username: String::new(),
            auth_protocol: None,
            auth_password: String::new(),
            priv_protocol: None,
            priv_password: String::new(),
            context_name: String::new(),
            port: 161,
            timeout_ms: 2000,
            retries: 2,
        }
    }
}

impl Profile {
    pub fn credentials(&self) -> Credentials {
        match self.version {
            Version::V1 => Credentials::V1 { community: self.community.clone() },
            Version::V2c => Credentials::V2c { community: self.community.clone() },
            Version::V3 => Credentials::V3(V3Params {
                username: self.username.clone(),
                auth: self.auth_protocol.map(|a| (a, self.auth_password.clone())),
                privacy: self.priv_protocol.map(|p| (p, self.priv_password.clone())),
                context_name: self.context_name.clone(),
            }),
        }
    }

    /// One-line summary that never includes secrets.
    pub fn summary(&self) -> String {
        match self.version {
            Version::V3 => {
                let level = match (self.auth_protocol, self.priv_protocol) {
                    (Some(a), Some(p)) => format!("{} / {}", a.label(), p.label()),
                    (Some(a), None) => format!("{}, no privacy", a.label()),
                    _ => "no auth".into(),
                };
                format!("v3 · {} · {level}", if self.username.is_empty() { "(no user)" } else { &self.username })
            }
            v => format!("{} · port {}", v.label(), self.port),
        }
    }
}

/// A kind of device: which profile to use and which MIBs apply. Hosts of the
/// same type share both, so adding another one only takes an address.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceType {
    pub id: Id,
    pub name: String,
    pub profile_id: Option<Id>,
    /// Active MIB modules. Empty means every installed MIB.
    pub active_mibs: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    pub id: Id,
    /// Optional display name; the address is shown when empty.
    pub name: String,
    pub address: String,
    pub device_type_id: Option<Id>,
}

impl Host {
    pub fn label(&self) -> &str {
        if self.name.trim().is_empty() { &self.address } else { &self.name }
    }
}

/// How a monitored value is drawn.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum WatchMode {
    /// A rate for counters (bits per second for octet counters), the value itself otherwise.
    #[default]
    Auto,
    Value,
    /// Change per second.
    Rate,
    /// Change per second times eight, for octet counters.
    Bits,
}

impl WatchMode {
    pub const ALL: [WatchMode; 4] = [WatchMode::Auto, WatchMode::Value, WatchMode::Rate, WatchMode::Bits];
    pub fn label(self) -> &'static str {
        match self {
            WatchMode::Auto => "Automatic",
            WatchMode::Value => "Value",
            WatchMode::Rate => "Rate per second",
            WatchMode::Bits => "Bits per second",
        }
    }
}

/// One object instance on one host, polled on the Monitor tab.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Watch {
    pub id: Id,
    pub host_id: Id,
    /// Numeric OID of the instance.
    pub oid: String,
    /// Name shown, as it was when the watch was added.
    pub label: String,
    pub mode: WatchMode,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    pub profiles: Vec<Profile>,
    pub device_types: Vec<DeviceType>,
    pub hosts: Vec<Host>,
    /// Installed MIBs the user has turned off. They stay installed but their
    /// objects are left out of the tree and of search.
    pub disabled_mibs: Vec<String>,
    /// Values polled on the Monitor tab.
    pub watches: Vec<Watch>,
    pub ui: UiPrefs,
    pub settings: Settings,
    next_id: Id,
}

/// Program-wide options that are not about how the window looks.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    /// Timeout, retries and port given to a new connection profile.
    pub default_timeout_ms: u64,
    pub default_retries: u32,
    pub default_port: u16,
    /// Rows asked for per GETBULK when a query starts.
    pub max_repetitions: u32,
    /// A walk stops after this many results. 0 means no limit.
    pub max_results: u32,
    /// How long the availability check waits for each of its two answers.
    pub ping_timeout_ms: u64,
    /// Seconds between two polls on the Monitor tab.
    pub poll_interval_s: u32,
    /// UDP port the trap receiver listens on.
    pub trap_port: u16,
    /// Start listening for traps when the program starts.
    pub trap_listen: bool,
    /// How long a discovery scan waits for each address to answer.
    pub discovery_timeout_ms: u64,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            default_timeout_ms: 2000,
            default_retries: 2,
            default_port: 161,
            max_repetitions: 25,
            max_results: 0,
            ping_timeout_ms: 2000,
            poll_interval_s: 5,
            trap_port: 162,
            trap_listen: false,
            discovery_timeout_ms: 1000,
        }
    }
}

impl Settings {
    /// A profile with this program's defaults filled in.
    pub fn new_profile(&self, id: Id, name: &str) -> Profile {
        Profile {
            id,
            name: name.to_string(),
            timeout_ms: self.default_timeout_ms,
            retries: self.default_retries,
            port: self.default_port,
            ..Default::default()
        }
    }
}

/// Interface preferences.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct UiPrefs {
    /// Show the `ccitt` (0) and `joint-iso-ccitt` (2) roots beside `iso`.
    pub show_all_roots: bool,
    /// Clicking an object copies its numeric OID to the clipboard.
    pub copy_oid_on_click: bool,
    /// Scale of the whole interface; 1.0 is normal size.
    pub zoom: f32,
}

impl Default for UiPrefs {
    fn default() -> Self {
        UiPrefs { show_all_roots: false, copy_oid_on_click: true, zoom: 1.0 }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Config, String> {
        match std::fs::read_to_string(path) {
            Ok(text) => toml::from_str(&text).map_err(|e| format!("{} is not valid: {e}", path.display())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("cannot read {}: {e}", path.display())),
        }
    }

    /// Writes atomically, with owner-only permissions on Unix.
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).map_err(err)?;
        }
        let tmp = path.with_extension("toml.tmp");
        {
            use std::io::Write;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create(true).truncate(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            let mut f = opts.open(&tmp).map_err(err)?;
            f.write_all(text.as_bytes()).map_err(err)?;
            f.sync_all().map_err(err)?;
        }
        std::fs::rename(&tmp, path).map_err(err)
    }

    pub fn mib_enabled(&self, name: &str) -> bool {
        !self.disabled_mibs.iter().any(|m| m == name)
    }

    /// Turns an installed MIB on or off without removing it.
    pub fn set_mib_enabled(&mut self, name: &str, on: bool) {
        self.disabled_mibs.retain(|m| m != name);
        if !on {
            self.disabled_mibs.push(name.to_string());
            self.disabled_mibs.sort();
        }
    }

    pub fn new_id(&mut self) -> Id {
        let max_used = self
            .profiles
            .iter()
            .map(|p| p.id)
            .chain(self.device_types.iter().map(|d| d.id))
            .chain(self.hosts.iter().map(|h| h.id))
            .chain(self.watches.iter().map(|w| w.id))
            .max()
            .unwrap_or(0);
        self.next_id = self.next_id.max(max_used) + 1;
        self.next_id
    }

    pub fn profile(&self, id: Id) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
    pub fn device_type(&self, id: Id) -> Option<&DeviceType> {
        self.device_types.iter().find(|d| d.id == id)
    }
    pub fn host(&self, id: Id) -> Option<&Host> {
        self.hosts.iter().find(|h| h.id == id)
    }

    pub fn remove_profile(&mut self, id: Id) {
        self.profiles.retain(|p| p.id != id);
        for d in &mut self.device_types {
            if d.profile_id == Some(id) {
                d.profile_id = None;
            }
        }
    }
    pub fn remove_device_type(&mut self, id: Id) {
        self.device_types.retain(|d| d.id != id);
        for h in &mut self.hosts {
            if h.device_type_id == Some(id) {
                h.device_type_id = None;
            }
        }
    }
    pub fn remove_host(&mut self, id: Id) {
        self.hosts.retain(|h| h.id != id);
        self.watches.retain(|w| w.host_id != id);
    }

    /// The SNMPv3 users of every profile, which the trap receiver accepts.
    pub fn v3_users(&self) -> Vec<V3Params> {
        let mut users: Vec<V3Params> = Vec::new();
        for p in self.profiles.iter().filter(|p| p.version == Version::V3 && !p.username.is_empty()) {
            if let Credentials::V3(params) = p.credentials()
                && !users.iter().any(|u| u.username == params.username)
            {
                users.push(params);
            }
        }
        users
    }

    /// Active MIBs for a host (empty means all installed).
    pub fn active_mibs(&self, host: Id) -> &[String] {
        self.host(host).and_then(|h| h.device_type_id).and_then(|d| self.device_type(d)).map(|d| d.active_mibs.as_slice()).unwrap_or(&[])
    }

    /// The host's address without any port, as needed for an ICMP ping.
    pub fn bare_address(&self, host: Id) -> Option<String> {
        self.host(host).map(|h| split_host_port(h.address.trim(), 0).0).filter(|a| !a.is_empty())
    }

    /// Resolves host -> device type -> profile into a connection target.
    pub fn target(&self, host: Id) -> Result<Target, String> {
        let h = self.host(host).ok_or("that host no longer exists")?;
        let dt = h
            .device_type_id
            .and_then(|d| self.device_type(d))
            .ok_or_else(|| format!("{} has no device type; assign one to choose its connection profile", h.label()))?;
        let p =
            dt.profile_id.and_then(|p| self.profile(p)).ok_or_else(|| format!("device type '{}' has no connection profile", dt.name))?;
        let (address, port) = split_host_port(h.address.trim(), p.port);
        if address.is_empty() {
            return Err(format!("{} has no address", h.label()));
        }
        Ok(Target {
            host: address,
            port,
            credentials: p.credentials(),
            timeout: Duration::from_millis(p.timeout_ms.max(100)),
            retries: p.retries,
        })
    }
}

/// Accepts `host`, `host:port`, `v6`, and `[v6]:port`.
pub fn split_host_port(s: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = s.strip_prefix('[')
        && let Some((host, tail)) = rest.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(default_port);
        return (host.to_string(), port);
    }
    if s.matches(':').count() == 1
        && let Some((host, port)) = s.split_once(':')
        && let Ok(port) = port.parse()
    {
        return (host.to_string(), port);
    }
    (s.to_string(), default_port)
}

/// Where Super SNMP keeps its files.
#[derive(Clone, Debug)]
pub struct Paths {
    pub config_file: PathBuf,
    pub mib_dir: PathBuf,
}

impl Paths {
    /// Per-OS standard locations, or everything under `$SUPER_SNMP_HOME` when set.
    pub fn discover() -> Paths {
        if let Some(home) = std::env::var_os("SUPER_SNMP_HOME").filter(|h| !h.is_empty()) {
            let home = PathBuf::from(home);
            return Paths { config_file: home.join("config.toml"), mib_dir: home.join("mibs") };
        }
        match directories::ProjectDirs::from("", "", "Super SNMP") {
            Some(d) => Paths { config_file: d.config_dir().join("config.toml"), mib_dir: d.data_dir().join("mibs") },
            None => Paths { config_file: "super-snmp/config.toml".into(), mib_dir: "super-snmp/mibs".into() },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_host_only_needs_an_address() {
        let mut c = Config::default();
        let pid = c.new_id();
        c.profiles.push(Profile { id: pid, name: "APs".into(), community: "s3cret".into(), port: 1161, ..Default::default() });
        let did = c.new_id();
        c.device_types.push(DeviceType { id: did, name: "UniFi AP".into(), profile_id: Some(pid), active_mibs: vec!["IF-MIB".into()] });
        for addr in ["10.0.0.11", "10.0.0.12:2161", "[fe80::1]:161", "fe80::2"] {
            let id = c.new_id();
            c.hosts.push(Host { id, address: addr.into(), device_type_id: Some(did), ..Default::default() });
        }
        let t: Vec<Target> = c.hosts.iter().map(|h| c.target(h.id).unwrap()).collect();
        assert_eq!((t[0].host.as_str(), t[0].port), ("10.0.0.11", 1161));
        assert_eq!((t[1].host.as_str(), t[1].port), ("10.0.0.12", 2161));
        assert_eq!((t[2].host.as_str(), t[2].port), ("fe80::1", 161));
        assert_eq!((t[3].host.as_str(), t[3].port), ("fe80::2", 1161));
        assert_eq!(t[0].credentials, Credentials::V2c { community: "s3cret".into() });
        assert_eq!(c.active_mibs(c.hosts[1].id), ["IF-MIB".to_string()]);

        c.remove_profile(pid);
        assert!(c.target(c.hosts[0].id).unwrap_err().contains("no connection profile"));
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("super-snmp-store-{}", std::process::id()));
        let path = dir.join("config.toml");
        let mut c = Config::default();
        let id = c.new_id();
        c.profiles.push(Profile {
            id,
            name: "core".into(),
            version: Version::V3,
            username: "admin".into(),
            auth_protocol: Some(AuthProtocol::Sha256),
            auth_password: "a".into(),
            priv_protocol: Some(PrivProtocol::Aes128),
            priv_password: "b".into(),
            ..Default::default()
        });
        c.save(&path).unwrap();
        assert_eq!(Config::load(&path).unwrap(), c);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(Config::load(&dir.join("missing.toml")).unwrap(), Config::default());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
