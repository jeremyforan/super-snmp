//! Regenerates `crates/core/assets/catalog.json` from a LibreNMS checkout.
//!
//! Usage: `cargo run -p catalog-gen -- <path to librenms git checkout>`
//!
//! The checkout only needs `resources/definitions` on disk (a sparse,
//! blobless clone is enough); the MIB file list is read from git's index.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::json;

#[derive(Default)]
struct Device {
    os: String,
    text: String,
    group: String,
    mib_dir: String,
    keywords: BTreeSet<String>,
    sysobjectids: BTreeSet<String>,
    mibs: BTreeSet<String>,
}

fn unquote(s: &str) -> String {
    let s = s.split(" #").next().unwrap_or(s).trim();
    s.trim_matches(|c| c == '\'' || c == '"').trim().to_string()
}

fn scalar(line: &str, key: &str) -> Option<String> {
    line.strip_prefix(key).and_then(|r| r.strip_prefix(':')).map(unquote).filter(|v| !v.is_empty())
}

/// Finds numeric OIDs under the enterprises arc in a line.
fn enterprise_oid(line: &str) -> Option<String> {
    let start = line.find("1.3.6.1.4.1.")?;
    let oid: String = line[start..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    Some(oid.trim_end_matches('.').to_string())
}

fn parse_detection(text: &str, d: &mut Device) {
    // Line-oriented on purpose: these files are regular enough that a YAML
    // parser would add a dependency without adding accuracy.
    let mut in_sysdescr = false;
    for raw in text.lines() {
        let line = raw.trim_end();
        let trimmed = line.trim_start();
        if !line.starts_with(' ') {
            if let Some(v) = scalar(line, "os") {
                d.os = v;
            } else if let Some(v) = scalar(line, "text") {
                d.text = v;
            } else if let Some(v) = scalar(line, "group") {
                d.group = v;
            } else if let Some(v) = scalar(line, "mib_dir") {
                d.mib_dir = v;
            }
        }
        if let Some(oid) = enterprise_oid(trimmed).filter(|_| !trimmed.contains("oid:")) {
            d.sysobjectids.insert(oid);
            if let Some((_, comment)) = trimmed.split_once('#') {
                let c = comment.trim();
                if c.len() >= 3 && c.len() <= 60 {
                    d.keywords.insert(c.to_string());
                }
            }
            in_sysdescr = false;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("sysDescr:") {
            in_sysdescr = true;
            let v = unquote(rest);
            if !v.is_empty() && !v.starts_with('[') {
                d.keywords.insert(v);
            }
            continue;
        }
        if in_sysdescr {
            match trimmed.strip_prefix("- ") {
                Some(v) if !v.contains(": ") => {
                    let v = unquote(v);
                    if v.len() >= 3 && v.len() <= 60 {
                        d.keywords.insert(v);
                    }
                }
                _ => in_sysdescr = trimmed.is_empty(),
            }
        }
    }
}

/// Collects `MODULE-NAME::object` references.
fn mib_references(text: &str, out: &mut BTreeSet<String>) {
    let bytes = text.as_bytes();
    let mut i = 0;
    while let Some(pos) = text[i..].find("::") {
        let end = i + pos;
        let mut start = end;
        while start > 0 && (bytes[start - 1].is_ascii_alphanumeric() || bytes[start - 1] == b'-') {
            start -= 1;
        }
        let name = &text[start..end];
        if name.len() >= 3 && name.starts_with(|c: char| c.is_ascii_uppercase()) && name.contains(|c: char| c.is_ascii_uppercase()) {
            out.insert(name.to_string());
        }
        i = end + 2;
    }
}

fn main() {
    let checkout = PathBuf::from(std::env::args().nth(1).expect("usage: catalog-gen <librenms checkout>"));
    let git = |args: &[&str]| -> String {
        let out = Command::new("git").arg("-C").arg(&checkout).args(args).output().expect("git must be installed");
        assert!(out.status.success(), "git {args:?} failed: {}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let revision = git(&["rev-parse", "HEAD"]).trim().to_string();
    let mibs: Vec<String> = git(&["ls-tree", "-r", "--name-only", "HEAD", "mibs"])
        .lines()
        .filter_map(|l| l.strip_prefix("mibs/"))
        .filter(|p| !p.ends_with(".md") && !p.ends_with(".txt") && !p.starts_with('.'))
        .map(str::to_string)
        .collect();
    assert!(mibs.len() > 1000, "suspiciously few MIBs: {}", mibs.len());

    let manifest = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut aliases: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for line in std::fs::read_to_string(manifest.join("aliases.txt")).unwrap().lines() {
        if let Some((os, list)) = line.split_once(':').filter(|_| !line.starts_with('#')) {
            aliases.insert(os.trim().into(), list.split(',').map(|k| k.trim().to_string()).filter(|k| !k.is_empty()).collect());
        }
    }

    let defs = checkout.join("resources/definitions");
    let mut devices = Vec::new();
    let mut files: Vec<_> = std::fs::read_dir(defs.join("os_detection")).expect("os_detection missing").flatten().collect();
    files.sort_by_key(|f| f.file_name());
    for f in files {
        let mut d = Device::default();
        parse_detection(&std::fs::read_to_string(f.path()).unwrap_or_default(), &mut d);
        if d.os.is_empty() {
            continue;
        }
        if let Ok(text) = std::fs::read_to_string(defs.join("os_discovery").join(f.file_name())) {
            mib_references(&text, &mut d.mibs);
        }
        let unknown: Vec<&String> = d.mibs.iter().filter(|m| !mibs.iter().any(|p| p.rsplit('/').next() == Some(m.as_str()))).collect();
        let unknown: Vec<String> = unknown.into_iter().cloned().collect();
        for u in unknown {
            d.mibs.remove(&u);
        }
        if let Some(extra) = aliases.remove(&d.os) {
            d.keywords.extend(extra);
        }
        if d.mib_dir.is_empty() && d.mibs.is_empty() {
            continue;
        }
        devices.push(json!({
            "os": d.os, "text": d.text, "group": d.group, "mib_dir": d.mib_dir,
            "keywords": d.keywords, "sysobjectids": d.sysobjectids, "mibs": d.mibs,
        }));
    }
    for os in aliases.keys() {
        eprintln!("warning: aliases.txt names '{os}', which has no usable LibreNMS definition");
    }

    let catalog = json!({
        "source": "LibreNMS",
        "homepage": "https://github.com/librenms/librenms",
        "raw_base": format!("https://raw.githubusercontent.com/librenms/librenms/{revision}/mibs/"),
        "revision": revision,
        "mibs": mibs,
        "devices": devices,
    });
    let out = manifest.join("../core/assets/catalog.json");
    std::fs::write(&out, serde_json::to_string(&catalog).unwrap()).unwrap();
    println!("wrote {} ({} MIBs, {} device definitions)", out.display(), mibs.len(), devices.len());
}
