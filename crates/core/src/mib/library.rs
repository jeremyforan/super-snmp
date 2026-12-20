//! The on-disk library of installed MIB files.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use super::model::Module;
use super::parser;

/// Modules that define only SMI macros and base types. They are never needed
/// as files because the parser and resolver have them built in.
pub const BUILTIN_MODULES: &[&str] =
    &["SNMPv2-SMI", "SNMPv2-TC", "SNMPv2-CONF", "RFC1155-SMI", "RFC-1212", "RFC-1215", "RFC1212", "RFC1215"];

#[derive(Default)]
pub struct Library {
    dir: PathBuf,
    modules: BTreeMap<String, Arc<Module>>,
    files: HashMap<String, PathBuf>,
    /// Modules compiled into the program; they have no file and cannot be removed.
    bundled: BTreeSet<String>,
}

fn read_lossy(path: &Path) -> std::io::Result<String> {
    Ok(String::from_utf8_lossy(&std::fs::read(path)?).into_owned())
}

impl Library {
    /// Opens the library directory, parsing every file in it in parallel.
    pub fn open(dir: &Path) -> std::io::Result<Library> {
        std::fs::create_dir_all(dir)?;
        let mut paths: Vec<PathBuf> = std::fs::read_dir(dir)?.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.is_file()).collect();
        paths.sort();
        let workers = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(paths.len().max(1));
        let chunk = paths.len().div_ceil(workers).max(1);
        let parsed: Vec<(PathBuf, Vec<Module>)> = std::thread::scope(|s| {
            let handles: Vec<_> = paths
                .chunks(chunk)
                .map(|group| {
                    s.spawn(move || {
                        group.iter().filter_map(|p| read_lossy(p).ok().map(|text| (p.clone(), parser::parse(&text)))).collect::<Vec<_>>()
                    })
                })
                .collect();
            handles.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
        });
        let mut lib = Library { dir: dir.to_path_buf(), ..Default::default() };
        for (path, modules) in parsed {
            for m in modules {
                lib.files.insert(m.name.clone(), path.clone());
                lib.modules.insert(m.name.clone(), Arc::new(m));
            }
        }
        Ok(lib)
    }

    /// Opens the library directory and adds the standard MIBs compiled into
    /// the program. A file on disk that defines one of them is ignored.
    pub fn open_with_standard(dir: &Path) -> std::io::Result<Library> {
        let mut lib = Library::open(dir)?;
        lib.add_standard();
        Ok(lib)
    }

    /// Adds the compiled-in standard MIBs to this library.
    pub fn add_standard(&mut self) {
        for (_, text) in super::bundled::STANDARD {
            for m in parser::parse(text) {
                self.files.remove(&m.name);
                self.bundled.insert(m.name.clone());
                self.modules.insert(m.name.clone(), Arc::new(m));
            }
        }
    }

    /// True for a standard MIB that ships inside the program.
    pub fn is_bundled(&self, name: &str) -> bool {
        self.bundled.contains(name)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn len(&self) -> usize {
        self.modules.len()
    }
    pub fn is_empty(&self) -> bool {
        self.modules.is_empty()
    }
    pub fn contains(&self, name: &str) -> bool {
        self.modules.contains_key(name)
    }
    pub fn get(&self, name: &str) -> Option<&Arc<Module>> {
        self.modules.get(name)
    }
    pub fn modules(&self) -> impl Iterator<Item = &Arc<Module>> {
        self.modules.values()
    }
    pub fn names(&self) -> Vec<String> {
        self.modules.keys().cloned().collect()
    }

    /// Parses `text` and stores it in the library. Returns the names of the
    /// modules it defines, or an error if it contains no MIB module.
    pub fn install_text(&mut self, text: &str) -> Result<Vec<String>, String> {
        let modules = parser::parse(text);
        let Some(first) = modules.first() else {
            return Err("no MIB module found (expected 'NAME DEFINITIONS ::= BEGIN')".into());
        };
        // The built-in copy of a standard MIB always wins; nothing to store.
        if modules.iter().all(|m| self.bundled.contains(&m.name)) {
            return Ok(modules.into_iter().map(|m| m.name).collect());
        }
        let safe: String =
            first.name.chars().map(|c| if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') { c } else { '_' }).collect();
        let path = self.dir.join(format!("{safe}.mib"));
        std::fs::create_dir_all(&self.dir).map_err(|e| e.to_string())?;
        std::fs::write(&path, text).map_err(|e| format!("cannot write {}: {e}", path.display()))?;
        let mut names = Vec::new();
        for m in modules {
            if self.bundled.contains(&m.name) {
                continue;
            }
            // A module moving to a new file leaves its old file behind; drop it.
            if let Some(old) = self.files.insert(m.name.clone(), path.clone())
                && old != path
                && !self.files.values().any(|p| *p == old)
            {
                let _ = std::fs::remove_file(old);
            }
            names.push(m.name.clone());
            self.modules.insert(m.name.clone(), Arc::new(m));
        }
        Ok(names)
    }

    pub fn install_file(&mut self, path: &Path) -> Result<Vec<String>, String> {
        let text = read_lossy(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
        self.install_text(&text)
    }

    /// Removes a module and its file (and any other module in the same file).
    pub fn remove(&mut self, name: &str) -> std::io::Result<()> {
        if self.bundled.contains(name) {
            return Err(std::io::Error::other("it is a built-in standard MIB; turn it off instead"));
        }
        if let Some(path) = self.files.get(name).cloned() {
            let gone: Vec<String> = self.files.iter().filter(|(_, p)| **p == path).map(|(n, _)| n.clone()).collect();
            for n in gone {
                self.files.remove(&n);
                self.modules.remove(&n);
            }
            if path.exists() {
                std::fs::remove_file(path)?;
            }
        }
        Ok(())
    }

    /// Imported modules that are neither installed nor built in.
    pub fn missing_imports(&self, name: &str) -> Vec<String> {
        let Some(m) = self.modules.get(name) else { return Vec::new() };
        let mut out: Vec<String> =
            m.imports.iter().map(|i| i.module.clone()).filter(|i| !self.contains(i) && !BUILTIN_MODULES.contains(&i.as_str())).collect();
        out.sort();
        out.dedup();
        out
    }

    /// The modules to build a view from: `active` plus everything they import,
    /// transitively. An empty `active` list selects every installed module.
    pub fn select(&self, active: &[String]) -> Vec<Arc<Module>> {
        if active.is_empty() {
            return self.modules.values().cloned().collect();
        }
        let mut seen = BTreeSet::new();
        let mut queue: Vec<&str> = active.iter().map(String::as_str).collect();
        while let Some(name) = queue.pop() {
            if let Some(m) = self.modules.get(name)
                && seen.insert(m.name.as_str())
            {
                queue.extend(m.imports.iter().map(|i| i.module.as_str()));
            }
        }
        seen.into_iter().map(|n| self.modules[n].clone()).collect()
    }

    /// Like [`select`](Self::select), but leaves out the modules the user has
    /// turned off. A turned-off module is still returned when a module that
    /// is on imports it, because the importer cannot be resolved without it;
    /// the caller hides it with [`MibView::hide_modules`](super::MibView::hide_modules).
    pub fn select_enabled(&self, active: &[String], disabled: &[String]) -> Vec<Arc<Module>> {
        let wanted: Vec<String> = if active.is_empty() { self.names() } else { active.to_vec() };
        let on: Vec<String> = wanted.into_iter().filter(|n| !disabled.contains(n)).collect();
        if on.is_empty() { Vec::new() } else { self.select(&on) }
    }
}
