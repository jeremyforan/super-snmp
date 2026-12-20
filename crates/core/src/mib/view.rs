//! A resolved view over a set of MIB modules: the merged OID tree, name
//! lookup in both directions, and MIB-aware value formatting.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use super::model::*;
use crate::oid::Oid;
use crate::pdu::Value;

pub type NodeId = u32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    /// Present in the tree only because a descendant is defined.
    Implicit,
    /// Plain OID assignment, OBJECT-IDENTITY or MODULE-IDENTITY.
    Node,
    Scalar,
    Table,
    Row,
    Column,
    Notification,
    /// Groups, compliance statements and capabilities.
    Conformance,
}

impl NodeKind {
    pub fn label(self) -> &'static str {
        match self {
            NodeKind::Implicit => "",
            NodeKind::Node => "Node",
            NodeKind::Scalar => "Scalar",
            NodeKind::Table => "Table",
            NodeKind::Row => "Row",
            NodeKind::Column => "Column",
            NodeKind::Notification => "Notification",
            NodeKind::Conformance => "Conformance",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ResolvedSyntax {
    /// As declared, e.g. `DisplayString (SIZE (0..255))`.
    pub declared: String,
    /// Underlying base type after following textual conventions.
    pub base: String,
    pub enums: Vec<(String, i64)>,
    pub hint: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub oid: Oid,
    pub name: String,
    pub module: String,
    pub kind: NodeKind,
    pub syntax: Option<ResolvedSyntax>,
    pub access: String,
    pub status: String,
    pub description: String,
    pub units: String,
    pub index: Vec<String>,
    pub augments: Option<String>,
    pub objects: Vec<String>,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
}

impl Node {
    pub fn is_named(&self) -> bool {
        !self.name.is_empty()
    }
    /// Label for display: the name, or the last arc for implicit nodes.
    pub fn label(&self) -> String {
        if self.name.is_empty() { self.oid.arcs().last().map(|a| a.to_string()).unwrap_or_default() } else { self.name.clone() }
    }
}

/// Roots every SMI module depends on, so that MIBs resolve even when
/// SNMPv2-SMI / RFC1155-SMI themselves are not installed.
const WELL_KNOWN: &[(&str, &[u32])] = &[
    ("ccitt", &[0]),
    ("zeroDotZero", &[0, 0]),
    ("iso", &[1]),
    ("joint-iso-ccitt", &[2]),
    ("std", &[1, 0]),
    ("org", &[1, 3]),
    ("dod", &[1, 3, 6]),
    ("internet", &[1, 3, 6, 1]),
    ("directory", &[1, 3, 6, 1, 1]),
    ("mgmt", &[1, 3, 6, 1, 2]),
    ("mib-2", &[1, 3, 6, 1, 2, 1]),
    ("transmission", &[1, 3, 6, 1, 2, 1, 10]),
    ("experimental", &[1, 3, 6, 1, 3]),
    ("private", &[1, 3, 6, 1, 4]),
    ("enterprises", &[1, 3, 6, 1, 4, 1]),
    ("security", &[1, 3, 6, 1, 5]),
    ("snmpV2", &[1, 3, 6, 1, 6]),
    ("snmpDomains", &[1, 3, 6, 1, 6, 1]),
    ("snmpProxys", &[1, 3, 6, 1, 6, 2]),
    ("snmpModules", &[1, 3, 6, 1, 6, 3]),
];

/// Textual conventions from SNMPv2-TC used when that module is not loaded.
fn builtin_type(name: &str) -> Option<(&'static str, Option<&'static str>, &'static [(&'static str, i64)])> {
    Some(match name {
        "DisplayString" => ("OCTET STRING", Some("255a"), &[]),
        "PhysAddress" | "MacAddress" => ("OCTET STRING", Some("1x:"), &[]),
        "DateAndTime" => ("OCTET STRING", Some("2d-1d-1d,1d:1d:1d.1d,1a1d:1d"), &[]),
        "TruthValue" => ("INTEGER", None, &[("true", 1), ("false", 2)]),
        "RowStatus" => (
            "INTEGER",
            None,
            &[("active", 1), ("notInService", 2), ("notReady", 3), ("createAndGo", 4), ("createAndWait", 5), ("destroy", 6)],
        ),
        "StorageType" => ("INTEGER", None, &[("other", 1), ("volatile", 2), ("nonVolatile", 3), ("permanent", 4), ("readOnly", 5)]),
        "TimeStamp" | "TimeInterval" => ("TimeTicks", None, &[]),
        "TestAndIncr" => ("INTEGER", None, &[]),
        "AutonomousType" | "VariablePointer" | "RowPointer" => ("OBJECT IDENTIFIER", None, &[]),
        "TAddress" => ("OCTET STRING", None, &[]),
        _ => return None,
    })
}

#[derive(Default)]
pub struct MibView {
    nodes: Vec<Node>,
    by_oid: HashMap<Oid, NodeId>,
    by_name: HashMap<String, Vec<NodeId>>,
    /// Names of the modules in this view, sorted.
    pub modules: Vec<String>,
    /// Resolution problems, e.g. imports from modules that are not installed.
    pub issues: Vec<String>,
    /// Per node: defined by a module the user turned off (see `hide_modules`).
    hidden: Vec<bool>,
}

struct Resolver<'a> {
    modules: &'a [Arc<Module>],
    module_index: HashMap<&'a str, usize>,
    /// (module, name) -> definition index
    local: HashMap<(usize, &'a str), usize>,
    global: HashMap<&'a str, Vec<(usize, usize)>>,
    imports: Vec<HashMap<&'a str, &'a str>>,
    memo: HashMap<(usize, usize), Option<Oid>>,
    in_progress: HashSet<(usize, usize)>,
    missing: HashSet<(String, String)>,
}

impl<'a> Resolver<'a> {
    fn lookup_name(&mut self, m: usize, name: &str) -> Option<Oid> {
        if let Some(&d) = self.local.get(&(m, name)) {
            return self.resolve(m, d);
        }
        if let Some(src) = self.imports[m].get(name).copied() {
            match self.module_index.get(src).copied() {
                Some(sm) => {
                    if let Some(&d) = self.local.get(&(sm, name)) {
                        return self.resolve(sm, d);
                    }
                }
                None => {
                    if !WELL_KNOWN.iter().any(|(n, _)| *n == name) {
                        self.missing.insert((self.modules[m].name.clone(), src.to_string()));
                    }
                }
            }
        }
        if let Some((_, arcs)) = WELL_KNOWN.iter().find(|(n, _)| *n == name) {
            return Some(Oid(arcs.to_vec()));
        }
        // Tolerate missing or wrong IMPORTS: accept any definition of the name.
        let candidates = self.global.get(name).cloned().unwrap_or_default();
        candidates.into_iter().find_map(|(cm, cd)| self.resolve(cm, cd))
    }

    fn resolve(&mut self, m: usize, d: usize) -> Option<Oid> {
        if let Some(r) = self.memo.get(&(m, d)) {
            return r.clone();
        }
        if !self.in_progress.insert((m, d)) {
            return None;
        }
        let def = &self.modules[m].defs[d];
        let mut arcs: Option<Vec<u32>> = None;
        for (i, part) in def.oid.iter().enumerate() {
            match (i, part) {
                (0, OidPart::Num(n)) => arcs = Some(vec![*n]),
                (0, OidPart::Name(name)) => arcs = self.lookup_name(m, name).map(|o| o.0),
                (0, OidPart::Named(name, n)) => arcs = Some(self.lookup_name(m, name).map(|o| o.0).unwrap_or_else(|| vec![*n])),
                (_, OidPart::Num(n)) | (_, OidPart::Named(_, n)) => {
                    if let Some(a) = arcs.as_mut() {
                        a.push(*n)
                    }
                }
                (_, OidPart::Name(_)) => arcs = None,
            }
            if arcs.is_none() {
                break;
            }
        }
        self.in_progress.remove(&(m, d));
        let result = arcs.map(Oid);
        self.memo.insert((m, d), result.clone());
        result
    }
}

impl MibView {
    pub fn build(modules: &[Arc<Module>]) -> MibView {
        let mut r = Resolver {
            modules,
            module_index: modules.iter().enumerate().map(|(i, m)| (m.name.as_str(), i)).collect(),
            local: HashMap::new(),
            global: HashMap::new(),
            imports: Vec::new(),
            memo: HashMap::new(),
            in_progress: HashSet::new(),
            missing: HashSet::new(),
        };
        let mut types: HashMap<&str, Vec<(usize, &TypeDef)>> = HashMap::new();
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.defs.iter().enumerate() {
                r.local.entry((mi, d.name.as_str())).or_insert(di);
                r.global.entry(d.name.as_str()).or_default().push((mi, di));
            }
            let mut imp = HashMap::new();
            for i in &m.imports {
                for s in &i.symbols {
                    imp.insert(s.as_str(), i.module.as_str());
                }
            }
            r.imports.push(imp);
            for t in &m.types {
                types.entry(t.name.as_str()).or_default().push((mi, t));
            }
        }

        let mut view = MibView::default();
        view.nodes.push(Node {
            oid: Oid::default(),
            name: String::new(),
            module: String::new(),
            kind: NodeKind::Implicit,
            syntax: None,
            access: String::new(),
            status: String::new(),
            description: String::new(),
            units: String::new(),
            index: Vec::new(),
            augments: None,
            objects: Vec::new(),
            parent: None,
            children: Vec::new(),
        });
        view.by_oid.insert(Oid::default(), 0);

        let mut unresolved: HashMap<&str, usize> = HashMap::new();
        for (mi, m) in modules.iter().enumerate() {
            for (di, d) in m.defs.iter().enumerate() {
                let Some(oid) = r.resolve(mi, di) else {
                    *unresolved.entry(m.name.as_str()).or_default() += 1;
                    continue;
                };
                let syntax = d.syntax.as_ref().map(|s| resolve_syntax(s, mi, &types));
                let kind = match d.kind {
                    Kind::ObjectType => match &d.syntax {
                        Some(s) if s.name == "SEQUENCE OF" => NodeKind::Table,
                        _ if !d.index.is_empty() || d.augments.is_some() => NodeKind::Row,
                        _ => NodeKind::Scalar,
                    },
                    Kind::NotificationType | Kind::TrapType => NodeKind::Notification,
                    Kind::ObjectGroup | Kind::NotificationGroup | Kind::ModuleCompliance | Kind::AgentCapabilities => NodeKind::Conformance,
                    _ => NodeKind::Node,
                };
                let node = Node {
                    oid: oid.clone(),
                    name: d.name.clone(),
                    module: m.name.clone(),
                    kind,
                    syntax,
                    access: d.access.clone(),
                    status: d.status.clone(),
                    description: clean_description(&d.description),
                    units: d.units.clone(),
                    index: d.index.clone(),
                    augments: d.augments.clone(),
                    objects: d.objects.clone(),
                    parent: None,
                    children: Vec::new(),
                };
                match view.by_oid.get(&oid).copied() {
                    Some(existing) => {
                        // Several modules may define the same OID (e.g. RFC1213-MIB
                        // and IF-MIB). Keep the richer definition; index both names.
                        let old = &view.nodes[existing as usize];
                        let richer = !old.is_named()
                            || (old.kind == NodeKind::Node && kind != NodeKind::Node)
                            || (old.description.is_empty() && !node.description.is_empty());
                        if old.name != node.name || richer {
                            view.by_name.entry(node.name.clone()).or_default().push(existing);
                        }
                        if richer {
                            let children = std::mem::take(&mut view.nodes[existing as usize].children);
                            view.nodes[existing as usize] = Node { children, ..node };
                        }
                    }
                    None => {
                        let id = view.nodes.len() as NodeId;
                        view.by_name.entry(node.name.clone()).or_default().push(id);
                        view.by_oid.insert(oid, id);
                        view.nodes.push(node);
                    }
                }
            }
        }
        for (name, arcs) in WELL_KNOWN {
            let oid = Oid(arcs.to_vec());
            if !view.by_oid.contains_key(&oid) {
                let id = view.nodes.len() as NodeId;
                let mut n = view.nodes[0].clone();
                n.oid = oid.clone();
                n.name = name.to_string();
                n.module = "SNMPv2-SMI".into();
                n.kind = NodeKind::Node;
                view.by_name.entry(n.name.clone()).or_default().push(id);
                view.by_oid.insert(oid, id);
                view.nodes.push(n);
            }
        }

        // Link parents, creating implicit nodes for gaps.
        let mut i = 1;
        while i < view.nodes.len() {
            let parent_oid = view.nodes[i].oid.parent().unwrap_or_default();
            let parent = match view.by_oid.get(&parent_oid).copied() {
                Some(p) => p,
                None => {
                    let id = view.nodes.len() as NodeId;
                    let mut n = view.nodes[0].clone();
                    n.children = Vec::new();
                    n.oid = parent_oid.clone();
                    view.by_oid.insert(parent_oid, id);
                    view.nodes.push(n);
                    id
                }
            };
            view.nodes[i].parent = Some(parent);
            view.nodes[parent as usize].children.push(i as NodeId);
            i += 1;
        }
        for i in 0..view.nodes.len() {
            let mut ch = std::mem::take(&mut view.nodes[i].children);
            ch.sort_by_key(|c| view.nodes[*c as usize].oid.arcs().last().copied());
            view.nodes[i].children = ch;
            // Columns are object types directly under a row.
            if view.nodes[i].kind == NodeKind::Scalar && view.nodes[i].parent.is_some_and(|p| view.nodes[p as usize].kind == NodeKind::Row)
            {
                view.nodes[i].kind = NodeKind::Column;
            }
        }

        view.modules = modules.iter().map(|m| m.name.clone()).collect();
        view.modules.sort();
        let mut missing: Vec<_> = r.missing.into_iter().collect();
        missing.sort();
        for (module, needs) in missing {
            view.issues.push(format!("{module} imports from {needs}, which is not loaded"));
        }
        let mut unresolved: Vec<_> = unresolved.into_iter().collect();
        unresolved.sort();
        for (module, n) in unresolved {
            view.issues.push(format!("{module}: {n} object(s) could not be placed in the OID tree"));
        }
        view
    }

    /// Hides the objects of `modules` from the tree and from search while
    /// keeping them resolvable, so modules that import them still work and
    /// values already on screen keep their names. A hidden node stays in the
    /// tree only when something visible lives beneath it.
    pub fn hide_modules(&mut self, modules: &[String]) {
        if modules.is_empty() {
            return;
        }
        let off: HashSet<&str> = modules.iter().map(String::as_str).collect();
        self.hidden = self.nodes.iter().map(|n| off.contains(n.module.as_str())).collect();
        // Parents first, so walking the list backwards sees children first.
        let mut order = vec![self.root()];
        let mut at = 0;
        while at < order.len() {
            order.extend(self.nodes[order[at] as usize].children.iter().copied());
            at += 1;
        }
        let mut keep = vec![false; self.nodes.len()];
        for &id in order.iter().rev() {
            let node = &self.nodes[id as usize];
            let own = !self.hidden[id as usize] && node.kind != NodeKind::Implicit;
            keep[id as usize] = own || node.children.iter().any(|c| keep[*c as usize]);
        }
        for node in &mut self.nodes {
            node.children.retain(|c| keep[*c as usize]);
        }
    }

    /// True when the node belongs to a module the user turned off.
    pub fn is_hidden(&self, id: NodeId) -> bool {
        self.hidden.get(id as usize).copied().unwrap_or(false)
    }

    pub fn node(&self, id: NodeId) -> &Node {
        &self.nodes[id as usize]
    }
    pub fn root(&self) -> NodeId {
        0
    }
    pub fn nodes(&self) -> impl Iterator<Item = (NodeId, &Node)> {
        self.nodes.iter().enumerate().map(|(i, n)| (i as NodeId, n))
    }
    pub fn len(&self) -> usize {
        self.nodes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }
    pub fn lookup_oid(&self, oid: &Oid) -> Option<NodeId> {
        self.by_oid.get(oid).copied()
    }
    pub fn lookup_name(&self, name: &str) -> Option<NodeId> {
        self.by_name.get(name).and_then(|v| v.first()).copied()
    }

    /// The deepest named node that is a prefix of `oid`, with the remaining arcs.
    pub fn closest<'a>(&self, oid: &'a Oid) -> Option<(NodeId, &'a [u32])> {
        let arcs = oid.arcs();
        for len in (1..=arcs.len()).rev() {
            if let Some(&id) = self.by_oid.get(&Oid(arcs[..len].to_vec()))
                && self.nodes[id as usize].is_named()
            {
                return Some((id, &arcs[len..]));
            }
        }
        None
    }

    /// Symbolic form such as `ifDescr.3`; numeric if nothing matches.
    pub fn format_oid(&self, oid: &Oid) -> String {
        match self.closest(oid) {
            Some((id, rest)) => {
                let mut s = self.nodes[id as usize].name.clone();
                for a in rest {
                    s.push('.');
                    s.push_str(&a.to_string());
                }
                s
            }
            None => oid.to_string(),
        }
    }

    /// Accepts `1.3.6.1.2.1.1.1.0`, `sysDescr`, `sysDescr.0` and `SNMPv2-MIB::sysDescr.0`.
    pub fn parse_oid(&self, text: &str) -> Result<Oid, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("enter an OID or object name".into());
        }
        if text.trim_start_matches('.').starts_with(|c: char| c.is_ascii_digit()) {
            return text.parse();
        }
        let (module, rest) = match text.split_once("::") {
            Some((m, r)) => (Some(m), r),
            None => (None, text),
        };
        let (name, suffix) = match rest.split_once('.') {
            Some((n, s)) => (n, Some(s)),
            None => (rest, None),
        };
        let ids = self.by_name.get(name).ok_or_else(|| format!("unknown object name '{name}'"))?;
        let id = ids
            .iter()
            .copied()
            .find(|id| module.is_none_or(|m| self.nodes[*id as usize].module == m))
            .ok_or_else(|| format!("'{name}' is not defined in {}", module.unwrap_or_default()))?;
        let mut oid = self.nodes[id as usize].oid.clone();
        if let Some(s) = suffix {
            let extra: Oid = s.parse()?;
            oid.0.extend(extra.0);
        }
        Ok(oid)
    }

    /// The object definition that governs an instance OID (e.g. `ifDescr` for `ifDescr.3`).
    pub fn object_for(&self, oid: &Oid) -> Option<&Node> {
        self.closest(oid).map(|(id, _)| &self.nodes[id as usize])
    }

    /// Column nodes of a table, in column order.
    pub fn table_columns(&self, table: NodeId) -> Vec<NodeId> {
        let Some(row) = self.nodes[table as usize].children.iter().copied().find(|c| self.nodes[*c as usize].kind == NodeKind::Row) else {
            return Vec::new();
        };
        self.nodes[row as usize].children.clone()
    }

    /// Formats a value using the syntax of the object that owns `oid`.
    pub fn format_value(&self, oid: &Oid, value: &Value) -> String {
        let syntax = self.object_for(oid).and_then(|n| n.syntax.as_ref());
        match (value, syntax) {
            (Value::Integer(v), Some(s)) => match s.enums.iter().find(|(_, n)| n == v) {
                Some((label, _)) => format!("{label}({v})"),
                None => v.to_string(),
            },
            (Value::OctetString(b), Some(s)) if s.base == "BITS" => {
                let mut set = Vec::new();
                for (i, byte) in b.iter().enumerate() {
                    for bit in 0..8 {
                        if byte & (0x80 >> bit) != 0 {
                            let n = (i * 8 + bit) as i64;
                            set.push(match s.enums.iter().find(|(_, v)| *v == n) {
                                Some((label, _)) => format!("{label}({n})"),
                                None => n.to_string(),
                            });
                        }
                    }
                }
                if set.is_empty() { "(none)".into() } else { set.join(", ") }
            }
            (Value::OctetString(b), Some(s)) => match s.hint.as_deref() {
                Some(h) if h.starts_with("2d-1d-1d") => format_date_and_time(b).unwrap_or_else(|| hex(b, " ")),
                Some(h) if h.contains('x') => hex(b, if h.contains('-') { "-" } else { ":" }),
                Some(h) if h.contains('a') || h.contains('t') => String::from_utf8_lossy(b).trim_end_matches('\0').to_string(),
                Some(h) if h.contains('d') && b.len() <= 16 => b.iter().map(|x| x.to_string()).collect::<Vec<_>>().join("."),
                _ => format_plain(value),
            },
            (Value::Oid(o), _) => self.format_oid(o),
            _ => format_plain(value),
        }
    }
}

fn resolve_syntax(s: &Syntax, module: usize, types: &HashMap<&str, Vec<(usize, &TypeDef)>>) -> ResolvedSyntax {
    let mut out = ResolvedSyntax {
        declared: match (&s.sequence_of, &s.constraint) {
            (Some(inner), _) => format!("SEQUENCE OF {inner}"),
            (None, Some(c)) => format!("{} {c}", s.name),
            (None, None) => s.name.clone(),
        },
        base: s.name.clone(),
        enums: s.enums.clone(),
        hint: None,
    };
    let mut current = s.name.clone();
    for _ in 0..12 {
        let found = types.get(current.as_str()).and_then(|v| v.iter().find(|(m, _)| *m == module).or(v.first()));
        match found {
            Some((_, t)) => {
                if out.enums.is_empty() {
                    out.enums = t.syntax.enums.clone();
                }
                if out.hint.is_none() {
                    out.hint = t.display_hint.clone();
                }
                if t.syntax.name == current {
                    break;
                }
                current = t.syntax.name.clone();
                out.base = current.clone();
            }
            None => {
                if let Some((base, hint, enums)) = builtin_type(&current) {
                    out.base = base.to_string();
                    if out.hint.is_none() {
                        out.hint = hint.map(str::to_string);
                    }
                    if out.enums.is_empty() {
                        out.enums = enums.iter().map(|(l, n)| (l.to_string(), *n)).collect();
                    }
                }
                break;
            }
        }
    }
    out
}

/// Collapses the indentation MIB authors put inside DESCRIPTION strings.
fn clean_description(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut blank = false;
    for line in s.lines() {
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        if line.is_empty() {
            blank = !out.is_empty();
            continue;
        }
        if blank {
            out.push_str("\n\n");
        } else if !out.is_empty() {
            out.push(' ');
        }
        blank = false;
        out.push_str(&line);
    }
    out
}

fn hex(b: &[u8], sep: &str) -> String {
    b.iter().map(|x| format!("{x:02X}")).collect::<Vec<_>>().join(sep)
}

fn format_date_and_time(b: &[u8]) -> Option<String> {
    if b.len() != 8 && b.len() != 11 {
        return None;
    }
    let year = u16::from_be_bytes([b[0], b[1]]);
    let mut s = format!("{year}-{:02}-{:02} {:02}:{:02}:{:02}.{}", b[2], b[3], b[4], b[5], b[6], b[7]);
    if b.len() == 11 {
        s.push_str(&format!(" {}{:02}:{:02}", b[8] as char, b[9], b[10]));
    }
    Some(s)
}

pub fn format_timeticks(t: u32) -> String {
    let (days, rem) = (t / 8_640_000, t % 8_640_000);
    let (h, m, s, cs) = (rem / 360_000, rem / 6000 % 60, rem / 100 % 60, rem % 100);
    if days > 0 { format!("{days}d {h}:{m:02}:{s:02}.{cs:02}") } else { format!("{h}:{m:02}:{s:02}.{cs:02}") }
}

/// Formats a value without MIB knowledge.
pub fn format_plain(value: &Value) -> String {
    match value {
        Value::Integer(v) => v.to_string(),
        Value::OctetString(b) => {
            let trimmed = match b.iter().rposition(|x| *x != 0) {
                Some(last) => &b[..=last],
                None => &b[..0],
            };
            let texty = |s: &str| {
                let ascii = s.chars().filter(|c| c.is_ascii()).count();
                s.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) && ascii * 2 >= s.chars().count()
            };
            match std::str::from_utf8(trimmed) {
                Ok(s) if !s.is_empty() && texty(s) => s.to_string(),
                _ if b.is_empty() => String::new(),
                _ => hex(b, " "),
            }
        }
        Value::Null => "NULL".into(),
        Value::Oid(o) => o.to_string(),
        Value::IpAddress(a) => format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]),
        Value::Counter32(v) | Value::Gauge32(v) => v.to_string(),
        Value::TimeTicks(v) => format!("{} ({v})", format_timeticks(*v)),
        Value::Opaque(b) => hex(b, " "),
        Value::Counter64(v) => v.to_string(),
        Value::NoSuchObject => "No such object".into(),
        Value::NoSuchInstance => "No such instance".into(),
        Value::EndOfMibView => "End of MIB view".into(),
    }
}

/// Value types offered when composing a SET.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetType {
    Integer,
    String,
    HexString,
    Oid,
    IpAddress,
    Counter32,
    Gauge32,
    TimeTicks,
    Counter64,
}

impl SetType {
    pub const ALL: [SetType; 9] = [
        Self::Integer,
        Self::String,
        Self::HexString,
        Self::Oid,
        Self::IpAddress,
        Self::Gauge32,
        Self::Counter32,
        Self::TimeTicks,
        Self::Counter64,
    ];
    pub fn label(self) -> &'static str {
        match self {
            Self::Integer => "Integer",
            Self::String => "String",
            Self::HexString => "Hex string",
            Self::Oid => "OID",
            Self::IpAddress => "IP address",
            Self::Counter32 => "Counter32",
            Self::Gauge32 => "Gauge32 / Unsigned32",
            Self::TimeTicks => "TimeTicks",
            Self::Counter64 => "Counter64",
        }
    }
}

impl MibView {
    /// Best guess at the SET type for an object, from its base syntax.
    pub fn set_type_for(&self, oid: &Oid) -> SetType {
        let base = self.object_for(oid).and_then(|n| n.syntax.as_ref()).map(|s| s.base.as_str()).unwrap_or("");
        match base {
            "INTEGER" | "Integer32" => SetType::Integer,
            "Unsigned32" | "Gauge32" | "Gauge" => SetType::Gauge32,
            "Counter32" | "Counter" => SetType::Counter32,
            "Counter64" => SetType::Counter64,
            "TimeTicks" => SetType::TimeTicks,
            "IpAddress" | "NetworkAddress" => SetType::IpAddress,
            "OBJECT IDENTIFIER" => SetType::Oid,
            _ => SetType::String,
        }
    }

    /// Parses user input for a SET. Integers also accept enumeration labels.
    pub fn parse_value(&self, oid: &Oid, ty: SetType, text: &str) -> Result<Value, String> {
        let t = text.trim();
        let num = |max: u64| -> Result<u64, String> {
            t.parse::<u64>().ok().filter(|v| *v <= max).ok_or_else(|| format!("'{t}' is not a number between 0 and {max}"))
        };
        Ok(match ty {
            SetType::Integer => {
                if let Ok(v) = t.parse::<i64>() {
                    Value::Integer(v)
                } else {
                    let label = t.split('(').next().unwrap_or(t).trim();
                    let enums = self.object_for(oid).and_then(|n| n.syntax.as_ref()).map(|s| s.enums.as_slice()).unwrap_or(&[]);
                    match enums.iter().find(|(l, _)| l.eq_ignore_ascii_case(label)) {
                        Some((_, v)) => Value::Integer(*v),
                        None => return Err(format!("'{t}' is not an integer or a known enumeration label")),
                    }
                }
            }
            SetType::String => Value::OctetString(text.as_bytes().to_vec()),
            SetType::HexString => {
                let digits: String = t.chars().filter(|c| c.is_ascii_hexdigit()).collect();
                let junk = t.chars().any(|c| !c.is_ascii_hexdigit() && !matches!(c, ' ' | ':' | '-'));
                if junk || !digits.len().is_multiple_of(2) {
                    return Err("enter pairs of hex digits, e.g. 00:1A:2B".into());
                }
                Value::OctetString((0..digits.len()).step_by(2).map(|i| u8::from_str_radix(&digits[i..i + 2], 16).unwrap()).collect())
            }
            SetType::Oid => Value::Oid(self.parse_oid(t)?),
            SetType::IpAddress => {
                Value::IpAddress(t.parse::<std::net::Ipv4Addr>().map_err(|_| format!("'{t}' is not an IPv4 address"))?.octets())
            }
            SetType::Counter32 => Value::Counter32(num(u32::MAX as u64)? as u32),
            SetType::Gauge32 => Value::Gauge32(num(u32::MAX as u64)? as u32),
            SetType::TimeTicks => Value::TimeTicks(num(u32::MAX as u64)? as u32),
            SetType::Counter64 => Value::Counter64(num(u64::MAX)?),
        })
    }
}
