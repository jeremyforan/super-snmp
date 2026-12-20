//! Parser health check over a directory tree of MIB files.
//!
//! `cargo run --release -p super-snmp-core --example mibstat -- <dir> [search terms]`

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Instant;

use super_snmp_core::mib::{MibView, parser};
use super_snmp_core::search::SearchIndex;

fn collect(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let p = e.path();
        if p.is_dir() {
            collect(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let dir = args.next().expect("usage: mibstat <dir> [search terms]");
    let query: Vec<String> = args.collect();
    let mut files = Vec::new();
    collect(dir.as_ref(), &mut files);
    files.sort();

    let start = Instant::now();
    let mut modules = BTreeMap::new();
    let (mut empty, mut defs, mut issues) = (Vec::new(), 0, Vec::new());
    for f in &files {
        let text = String::from_utf8_lossy(&std::fs::read(f).unwrap()).into_owned();
        let parsed = parser::parse(&text);
        if parsed.is_empty() {
            empty.push(f.display().to_string());
        }
        for m in parsed {
            defs += m.defs.len();
            for i in &m.issues {
                issues.push(format!("{}:{} {}", f.display(), i.line, i.message));
            }
            modules.insert(m.name.clone(), Arc::new(m));
        }
    }
    println!("parsed {} files -> {} modules, {defs} definitions in {:?}", files.len(), modules.len(), start.elapsed());
    println!("files with no module: {}", empty.len());
    for e in empty.iter().take(15) {
        println!("  {e}");
    }
    println!("parse issues: {}", issues.len());
    for i in issues.iter().take(40) {
        println!("  {i}");
    }

    let start = Instant::now();
    let all: Vec<_> = modules.values().cloned().collect();
    let view = MibView::build(&all);
    println!("view: {} nodes in {:?}; {} resolution issues", view.len(), start.elapsed(), view.issues.len());
    for i in view.issues.iter().filter(|i| i.contains("could not be placed")).take(25) {
        println!("  {i}");
    }
    let start = Instant::now();
    let index = SearchIndex::build(&view);
    println!("index: {} entries in {:?}", index.len(), start.elapsed());
    if !query.is_empty() {
        let q = query.join(" ");
        let start = Instant::now();
        let hits = index.search(&q, 12);
        println!("search '{q}' took {:?}", start.elapsed());
        for h in hits {
            let n = view.node(h.node);
            println!("  {:>6} {:<40} {:<28} {} [{:?}]", h.score, n.name, n.module, n.oid, h.matched);
        }
    }
}
