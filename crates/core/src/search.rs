//! Fuzzy, ranked search over the objects of a [`MibView`].

use nucleo_matcher::pattern::{Atom, AtomKind, CaseMatching, Normalization};
use nucleo_matcher::{Config, Matcher, Utf32Str};

use crate::mib::{MibView, NodeId};

struct Entry {
    node: NodeId,
    name: String,
    name_lower: String,
    oid: String,
    module_lower: String,
    description_lower: String,
}

pub struct SearchIndex {
    entries: Vec<Entry>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MatchedOn {
    Name,
    Oid,
    Module,
    Description,
}

#[derive(Clone, Copy, Debug)]
pub struct SearchHit {
    pub node: NodeId,
    pub score: u32,
    /// The field that contributed most to the score.
    pub matched: MatchedOn,
}

fn is_oid_token(t: &str) -> bool {
    let t = t.trim_start_matches('.');
    !t.is_empty() && t.contains('.') && t.chars().all(|c| c.is_ascii_digit() || c == '.')
}

impl SearchIndex {
    pub fn build(view: &MibView) -> SearchIndex {
        let entries = view
            .nodes()
            .filter(|(id, n)| n.is_named() && !view.is_hidden(*id))
            .map(|(id, n)| Entry {
                node: id,
                name: n.name.clone(),
                name_lower: n.name.to_lowercase(),
                oid: n.oid.to_string(),
                module_lower: n.module.to_lowercase(),
                description_lower: n.description.to_lowercase(),
            })
            .collect();
        SearchIndex { entries }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Every whitespace-separated term must match an object's name, OID,
    /// module or description. Results are ordered best first.
    pub fn search(&self, query: &str, limit: usize) -> Vec<SearchHit> {
        let tokens: Vec<String> = query.split_whitespace().map(|t| t.to_lowercase()).collect();
        if tokens.is_empty() {
            return Vec::new();
        }
        let atoms: Vec<Option<Atom>> = tokens
            .iter()
            .map(|t| (!is_oid_token(t)).then(|| Atom::new(t, CaseMatching::Ignore, Normalization::Smart, AtomKind::Fuzzy, false)))
            .collect();
        let mut matcher = Matcher::new(Config::DEFAULT);
        let mut buf = Vec::new();
        let mut hits = Vec::new();
        'entries: for e in &self.entries {
            let mut total = 0u32;
            let mut best = (0u32, MatchedOn::Name);
            for (token, atom) in tokens.iter().zip(&atoms) {
                let mut score = (0u32, MatchedOn::Name);
                macro_rules! consider {
                    ($s:expr, $on:expr) => {{
                        let s: u32 = $s;
                        if s > score.0 {
                            score = (s, $on);
                        }
                    }};
                }
                match atom {
                    None => {
                        let t = token.trim_start_matches('.').trim_end_matches('.');
                        if e.oid == t {
                            consider!(20_000, MatchedOn::Oid);
                        } else if e.oid.starts_with(t) && e.oid.as_bytes().get(t.len()) == Some(&b'.') {
                            consider!(8_000u32.saturating_sub((e.oid.len() - t.len()) as u32 * 10), MatchedOn::Oid);
                        } else if t.starts_with(&e.oid) && t.as_bytes().get(e.oid.len()) == Some(&b'.') {
                            // The query is an instance or descendant of this object.
                            consider!(6_000 + e.oid.len() as u32 * 20, MatchedOn::Oid);
                        } else if e.oid.contains(t) {
                            consider!(1_000, MatchedOn::Oid);
                        }
                    }
                    Some(atom) => {
                        if e.name_lower == *token {
                            consider!(12_000, MatchedOn::Name);
                        } else if e.name_lower.starts_with(token.as_str()) {
                            consider!(6_000u32.saturating_sub(e.name.len() as u32), MatchedOn::Name);
                        } else if e.name_lower.contains(token.as_str()) {
                            consider!(4_000u32.saturating_sub(e.name.len() as u32), MatchedOn::Name);
                        } else if let Some(s) = atom.score(Utf32Str::new(&e.name, &mut buf), &mut matcher) {
                            consider!(500 + (s as u32).min(2_000), MatchedOn::Name);
                        }
                        if e.module_lower.contains(token.as_str()) {
                            consider!(900, MatchedOn::Module);
                        }
                        if score.0 < 700
                            && let Some(pos) = e.description_lower.find(token.as_str())
                        {
                            let boundary = pos == 0 || !e.description_lower.as_bytes()[pos - 1].is_ascii_alphanumeric();
                            consider!(if boundary { 700 } else { 450 }, MatchedOn::Description);
                        }
                    }
                }
                if score.0 == 0 {
                    continue 'entries;
                }
                total += score.0;
                if score.0 > best.0 {
                    best = score;
                }
            }
            hits.push(SearchHit { node: e.node, score: total, matched: best.1 });
        }
        hits.sort_by(|a, b| b.score.cmp(&a.score).then(a.node.cmp(&b.node)));
        hits.truncate(limit);
        hits
    }
}
