use std::fmt;
use std::str::FromStr;

/// A numeric object identifier.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Debug)]
pub struct Oid(pub Vec<u32>);

impl Oid {
    pub fn new(arcs: impl Into<Vec<u32>>) -> Self {
        Oid(arcs.into())
    }
    pub fn arcs(&self) -> &[u32] {
        &self.0
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn starts_with(&self, prefix: &Oid) -> bool {
        self.0.starts_with(&prefix.0)
    }
    pub fn child(&self, arc: u32) -> Oid {
        let mut v = self.0.clone();
        v.push(arc);
        Oid(v)
    }
    pub fn join(&self, suffix: &[u32]) -> Oid {
        let mut v = self.0.clone();
        v.extend_from_slice(suffix);
        Oid(v)
    }
    pub fn parent(&self) -> Option<Oid> {
        (!self.0.is_empty()).then(|| Oid(self.0[..self.0.len() - 1].to_vec()))
    }
}

impl fmt::Display for Oid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, a) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{a}")?;
        }
        Ok(())
    }
}

impl FromStr for Oid {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, String> {
        let s = s.trim().trim_start_matches('.');
        if s.is_empty() {
            return Err("empty OID".into());
        }
        s.split('.').map(|p| p.parse::<u32>().map_err(|_| format!("invalid OID component '{p}'"))).collect::<Result<Vec<_>, _>>().map(Oid)
    }
}

impl From<&[u32]> for Oid {
    fn from(v: &[u32]) -> Self {
        Oid(v.to_vec())
    }
}
