//! Minimal BER encoder/decoder covering what SNMP uses.

use crate::oid::Oid;

pub const INTEGER: u8 = 0x02;
pub const OCTET_STRING: u8 = 0x04;
pub const NULL: u8 = 0x05;
pub const OBJECT_ID: u8 = 0x06;
pub const SEQUENCE: u8 = 0x30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BerError(pub String);

impl std::fmt::Display for BerError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for BerError {}

fn err<T>(m: &str) -> Result<T, BerError> {
    Err(BerError(m.to_string()))
}

pub fn encode_len(len: usize, out: &mut Vec<u8>) {
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let skip = bytes.iter().take_while(|b| **b == 0).count();
        out.push(0x80 | (bytes.len() - skip) as u8);
        out.extend_from_slice(&bytes[skip..]);
    }
}

pub fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    encode_len(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

/// Number of header bytes (tag + length) for a content of `len` bytes.
pub fn header_len(len: usize) -> usize {
    let mut v = Vec::new();
    encode_len(len, &mut v);
    1 + v.len()
}

pub fn int(tag: u8, v: i64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let mut start = 0;
    while start < 7 && ((bytes[start] == 0x00 && bytes[start + 1] & 0x80 == 0) || (bytes[start] == 0xff && bytes[start + 1] & 0x80 != 0)) {
        start += 1;
    }
    tlv(tag, &bytes[start..])
}

pub fn uint(tag: u8, v: u64) -> Vec<u8> {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count().min(7);
    let mut content = Vec::with_capacity(9);
    if bytes[skip] & 0x80 != 0 {
        content.push(0);
    }
    content.extend_from_slice(&bytes[skip..]);
    tlv(tag, &content)
}

pub fn oid(o: &Oid) -> Vec<u8> {
    let arcs = o.arcs();
    let mut content = Vec::with_capacity(arcs.len() + 1);
    let (first, rest): (u64, &[u32]) = match arcs.len() {
        0 => (0, &[]),
        1 => (arcs[0] as u64 * 40, &[]),
        _ => (arcs[0] as u64 * 40 + arcs[1] as u64, &arcs[2..]),
    };
    base128(first, &mut content);
    for a in rest {
        base128(*a as u64, &mut content);
    }
    tlv(OBJECT_ID, &content)
}

fn base128(mut v: u64, out: &mut Vec<u8>) {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = (v & 0x7f) as u8 | if i == tmp.len() - 1 { 0 } else { 0x80 };
        v >>= 7;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

/// Cursor over BER-encoded bytes.
#[derive(Clone)]
pub struct Reader<'a> {
    pub buf: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf }
    }
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }
    pub fn peek_tag(&self) -> Option<u8> {
        self.buf.first().copied()
    }
    /// Reads one TLV and returns its tag and content.
    pub fn read(&mut self) -> Result<(u8, &'a [u8]), BerError> {
        if self.buf.len() < 2 {
            return err("truncated TLV");
        }
        let tag = self.buf[0];
        let first = self.buf[1];
        let (len, hdr) = if first < 0x80 {
            (first as usize, 2)
        } else {
            let n = (first & 0x7f) as usize;
            if n == 0 || n > 4 || self.buf.len() < 2 + n {
                return err("unsupported length encoding");
            }
            let len = self.buf[2..2 + n].iter().fold(0usize, |a, b| (a << 8) | *b as usize);
            (len, 2 + n)
        };
        if self.buf.len() < hdr + len {
            return err("TLV length exceeds buffer");
        }
        let content = &self.buf[hdr..hdr + len];
        self.buf = &self.buf[hdr + len..];
        Ok((tag, content))
    }
    pub fn expect(&mut self, tag: u8) -> Result<&'a [u8], BerError> {
        let (t, c) = self.read()?;
        if t != tag {
            return Err(BerError(format!("expected tag 0x{tag:02x}, found 0x{t:02x}")));
        }
        Ok(c)
    }
    pub fn seq(&mut self) -> Result<Reader<'a>, BerError> {
        Ok(Reader::new(self.expect(SEQUENCE)?))
    }
    pub fn int(&mut self) -> Result<i64, BerError> {
        parse_int(self.expect(INTEGER)?)
    }
    pub fn octets(&mut self) -> Result<&'a [u8], BerError> {
        self.expect(OCTET_STRING)
    }
}

pub fn parse_int(c: &[u8]) -> Result<i64, BerError> {
    if c.is_empty() || c.len() > 8 {
        return err("bad integer length");
    }
    let mut v: i64 = if c[0] & 0x80 != 0 { -1 } else { 0 };
    for b in c {
        v = (v << 8) | *b as i64;
    }
    Ok(v)
}

pub fn parse_uint(c: &[u8]) -> Result<u64, BerError> {
    let c = if c.len() > 1 && c[0] == 0 { &c[1..] } else { c };
    if c.is_empty() || c.len() > 8 {
        return err("bad unsigned length");
    }
    Ok(c.iter().fold(0u64, |a, b| (a << 8) | *b as u64))
}

pub fn parse_oid(c: &[u8]) -> Result<Oid, BerError> {
    let mut arcs = Vec::with_capacity(c.len() + 1);
    let mut v: u64 = 0;
    let mut first = true;
    for (i, b) in c.iter().enumerate() {
        v = (v << 7) | (*b & 0x7f) as u64;
        if v > u32::MAX as u64 * 2 {
            return err("OID component too large");
        }
        if b & 0x80 == 0 {
            if first {
                let a0 = (v / 40).min(2);
                arcs.push(a0 as u32);
                arcs.push((v - a0 * 40) as u32);
                first = false;
            } else {
                arcs.push(v.min(u32::MAX as u64) as u32);
            }
            v = 0;
        } else if i == c.len() - 1 {
            return err("truncated OID");
        }
    }
    Ok(Oid(arcs))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn integers_round_trip() {
        for v in [0i64, 1, -1, 127, 128, -128, -129, 255, 256, 65535, i32::MAX as i64, i32::MIN as i64, i64::MAX, i64::MIN] {
            let e = int(INTEGER, v);
            assert_eq!(Reader::new(&e).int().unwrap(), v, "{v}");
        }
        assert_eq!(int(INTEGER, 128), vec![2, 2, 0, 128]);
        assert_eq!(int(INTEGER, -129), vec![2, 2, 0xff, 0x7f]);
    }

    #[test]
    fn unsigned_round_trip() {
        for v in [0u64, 127, 128, 4294967295, u64::MAX] {
            let e = uint(0x46, v);
            let (_, c) = Reader::new(&e).read().unwrap();
            assert_eq!(parse_uint(c).unwrap(), v);
        }
        assert_eq!(uint(0x41, 4294967295), vec![0x41, 5, 0, 255, 255, 255, 255]);
    }

    #[test]
    fn oid_round_trip() {
        let o: Oid = "1.3.6.1.4.1.2680.1.2.7.3.2.0".parse().unwrap();
        let e = oid(&o);
        assert_eq!(e, vec![6, 13, 0x2b, 6, 1, 4, 1, 0x94, 0x78, 1, 2, 7, 3, 2, 0]);
        let (_, c) = Reader::new(&e).read().unwrap();
        assert_eq!(parse_oid(c).unwrap(), o);
        let big: Oid = "2.999.4294967295".parse().unwrap();
        let e = oid(&big);
        let (_, c) = Reader::new(&e).read().unwrap();
        assert_eq!(parse_oid(c).unwrap(), big);
    }

    #[test]
    fn long_lengths() {
        let data = vec![7u8; 300];
        let e = tlv(OCTET_STRING, &data);
        assert_eq!(&e[..4], &[4, 0x82, 0x01, 0x2c]);
        assert_eq!(Reader::new(&e).octets().unwrap(), &data[..]);
        assert!(Reader::new(&e[..100]).read().is_err());
    }
}
