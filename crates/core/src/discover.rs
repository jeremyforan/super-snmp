//! Finding SNMP devices on a network: probe a list of IPv4 addresses with one
//! or more sets of credentials and report the ones that answer.

use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use crate::client::{Credentials, Session, SnmpError, Target};
use crate::oid::Oid;
use crate::pdu::Value;

/// The most addresses one scan may cover (a /20).
pub const MAX_ADDRESSES: usize = 4096;

const SYS_DESCR: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 1, 0];
const SYS_OBJECT_ID: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 2, 0];
const SYS_NAME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 5, 0];

/// Turns what the user typed into addresses. Accepts, separated by commas or
/// spaces: one address, a CIDR block (`192.168.1.0/24`), and a range
/// (`10.0.0.10-10.0.0.50` or `10.0.0.10-50`).
pub fn parse_ranges(spec: &str) -> Result<Vec<Ipv4Addr>, String> {
    let ip = |s: &str| s.parse::<Ipv4Addr>().map_err(|_| format!("'{s}' is not an IPv4 address"));
    let mut out: Vec<Ipv4Addr> = Vec::new();
    let push = |first: u32, last: u32, out: &mut Vec<Ipv4Addr>| -> Result<(), String> {
        if last < first {
            return Err("a range must run from the lower address to the higher one".into());
        }
        if (last - first) as usize + out.len() >= MAX_ADDRESSES {
            return Err(format!("that is more than {MAX_ADDRESSES} addresses; scan a smaller range"));
        }
        out.extend((first..=last).map(Ipv4Addr::from));
        Ok(())
    };
    for part in spec.split([',', ' ', ';', '\n']).map(str::trim).filter(|p| !p.is_empty()) {
        if let Some((base, bits)) = part.split_once('/') {
            let bits: u32 = bits.parse().ok().filter(|b| *b <= 32).ok_or_else(|| format!("'{part}' has an invalid prefix length"))?;
            let mask = if bits == 0 { 0 } else { u32::MAX << (32 - bits) };
            let network = u32::from(ip(base)?) & mask;
            let last = network | !mask;
            // A block's first and last addresses are the network and broadcast addresses.
            if bits <= 30 { push(network + 1, last - 1, &mut out)? } else { push(network, last, &mut out)? }
        } else if let Some((first, last)) = part.split_once('-') {
            let first = ip(first.trim())?;
            let last = last.trim();
            let last = match last.parse::<u8>() {
                Ok(octet) => {
                    let o = first.octets();
                    Ipv4Addr::new(o[0], o[1], o[2], octet)
                }
                Err(_) => ip(last)?,
            };
            push(first.into(), last.into(), &mut out)?;
        } else {
            let one = ip(part)?;
            push(one.into(), one.into(), &mut out)?;
        }
    }
    if out.is_empty() {
        return Err("enter a network such as 192.168.1.0/24".into());
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// This computer's main IPv4 address. Connecting a UDP socket picks the
/// outgoing interface without sending anything.
pub fn local_address() -> Option<Ipv4Addr> {
    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    socket.connect("192.0.2.1:9").ok()?;
    match socket.local_addr().ok()?.ip() {
        std::net::IpAddr::V4(a) if !a.is_loopback() && !a.is_unspecified() => Some(a),
        _ => None,
    }
}

/// The /24 around this computer's main address, as a starting suggestion.
pub fn local_subnet() -> Option<String> {
    let o = local_address()?.octets();
    Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]))
}

/// One way of asking: credentials and the port to ask on.
#[derive(Clone, Debug)]
pub struct Probe {
    pub credentials: Credentials,
    pub port: u16,
}

/// A device that answered.
#[derive(Clone, Debug)]
pub struct Found {
    pub address: Ipv4Addr,
    /// Index into the probes of the one that worked.
    pub probe: usize,
    pub sys_descr: String,
    pub sys_object_id: Option<Oid>,
    pub sys_name: String,
    pub elapsed: Duration,
}

pub enum Progress {
    Found(Found),
    /// Addresses finished so far.
    Done(usize),
}

fn text(value: Option<Value>) -> String {
    match value {
        Some(Value::OctetString(b)) => String::from_utf8_lossy(&b).trim().to_string(),
        _ => String::new(),
    }
}

/// Asks one address, trying each probe in turn until one is answered.
pub fn probe_one(address: Ipv4Addr, probes: &[Probe], timeout: Duration, cancel: &AtomicBool) -> Option<Found> {
    let oids = [Oid::new(SYS_DESCR), Oid::new(SYS_OBJECT_ID), Oid::new(SYS_NAME)];
    for (i, p) in probes.iter().enumerate() {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        let target = Target { host: address.to_string(), port: p.port, credentials: p.credentials.clone(), timeout, retries: 0 };
        let Ok(mut session) = Session::open(target) else { continue };
        let start = Instant::now();
        let values: Vec<Option<Value>> = match session.get(&oids) {
            Ok(vbs) => {
                let mut v: Vec<Option<Value>> = vbs.into_iter().map(|vb| Some(vb.value)).collect();
                v.resize(3, None);
                v
            }
            // It answered, which is what matters; SNMPv1 fails the whole request if one object is missing.
            Err(SnmpError::Agent { .. }) => {
                let descr = session.get(&oids[..1]).ok().and_then(|v| v.into_iter().next()).map(|vb| vb.value);
                vec![descr, None, None]
            }
            Err(_) => continue,
        };
        let elapsed = start.elapsed();
        let mut values = values.into_iter();
        let sys_descr = text(values.next().flatten());
        let sys_object_id = match values.next().flatten() {
            Some(Value::Oid(o)) => Some(o),
            _ => None,
        };
        let sys_name = text(values.next().flatten());
        return Some(Found { address, probe: i, sys_descr, sys_object_id, sys_name, elapsed });
    }
    None
}

/// Probes every address, many at a time, reporting as it goes. Returns when
/// all are done or `cancel` is set.
pub fn scan(addresses: &[Ipv4Addr], probes: &[Probe], timeout: Duration, cancel: &AtomicBool, mut report: impl FnMut(Progress)) {
    let next = AtomicUsize::new(0);
    let (tx, rx) = mpsc::channel::<Option<Found>>();
    let workers = addresses.len().clamp(1, 64);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            let (tx, next) = (tx.clone(), &next);
            scope.spawn(move || {
                loop {
                    let i = next.fetch_add(1, Ordering::Relaxed);
                    if i >= addresses.len() || cancel.load(Ordering::Relaxed) {
                        return;
                    }
                    if tx.send(probe_one(addresses[i], probes, timeout, cancel)).is_err() {
                        return;
                    }
                }
            });
        }
        drop(tx);
        let mut done = 0;
        for found in rx {
            done += 1;
            if let Some(f) = found {
                report(Progress::Found(f));
            }
            report(Progress::Done(done));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(spec: &str) -> Vec<String> {
        parse_ranges(spec).unwrap().iter().map(|a| a.to_string()).collect()
    }

    #[test]
    fn parses_blocks_ranges_and_single_addresses() {
        let block = parse_ranges("192.168.1.0/24").unwrap();
        assert_eq!((block.len(), block[0].to_string(), block[253].to_string()), (254, "192.168.1.1".into(), "192.168.1.254".into()));
        assert_eq!(list("10.0.0.9/30"), ["10.0.0.9", "10.0.0.10"]);
        assert_eq!(list("10.0.0.4/31"), ["10.0.0.4", "10.0.0.5"]);
        assert_eq!(
            list("10.0.0.250-10.0.1.1"),
            ["10.0.0.250", "10.0.0.251", "10.0.0.252", "10.0.0.253", "10.0.0.254", "10.0.0.255", "10.0.1.0", "10.0.1.1"]
        );
        assert_eq!(list("10.1.1.8-10, 10.1.1.9 10.1.1.1"), ["10.1.1.1", "10.1.1.8", "10.1.1.9", "10.1.1.10"]);
        assert!(parse_ranges("10.0.0.0/8").unwrap_err().contains("more than"));
        assert!(parse_ranges("10.0.0.9-10.0.0.1").is_err());
        assert!(parse_ranges("switch.local").is_err());
        assert!(parse_ranges("  ").is_err());
    }
}
