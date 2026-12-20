//! Blocking SNMP client over UDP. Callers run it on a worker thread.

use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use crate::oid::Oid;
use crate::pdu::{self, Pdu, PduType, Value, VarBind, error_status_name};
use crate::v3::{Usm, V3Error, V3Params, usm_stats_name};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Credentials {
    V1 { community: String },
    V2c { community: String },
    V3(V3Params),
}

#[derive(Clone, Debug)]
pub struct Target {
    /// Host name or IP address, without the port.
    pub host: String,
    pub port: u16,
    pub credentials: Credentials,
    pub timeout: Duration,
    pub retries: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnmpError {
    Io(String),
    /// No response after all retries.
    Timeout,
    Protocol(String),
    /// The agent answered with a non-zero error-status.
    Agent {
        status: i32,
        index: i32,
    },
    /// SNMPv3 security failure, local or reported by the agent.
    Security(String),
    Cancelled,
}

impl std::fmt::Display for SnmpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SnmpError::Io(m) => write!(f, "network error: {m}"),
            SnmpError::Timeout => f.write_str("no response (timeout)"),
            SnmpError::Protocol(m) => write!(f, "protocol error: {m}"),
            SnmpError::Agent { status, index } => {
                write!(f, "agent returned {} (error-index {index})", error_status_name(*status))
            }
            SnmpError::Security(m) => write!(f, "SNMPv3 security error: {m}"),
            SnmpError::Cancelled => f.write_str("cancelled"),
        }
    }
}
impl std::error::Error for SnmpError {}

impl From<std::io::Error> for SnmpError {
    fn from(e: std::io::Error) -> Self {
        SnmpError::Io(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, SnmpError>;

pub struct Session {
    socket: UdpSocket,
    target: Target,
    usm: Option<Usm>,
    next_id: i32,
    /// Max-repetitions used by `walk` on v2c and v3.
    pub bulk_size: u32,
}

impl Session {
    pub fn open(target: Target) -> Result<Session> {
        let addr: SocketAddr = (target.host.as_str(), target.port)
            .to_socket_addrs()
            .map_err(|e| SnmpError::Io(format!("cannot resolve '{}': {e}", target.host)))?
            .next()
            .ok_or_else(|| SnmpError::Io(format!("'{}' did not resolve to an address", target.host)))?;
        let bind = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" };
        let socket = UdpSocket::bind(bind)?;
        socket.connect(addr)?;
        let usm = match &target.credentials {
            Credentials::V3(p) => Some(Usm::new(p.clone())),
            _ => None,
        };
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        };
        Ok(Session { socket, target, usm, next_id: (seed & 0x3fff_ffff) as i32, bulk_size: 25 })
    }

    pub fn is_v1(&self) -> bool {
        matches!(self.target.credentials, Credentials::V1 { .. })
    }

    fn id(&mut self) -> i32 {
        self.next_id = if self.next_id >= 0x7fff_fff0 { 1 } else { self.next_id + 1 };
        self.next_id
    }

    /// Sends `payload` and waits for a datagram accepted by `accept`,
    /// retransmitting on timeout.
    fn exchange<T>(&mut self, payload: &[u8], mut accept: impl FnMut(&mut Self, &[u8]) -> Option<T>) -> Result<T> {
        let mut buf = vec![0u8; 65535];
        for _ in 0..=self.target.retries {
            self.socket.send(payload)?;
            let deadline = Instant::now() + self.target.timeout;
            loop {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                self.socket.set_read_timeout(Some(left))?;
                match self.socket.recv(&mut buf) {
                    Ok(n) => {
                        let data = buf[..n].to_vec();
                        if let Some(v) = accept(self, &data) {
                            return Ok(v);
                        }
                    }
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                        break;
                    }
                    // ICMP port unreachable surfaces as ConnectionRefused on some platforms.
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                        return Err(SnmpError::Io("connection refused (nothing is listening on that port)".into()));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => break,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Err(SnmpError::Timeout)
    }

    fn discover(&mut self) -> Result<()> {
        let (msg_id, req_id) = (self.id(), self.id());
        let probe = self.usm.as_ref().unwrap().discovery_message(msg_id, req_id);
        self.exchange(&probe, |s, data| {
            let usm = s.usm.as_mut().unwrap();
            let inc = usm.decode(data).ok()?;
            if inc.msg_id != msg_id || inc.engine_id.is_empty() {
                return None;
            }
            usm.set_engine(&inc.engine_id, inc.boots, inc.time);
            Some(())
        })
    }

    fn request(&mut self, mut pdu: Pdu) -> Result<Pdu> {
        pdu.request_id = self.id();
        let request_id = pdu.request_id;
        let response = match self.target.credentials.clone() {
            Credentials::V1 { community } | Credentials::V2c { community } => {
                let version = if self.is_v1() { 0 } else { 1 };
                let msg = pdu::encode_community_message(version, community.as_bytes(), &pdu);
                self.exchange(&msg, |_, data| {
                    let (_, _, resp) = pdu::decode_community_message(data).ok()?;
                    (resp.request_id == request_id && resp.ptype == PduType::Response).then_some(resp)
                })?
            }
            Credentials::V3(_) => {
                if self.usm.as_ref().unwrap().engine_id.is_empty() {
                    self.discover()?;
                }
                let mut resynced = false;
                loop {
                    let msg_id = self.id();
                    let msg = self.usm.as_mut().unwrap().encode(msg_id, &pdu);
                    let outcome: std::result::Result<_, SnmpError> = self.exchange(&msg, |s, data| {
                        let usm = s.usm.as_mut().unwrap();
                        match usm.decode(data) {
                            Ok(inc) if inc.msg_id == msg_id => Some(Ok(inc)),
                            Ok(_) => None,
                            Err(V3Error::Security(m)) => Some(Err(SnmpError::Security(m))),
                            Err(V3Error::Ber(_)) => None,
                        }
                    })?;
                    let inc = outcome?;
                    if inc.pdu.ptype == PduType::Report {
                        let reason = inc.pdu.varbinds.first().and_then(|vb| usm_stats_name(&vb.oid));
                        if reason == Some("not in time window") && !resynced {
                            self.usm.as_mut().unwrap().set_time(inc.boots, inc.time);
                            resynced = true;
                            continue;
                        }
                        return Err(SnmpError::Security(
                            reason.unwrap_or("the agent rejected the request with an unrecognised report").to_string(),
                        ));
                    }
                    if self.usm.as_ref().unwrap().uses_auth() && !inc.authenticated {
                        return Err(SnmpError::Security("the agent sent an unauthenticated response".into()));
                    }
                    if inc.pdu.request_id != request_id {
                        return Err(SnmpError::Protocol("response request-id mismatch".into()));
                    }
                    break inc.pdu;
                }
            }
        };
        if response.error_status != 0 {
            return Err(SnmpError::Agent { status: response.error_status, index: response.error_index });
        }
        Ok(response)
    }

    pub fn get(&mut self, oids: &[Oid]) -> Result<Vec<VarBind>> {
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        Ok(self.request(Pdu::request(PduType::Get, 0, vbs))?.varbinds)
    }

    pub fn get_next(&mut self, oids: &[Oid]) -> Result<Vec<VarBind>> {
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        Ok(self.request(Pdu::request(PduType::GetNext, 0, vbs))?.varbinds)
    }

    pub fn get_bulk(&mut self, non_repeaters: u32, max_repetitions: u32, oids: &[Oid]) -> Result<Vec<VarBind>> {
        if self.is_v1() {
            return Err(SnmpError::Protocol("GETBULK is not available in SNMPv1".into()));
        }
        let vbs = oids.iter().cloned().map(VarBind::null).collect();
        let mut pdu = Pdu::request(PduType::GetBulk, 0, vbs);
        pdu.error_status = non_repeaters as i32;
        pdu.error_index = max_repetitions as i32;
        Ok(self.request(pdu)?.varbinds)
    }

    pub fn set(&mut self, varbinds: Vec<VarBind>) -> Result<Vec<VarBind>> {
        Ok(self.request(Pdu::request(PduType::Set, 0, varbinds))?.varbinds)
    }

    /// Walks the subtree under `root`, calling `on_row` for each varbind.
    /// If the subtree is empty, falls back to a GET of `root` itself, so that
    /// walking a scalar instance still returns it. Returns the row count.
    pub fn walk(&mut self, root: &Oid, cancel: &AtomicBool, mut on_row: impl FnMut(VarBind)) -> Result<usize> {
        let mut current = root.clone();
        let mut count = 0usize;
        'outer: loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(SnmpError::Cancelled);
            }
            let batch = if self.is_v1() {
                match self.get_next(std::slice::from_ref(&current)) {
                    // v1 signals the end of the MIB with noSuchName.
                    Err(SnmpError::Agent { status: 2, .. }) => break,
                    other => other?,
                }
            } else {
                self.get_bulk(0, self.bulk_size, std::slice::from_ref(&current))?
            };
            if batch.is_empty() {
                break;
            }
            for vb in batch {
                if vb.value == Value::EndOfMibView || !vb.oid.starts_with(root) || vb.oid == *root {
                    break 'outer;
                }
                if vb.oid <= current {
                    return Err(SnmpError::Protocol(format!("agent returned a non-increasing OID ({} after {})", vb.oid, current)));
                }
                current = vb.oid.clone();
                count += 1;
                on_row(vb);
            }
        }
        if count == 0
            && let Ok(vbs) = self.get(std::slice::from_ref(root))
        {
            for vb in vbs.into_iter().filter(|vb| !vb.value.is_exception()) {
                count += 1;
                on_row(vb);
            }
        }
        Ok(count)
    }
}
