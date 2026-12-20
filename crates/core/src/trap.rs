//! Receiving notifications: SNMPv1 traps, and v2c and v3 traps and informs.
//!
//! `Receiver::handle` does the protocol work on one datagram and is free of
//! I/O, so it is tested without a socket; `Listener` wraps it around a UDP port.

use std::collections::HashMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::{Duration, Instant, SystemTime};

use crate::ber::{self, BerError, Reader};
use crate::oid::Oid;
use crate::pdu::{self, Pdu, PduType, Value, VarBind};
use crate::v3::{self, Usm, V3Error, V3Params};

const SYS_UPTIME: [u32; 9] = [1, 3, 6, 1, 2, 1, 1, 3, 0];
const SNMP_TRAP_OID: [u32; 11] = [1, 3, 6, 1, 6, 3, 1, 1, 4, 1, 0];
/// snmpTraps: the six generic traps of SNMPv1 live under it as 1 to 6.
const SNMP_TRAPS: [u32; 9] = [1, 3, 6, 1, 6, 3, 1, 1, 5];
const USM_UNKNOWN_ENGINE_IDS: [u32; 11] = [1, 3, 6, 1, 6, 3, 15, 1, 1, 4, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Trap,
    /// A trap the sender wants acknowledged; the receiver has answered it.
    Inform,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapVersion {
    V1,
    V2c,
    V3,
}

impl TrapVersion {
    pub fn label(self) -> &'static str {
        match self {
            TrapVersion::V1 => "v1",
            TrapVersion::V2c => "v2c",
            TrapVersion::V3 => "v3",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Notification {
    pub from: SocketAddr,
    pub received: SystemTime,
    pub version: TrapVersion,
    pub kind: Kind,
    /// SNMPv3 user name; empty for v1 and v2c.
    pub user: String,
    /// The message passed SNMPv3 authentication.
    pub authenticated: bool,
    pub encrypted: bool,
    /// What happened: snmpTrapOID, or its equivalent for an SNMPv1 trap.
    pub trap_oid: Option<Oid>,
    /// The sender's sysUpTime when it happened.
    pub uptime: Option<u32>,
    /// The agent address an SNMPv1 trap names, which can differ from the
    /// sender when the trap was relayed.
    pub agent_address: Option<[u8; 4]>,
    /// The objects sent with it, without sysUpTime and snmpTrapOID.
    pub varbinds: Vec<VarBind>,
}

/// What one datagram turned out to be.
#[derive(Clone, Debug)]
pub enum Outcome {
    Notification(Box<Notification>),
    /// Something arrived that could not be accepted; the reason is for the user.
    Rejected {
        from: SocketAddr,
        reason: String,
    },
    /// Part of the protocol (such as engine discovery) or not a notification.
    Ignored,
}

/// Decodes datagrams and builds the replies informs need.
pub struct Receiver {
    users: Vec<V3Params>,
    engine_id: Vec<u8>,
    started: Instant,
    /// Key state per (user, authoritative engine); deriving keys is slow.
    usm: HashMap<(String, Vec<u8>), Usm>,
}

impl Receiver {
    /// `users` are the SNMPv3 users whose notifications are accepted.
    pub fn new(users: Vec<V3Params>) -> Receiver {
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        };
        // RFC 3411 engine ID: private format (bit 0 set), octets (format 5).
        let mut engine_id = vec![0x80, 0x00, 0x00, 0x00, 0x05];
        engine_id.extend(seed.to_be_bytes());
        Receiver { users, engine_id, started: Instant::now(), usm: HashMap::new() }
    }

    pub fn engine_id(&self) -> &[u8] {
        &self.engine_id
    }

    fn engine_time(&self) -> u32 {
        self.started.elapsed().as_secs() as u32
    }

    /// Processes one datagram. The second value is a reply to send back to `from`, if any.
    pub fn handle(&mut self, data: &[u8], from: SocketAddr) -> (Outcome, Option<Vec<u8>>) {
        let version = Reader::new(data).seq().and_then(|mut r| r.int());
        let result = match version {
            Ok(0) | Ok(1) => self.community(data, from),
            Ok(3) => self.v3(data, from),
            Ok(v) => Err(format!("unsupported SNMP version {v}")),
            Err(_) => Err("not an SNMP message".to_string()),
        };
        result.unwrap_or_else(|reason| (Outcome::Rejected { from, reason }, None))
    }

    fn community(&mut self, data: &[u8], from: SocketAddr) -> Result<(Outcome, Option<Vec<u8>>), String> {
        let bad = |e: BerError| format!("malformed message: {e}");
        let mut r = Reader::new(data).seq().map_err(bad)?;
        let version = r.int().map_err(bad)?;
        let community = r.octets().map_err(bad)?.to_vec();
        if r.peek_tag() == Some(PduType::TrapV1 as u8) {
            let (_, content) = r.read().map_err(bad)?;
            let n = v1_trap(content, from).map_err(bad)?;
            return Ok((Outcome::Notification(Box::new(n)), None));
        }
        let pdu = Pdu::decode(&mut r).map_err(bad)?;
        let kind = match pdu.ptype {
            PduType::TrapV2 => Kind::Trap,
            PduType::Inform => Kind::Inform,
            _ => return Ok((Outcome::Ignored, None)),
        };
        let reply = (kind == Kind::Inform).then(|| pdu::encode_community_message(version, &community, &response_to(&pdu)));
        let version = if version == 0 { TrapVersion::V1 } else { TrapVersion::V2c };
        Ok((Outcome::Notification(Box::new(notification(pdu, from, version, kind))), reply))
    }

    fn v3(&mut self, data: &[u8], from: SocketAddr) -> Result<(Outcome, Option<Vec<u8>>), String> {
        let header = v3::peek(data).map_err(|e| format!("malformed SNMPv3 message: {e}"))?;
        let (boots, time) = (1, self.engine_time());

        // A sender about to inform us first asks who we are.
        if header.engine_id.is_empty() {
            if !header.reportable {
                return Ok((Outcome::Ignored, None));
            }
            let mut plain = Usm::new(V3Params::default());
            let request_id = plain.decode(data).map(|m| m.pdu.request_id).unwrap_or(0);
            plain.set_engine(&self.engine_id, boots, time);
            let report = Pdu {
                ptype: PduType::Report,
                request_id,
                error_status: 0,
                error_index: 0,
                varbinds: vec![VarBind::new(Oid::new(USM_UNKNOWN_ENGINE_IDS), Value::Counter32(1))],
            };
            return Ok((Outcome::Ignored, Some(plain.encode(header.msg_id, &report))));
        }

        let Some(params) = self.users.iter().find(|u| u.username == header.user).cloned() else {
            return Err(format!(
                "SNMPv3 message from user '{}', which no connection profile defines. Add a v3 profile with that user to accept it.",
                header.user
            ));
        };
        // For a trap the sender is the authoritative engine; for an inform we are.
        let ours = header.engine_id == self.engine_id;
        let usm = self.usm.entry((header.user.clone(), header.engine_id.clone())).or_insert_with(|| Usm::new(params.clone()));
        if ours {
            usm.set_engine(&header.engine_id, boots, time);
        } else {
            usm.set_engine(&header.engine_id, header.boots, header.time);
        }
        let incoming = usm.decode(data).map_err(|e| match e {
            V3Error::Security(m) => format!("SNMPv3 message from user '{}' rejected: {m}", header.user),
            V3Error::Ber(e) => format!("malformed SNMPv3 message: {e}"),
        })?;
        if usm.uses_auth() && !incoming.authenticated {
            return Err(format!("SNMPv3 message from user '{}' rejected: it was not authenticated", header.user));
        }
        let kind = match incoming.pdu.ptype {
            PduType::TrapV2 => Kind::Trap,
            PduType::Inform => Kind::Inform,
            _ => return Ok((Outcome::Ignored, None)),
        };
        // The acknowledgement goes back in the context the inform came in; senders check that.
        let reply = (kind == Kind::Inform).then(|| {
            let response = response_to(&incoming.pdu);
            usm.encode_reply(
                header.msg_id,
                &response,
                &incoming.context_engine_id,
                &incoming.context_name,
                incoming.authenticated,
                header.encrypted,
            )
        });
        let mut n = notification(incoming.pdu, from, TrapVersion::V3, kind);
        n.user = header.user;
        n.authenticated = incoming.authenticated;
        n.encrypted = header.encrypted;
        Ok((Outcome::Notification(Box::new(n)), reply))
    }
}

fn response_to(pdu: &Pdu) -> Pdu {
    Pdu { ptype: PduType::Response, request_id: pdu.request_id, error_status: 0, error_index: 0, varbinds: pdu.varbinds.clone() }
}

/// Splits a v2 notification's varbinds into sysUpTime, snmpTrapOID and the rest.
fn notification(pdu: Pdu, from: SocketAddr, version: TrapVersion, kind: Kind) -> Notification {
    let (mut uptime, mut trap_oid, mut varbinds) = (None, None, Vec::new());
    for vb in pdu.varbinds {
        match &vb.value {
            Value::TimeTicks(t) if uptime.is_none() && vb.oid.arcs() == SYS_UPTIME => uptime = Some(*t),
            Value::Oid(o) if trap_oid.is_none() && vb.oid.arcs() == SNMP_TRAP_OID => trap_oid = Some(o.clone()),
            _ => varbinds.push(vb),
        }
    }
    Notification {
        from,
        received: SystemTime::now(),
        version,
        kind,
        user: String::new(),
        authenticated: false,
        encrypted: false,
        trap_oid,
        uptime,
        agent_address: None,
        varbinds,
    }
}

/// Decodes the body of an SNMPv1 Trap-PDU and names the trap the SNMPv2 way (RFC 3584, 3.1).
fn v1_trap(content: &[u8], from: SocketAddr) -> Result<Notification, BerError> {
    let mut r = Reader::new(content);
    let enterprise = ber::parse_oid(r.expect(ber::OBJECT_ID)?)?;
    let agent_address: Option<[u8; 4]> = r.expect(0x40)?.try_into().ok();
    let generic = r.int()?;
    let specific = r.int()?;
    let uptime = ber::parse_uint(r.expect(0x43)?)? as u32;
    let mut list = r.seq()?;
    let mut varbinds = Vec::new();
    while !list.is_empty() {
        let mut vb = list.seq()?;
        let oid = ber::parse_oid(vb.expect(ber::OBJECT_ID)?)?;
        let (t, c) = vb.read()?;
        varbinds.push(VarBind { oid, value: Value::decode(t, c)? });
    }
    let trap_oid = match generic {
        0..=5 => Oid::new(SNMP_TRAPS).child(generic as u32 + 1),
        _ => enterprise.child(0).child(specific.clamp(0, u32::MAX as i64) as u32),
    };
    Ok(Notification {
        from,
        received: SystemTime::now(),
        version: TrapVersion::V1,
        kind: Kind::Trap,
        user: String::new(),
        authenticated: false,
        encrypted: false,
        trap_oid: Some(trap_oid),
        uptime: Some(uptime),
        agent_address: agent_address.filter(|a| *a != [0, 0, 0, 0]),
        varbinds,
    })
}

/// A `Receiver` bound to a UDP port.
pub struct Listener {
    socket: UdpSocket,
    receiver: Receiver,
    buf: Vec<u8>,
}

impl Listener {
    /// Listens on every IPv4 interface. The standard port, 162, needs
    /// administrator rights on some systems.
    pub fn bind(port: u16, users: Vec<V3Params>) -> Result<Listener, String> {
        let socket = UdpSocket::bind(("0.0.0.0", port)).map_err(|e| match e.kind() {
            std::io::ErrorKind::PermissionDenied => {
                format!("this system does not let an ordinary user listen on port {port}. Choose a port above 1024, such as 1162.")
            }
            std::io::ErrorKind::AddrInUse => format!("port {port} is already in use by another program"),
            _ => format!("cannot listen on port {port}: {e}"),
        })?;
        Ok(Listener { socket, receiver: Receiver::new(users), buf: vec![0u8; 65535] })
    }

    pub fn port(&self) -> u16 {
        self.socket.local_addr().map(|a| a.port()).unwrap_or(0)
    }

    /// Waits up to `timeout` for a datagram, answers it if it needs an
    /// answer, and says what it was. `None` means nothing arrived.
    pub fn poll(&mut self, timeout: Duration) -> Option<Outcome> {
        self.socket.set_read_timeout(Some(timeout.max(Duration::from_millis(1)))).ok()?;
        let (n, from) = self.socket.recv_from(&mut self.buf).ok()?;
        let (outcome, reply) = self.receiver.handle(&self.buf[..n], from);
        if let Some(reply) = reply {
            let _ = self.socket.send_to(&reply, from);
        }
        Some(outcome)
    }
}
