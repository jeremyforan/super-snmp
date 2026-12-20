//! SNMP values, varbinds and PDUs.

use crate::ber::{self, BerError, Reader};
use crate::oid::Oid;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Integer(i64),
    OctetString(Vec<u8>),
    Null,
    Oid(Oid),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    TimeTicks(u32),
    Opaque(Vec<u8>),
    Counter64(u64),
    NoSuchObject,
    NoSuchInstance,
    EndOfMibView,
}

impl Value {
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Integer(_) => "Integer",
            Value::OctetString(_) => "OctetString",
            Value::Null => "Null",
            Value::Oid(_) => "OID",
            Value::IpAddress(_) => "IpAddress",
            Value::Counter32(_) => "Counter32",
            Value::Gauge32(_) => "Gauge32",
            Value::TimeTicks(_) => "TimeTicks",
            Value::Opaque(_) => "Opaque",
            Value::Counter64(_) => "Counter64",
            Value::NoSuchObject => "NoSuchObject",
            Value::NoSuchInstance => "NoSuchInstance",
            Value::EndOfMibView => "EndOfMibView",
        }
    }

    pub fn is_exception(&self) -> bool {
        matches!(self, Value::NoSuchObject | Value::NoSuchInstance | Value::EndOfMibView)
    }

    pub fn encode(&self) -> Vec<u8> {
        match self {
            Value::Integer(v) => ber::int(ber::INTEGER, *v),
            Value::OctetString(v) => ber::tlv(ber::OCTET_STRING, v),
            Value::Null => vec![ber::NULL, 0],
            Value::Oid(o) => ber::oid(o),
            Value::IpAddress(a) => ber::tlv(0x40, a),
            Value::Counter32(v) => ber::uint(0x41, *v as u64),
            Value::Gauge32(v) => ber::uint(0x42, *v as u64),
            Value::TimeTicks(v) => ber::uint(0x43, *v as u64),
            Value::Opaque(v) => ber::tlv(0x44, v),
            Value::Counter64(v) => ber::uint(0x46, *v),
            Value::NoSuchObject => vec![0x80, 0],
            Value::NoSuchInstance => vec![0x81, 0],
            Value::EndOfMibView => vec![0x82, 0],
        }
    }

    pub fn decode(tag: u8, c: &[u8]) -> Result<Value, BerError> {
        Ok(match tag {
            ber::INTEGER => Value::Integer(ber::parse_int(c)?),
            ber::OCTET_STRING => Value::OctetString(c.to_vec()),
            ber::NULL => Value::Null,
            ber::OBJECT_ID => Value::Oid(ber::parse_oid(c)?),
            0x40 => {
                let a: [u8; 4] = c.try_into().map_err(|_| BerError("bad IpAddress length".into()))?;
                Value::IpAddress(a)
            }
            0x41 => Value::Counter32(ber::parse_uint(c)? as u32),
            0x42 | 0x47 => Value::Gauge32(ber::parse_uint(c)? as u32),
            0x43 => Value::TimeTicks(ber::parse_uint(c)? as u32),
            0x44 => Value::Opaque(c.to_vec()),
            0x46 => Value::Counter64(ber::parse_uint(c)?),
            0x80 => Value::NoSuchObject,
            0x81 => Value::NoSuchInstance,
            0x82 => Value::EndOfMibView,
            t => return Err(BerError(format!("unknown value tag 0x{t:02x}"))),
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VarBind {
    pub oid: Oid,
    pub value: Value,
}

impl VarBind {
    pub fn new(oid: Oid, value: Value) -> Self {
        VarBind { oid, value }
    }
    pub fn null(oid: Oid) -> Self {
        VarBind { oid, value: Value::Null }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum PduType {
    Get = 0xA0,
    GetNext = 0xA1,
    Response = 0xA2,
    Set = 0xA3,
    TrapV1 = 0xA4,
    GetBulk = 0xA5,
    Inform = 0xA6,
    TrapV2 = 0xA7,
    Report = 0xA8,
}

impl PduType {
    pub fn from_tag(t: u8) -> Option<PduType> {
        Some(match t {
            0xA0 => PduType::Get,
            0xA1 => PduType::GetNext,
            0xA2 => PduType::Response,
            0xA3 => PduType::Set,
            0xA4 => PduType::TrapV1,
            0xA5 => PduType::GetBulk,
            0xA6 => PduType::Inform,
            0xA7 => PduType::TrapV2,
            0xA8 => PduType::Report,
            _ => return None,
        })
    }
}

/// A request/response PDU. For GetBulk, `error_status` carries non-repeaters
/// and `error_index` carries max-repetitions, as on the wire.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pdu {
    pub ptype: PduType,
    pub request_id: i32,
    pub error_status: i32,
    pub error_index: i32,
    pub varbinds: Vec<VarBind>,
}

impl Pdu {
    pub fn request(ptype: PduType, request_id: i32, varbinds: Vec<VarBind>) -> Self {
        Pdu { ptype, request_id, error_status: 0, error_index: 0, varbinds }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut vbs = Vec::new();
        for vb in &self.varbinds {
            let mut one = ber::oid(&vb.oid);
            one.extend(vb.value.encode());
            vbs.extend(ber::tlv(ber::SEQUENCE, &one));
        }
        let mut body = ber::int(ber::INTEGER, self.request_id as i64);
        body.extend(ber::int(ber::INTEGER, self.error_status as i64));
        body.extend(ber::int(ber::INTEGER, self.error_index as i64));
        body.extend(ber::tlv(ber::SEQUENCE, &vbs));
        ber::tlv(self.ptype as u8, &body)
    }

    pub fn decode(r: &mut Reader<'_>) -> Result<Pdu, BerError> {
        let (tag, content) = r.read()?;
        let ptype = PduType::from_tag(tag).ok_or_else(|| BerError(format!("unknown PDU tag 0x{tag:02x}")))?;
        if ptype == PduType::TrapV1 {
            return Err(BerError("SNMPv1 trap PDUs are not supported".into()));
        }
        let mut r = Reader::new(content);
        let request_id = r.int()? as i32;
        let error_status = r.int()? as i32;
        let error_index = r.int()? as i32;
        let mut list = r.seq()?;
        let mut varbinds = Vec::new();
        while !list.is_empty() {
            let mut vb = list.seq()?;
            let oid = ber::parse_oid(vb.expect(ber::OBJECT_ID)?)?;
            let (t, c) = vb.read()?;
            varbinds.push(VarBind { oid, value: Value::decode(t, c)? });
        }
        Ok(Pdu { ptype, request_id, error_status, error_index, varbinds })
    }
}

/// Encodes an SNMPv1 (version 0) or v2c (version 1) community message.
pub fn encode_community_message(version: i64, community: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = ber::int(ber::INTEGER, version);
    body.extend(ber::tlv(ber::OCTET_STRING, community));
    body.extend(pdu.encode());
    ber::tlv(ber::SEQUENCE, &body)
}

pub fn decode_community_message(buf: &[u8]) -> Result<(i64, Vec<u8>, Pdu), BerError> {
    let mut r = Reader::new(buf).seq()?;
    let version = r.int()?;
    let community = r.octets()?.to_vec();
    let pdu = Pdu::decode(&mut r)?;
    Ok((version, community, pdu))
}

pub fn error_status_name(status: i32) -> &'static str {
    match status {
        0 => "noError",
        1 => "tooBig",
        2 => "noSuchName",
        3 => "badValue",
        4 => "readOnly",
        5 => "genErr",
        6 => "noAccess",
        7 => "wrongType",
        8 => "wrongLength",
        9 => "wrongEncoding",
        10 => "wrongValue",
        11 => "noCreation",
        12 => "inconsistentValue",
        13 => "resourceUnavailable",
        14 => "commitFailed",
        15 => "undoFailed",
        16 => "authorizationError",
        17 => "notWritable",
        18 => "inconsistentName",
        _ => "unknownError",
    }
}
