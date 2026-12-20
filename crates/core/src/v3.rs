//! SNMPv3 message format and the User-based Security Model
//! (RFC 3412, RFC 3414, RFC 3826 for AES, RFC 7860 for SHA-2).

use std::time::Instant;

use aes::cipher::{BlockCipherDecrypt, BlockCipherEncrypt, KeyInit};
use md5::Digest;
use serde::{Deserialize, Serialize};

use crate::ber::{self, BerError, Reader};
use crate::oid::Oid;
use crate::pdu::{Pdu, PduType};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthProtocol {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl AuthProtocol {
    pub const ALL: [AuthProtocol; 6] = [Self::Md5, Self::Sha1, Self::Sha224, Self::Sha256, Self::Sha384, Self::Sha512];

    pub fn label(self) -> &'static str {
        match self {
            Self::Md5 => "MD5",
            Self::Sha1 => "SHA-1",
            Self::Sha224 => "SHA-224",
            Self::Sha256 => "SHA-256",
            Self::Sha384 => "SHA-384",
            Self::Sha512 => "SHA-512",
        }
    }
    /// Length of the truncated MAC carried in msgAuthenticationParameters.
    fn mac_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 => 12,
            Self::Sha224 => 16,
            Self::Sha256 => 24,
            Self::Sha384 => 32,
            Self::Sha512 => 48,
        }
    }
    fn block_len(self) -> usize {
        match self {
            Self::Sha384 | Self::Sha512 => 128,
            _ => 64,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PrivProtocol {
    Des,
    Aes128,
    Aes192,
    Aes256,
}

impl PrivProtocol {
    pub const ALL: [PrivProtocol; 4] = [Self::Des, Self::Aes128, Self::Aes192, Self::Aes256];

    pub fn label(self) -> &'static str {
        match self {
            Self::Des => "DES",
            Self::Aes128 => "AES-128",
            Self::Aes192 => "AES-192",
            Self::Aes256 => "AES-256",
        }
    }
    fn key_len(self) -> usize {
        match self {
            Self::Des | Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct V3Params {
    pub username: String,
    pub auth: Option<(AuthProtocol, String)>,
    /// Privacy requires authentication; it is ignored when `auth` is `None`.
    pub privacy: Option<(PrivProtocol, String)>,
    pub context_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum V3Error {
    Ber(BerError),
    /// The message failed authentication or could not be decrypted.
    Security(String),
}

impl std::fmt::Display for V3Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            V3Error::Ber(e) => write!(f, "{e}"),
            V3Error::Security(m) => f.write_str(m),
        }
    }
}
impl From<BerError> for V3Error {
    fn from(e: BerError) -> Self {
        V3Error::Ber(e)
    }
}

fn hash(alg: AuthProtocol, parts: &[&[u8]]) -> Vec<u8> {
    fn run<D: Digest>(parts: &[&[u8]]) -> Vec<u8> {
        let mut d = D::new();
        for p in parts {
            d.update(p);
        }
        d.finalize().to_vec()
    }
    match alg {
        AuthProtocol::Md5 => run::<md5::Md5>(parts),
        AuthProtocol::Sha1 => run::<sha1::Sha1>(parts),
        AuthProtocol::Sha224 => run::<sha2::Sha224>(parts),
        AuthProtocol::Sha256 => run::<sha2::Sha256>(parts),
        AuthProtocol::Sha384 => run::<sha2::Sha384>(parts),
        AuthProtocol::Sha512 => run::<sha2::Sha512>(parts),
    }
}

fn hmac(alg: AuthProtocol, key: &[u8], msg: &[u8]) -> Vec<u8> {
    let block = alg.block_len();
    let mut k = if key.len() > block { hash(alg, &[key]) } else { key.to_vec() };
    k.resize(block, 0);
    let ipad: Vec<u8> = k.iter().map(|b| b ^ 0x36).collect();
    let opad: Vec<u8> = k.iter().map(|b| b ^ 0x5c).collect();
    let inner = hash(alg, &[&ipad, msg]);
    hash(alg, &[&opad, &inner])
}

/// RFC 3414 A.2: stretches a password into the user key Ku.
pub fn password_to_key(alg: AuthProtocol, password: &[u8]) -> Vec<u8> {
    if password.is_empty() {
        return hash(alg, &[]);
    }
    let mut stream = Vec::with_capacity(1_048_576 + password.len());
    while stream.len() < 1_048_576 {
        stream.extend_from_slice(password);
    }
    stream.truncate(1_048_576);
    hash(alg, &[&stream])
}

/// RFC 3414 2.6: localizes Ku to an engine, giving Kul.
pub fn localize_key(alg: AuthProtocol, ku: &[u8], engine_id: &[u8]) -> Vec<u8> {
    hash(alg, &[ku, engine_id, ku])
}

fn aes_cfb(key: &[u8], iv: [u8; 16], data: &mut [u8], decrypt: bool) {
    enum Any {
        A128(aes::Aes128),
        A192(aes::Aes192),
        A256(aes::Aes256),
    }
    let cipher = match key.len() {
        16 => Any::A128(aes::Aes128::new_from_slice(key).unwrap()),
        24 => Any::A192(aes::Aes192::new_from_slice(key).unwrap()),
        _ => Any::A256(aes::Aes256::new_from_slice(key).unwrap()),
    };
    let mut feedback = iv;
    for chunk in data.chunks_mut(16) {
        let mut ks = aes::Block::default();
        ks.copy_from_slice(&feedback);
        match &cipher {
            Any::A128(c) => c.encrypt_block(&mut ks),
            Any::A192(c) => c.encrypt_block(&mut ks),
            Any::A256(c) => c.encrypt_block(&mut ks),
        }
        for (i, b) in chunk.iter_mut().enumerate() {
            let cipher_byte = if decrypt { *b } else { *b ^ ks[i] };
            *b ^= ks[i];
            feedback[i] = cipher_byte;
        }
    }
}

fn des_cbc(key: &[u8], iv: [u8; 8], data: &mut [u8], decrypt: bool) {
    let cipher = des::Des::new_from_slice(&key[..8]).unwrap();
    let mut prev = iv;
    for chunk in data.chunks_mut(8) {
        let mut block = des::cipher::Block::<des::Des>::default();
        if decrypt {
            let saved: [u8; 8] = chunk.try_into().unwrap();
            block.copy_from_slice(chunk);
            cipher.decrypt_block(&mut block);
            for i in 0..8 {
                chunk[i] = block[i] ^ prev[i];
            }
            prev = saved;
        } else {
            for i in 0..8 {
                block[i] = chunk[i] ^ prev[i];
            }
            cipher.encrypt_block(&mut block);
            chunk.copy_from_slice(&block);
            prev.copy_from_slice(&block);
        }
    }
}

const FLAG_AUTH: u8 = 0x01;
const FLAG_PRIV: u8 = 0x02;
const FLAG_REPORTABLE: u8 = 0x04;

/// The parts of a message that can be read before any key is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub msg_id: i32,
    pub engine_id: Vec<u8>,
    pub boots: u32,
    pub time: u32,
    pub user: String,
    pub authenticated: bool,
    pub encrypted: bool,
    /// The sender wants a Report if the message cannot be processed.
    pub reportable: bool,
}

/// Reads the header of a v3 message without verifying or decrypting it, so
/// that a receiver can pick the user and engine to check it against.
pub fn peek(buf: &[u8]) -> Result<Header, BerError> {
    let mut msg = Reader::new(buf).seq()?;
    let version = msg.int()?;
    if version != 3 {
        return Err(BerError(format!("unexpected SNMP version {version}")));
    }
    let mut header = msg.seq()?;
    let msg_id = header.int()? as i32;
    let _max_size = header.int()?;
    let flags = header.octets()?.first().copied().unwrap_or(0);
    let mut usm = Reader::new(msg.octets()?).seq()?;
    let engine_id = usm.octets()?.to_vec();
    let boots = usm.int()? as u32;
    let time = usm.int()? as u32;
    let user = String::from_utf8_lossy(usm.octets()?).into_owned();
    Ok(Header {
        msg_id,
        engine_id,
        boots,
        time,
        user,
        authenticated: flags & FLAG_AUTH != 0,
        encrypted: flags & FLAG_PRIV != 0,
        reportable: flags & FLAG_REPORTABLE != 0,
    })
}

/// Base OID of the usmStats counters reported in Report PDUs.
pub fn usm_stats_name(oid: &Oid) -> Option<&'static str> {
    let base = [1, 3, 6, 1, 6, 3, 15, 1, 1];
    if !oid.arcs().starts_with(&base) || oid.len() <= base.len() {
        return None;
    }
    Some(match oid.arcs()[base.len()] {
        1 => "unsupported security level",
        2 => "not in time window",
        3 => "unknown user name",
        4 => "unknown engine ID",
        5 => "wrong digest (authentication password or protocol mismatch)",
        6 => "decryption error (privacy password or protocol mismatch)",
        _ => return None,
    })
}

/// USM state for one user talking to one authoritative engine.
pub struct Usm {
    params: V3Params,
    auth_ku: Option<Vec<u8>>,
    priv_ku: Option<Vec<u8>>,
    auth_key: Vec<u8>,
    priv_key: Vec<u8>,
    pub engine_id: Vec<u8>,
    boots: u32,
    time: u32,
    synced_at: Instant,
    salt: u64,
}

impl Usm {
    pub fn new(params: V3Params) -> Self {
        let seed = {
            use std::hash::{BuildHasher, Hasher};
            std::collections::hash_map::RandomState::new().build_hasher().finish()
        };
        Usm {
            params,
            auth_ku: None,
            priv_ku: None,
            auth_key: Vec::new(),
            priv_key: Vec::new(),
            engine_id: Vec::new(),
            boots: 0,
            time: 0,
            synced_at: Instant::now(),
            salt: seed,
        }
    }

    pub fn uses_auth(&self) -> bool {
        self.params.auth.is_some()
    }
    fn uses_priv(&self) -> bool {
        self.params.auth.is_some() && self.params.privacy.is_some()
    }

    /// Records the authoritative engine and derives the localized keys.
    pub fn set_engine(&mut self, engine_id: &[u8], boots: u32, time: u32) {
        if self.engine_id != engine_id {
            self.engine_id = engine_id.to_vec();
            if let Some((alg, pw)) = self.params.auth.clone() {
                let ku = self.auth_ku.get_or_insert_with(|| password_to_key(alg, pw.as_bytes())).clone();
                self.auth_key = localize_key(alg, &ku, engine_id);
                if let Some((palg, ppw)) = self.params.privacy.clone() {
                    let pku = self.priv_ku.get_or_insert_with(|| password_to_key(alg, ppw.as_bytes())).clone();
                    let mut key = localize_key(alg, &pku, engine_id);
                    // Key extension for long AES keys (draft-blumenthal-aes-usm-04).
                    while key.len() < palg.key_len() {
                        let more = hash(alg, &[&key]);
                        key.extend(more);
                    }
                    key.truncate(palg.key_len());
                    self.priv_key = key;
                }
            }
        }
        self.set_time(boots, time);
    }

    pub fn set_time(&mut self, boots: u32, time: u32) {
        self.boots = boots;
        self.time = time;
        self.synced_at = Instant::now();
    }

    fn engine_time(&self) -> u32 {
        self.time.wrapping_add(self.synced_at.elapsed().as_secs() as u32)
    }

    /// Unauthenticated probe used to learn the engine ID, boots and time.
    pub fn discovery_message(&self, msg_id: i32, request_id: i32) -> Vec<u8> {
        let pdu = Pdu::request(PduType::Get, request_id, Vec::new());
        let scoped = scoped_pdu(&[], b"", &pdu);
        build(msg_id, FLAG_REPORTABLE, &[], 0, 0, b"", &[], &[], &scoped).0
    }

    pub fn encode(&mut self, msg_id: i32, pdu: &Pdu) -> Vec<u8> {
        let (engine, name) = (self.engine_id.clone(), self.params.context_name.clone().into_bytes());
        let (auth, privacy) = (self.uses_auth(), self.uses_priv());
        self.encode_reply(msg_id, pdu, &engine, &name, auth, privacy)
    }

    /// Encodes an answer to a received message. An answer carries the context
    /// of what it answers and is secured the same way, even when the user is
    /// set up for more, because the sender checks both. `auth` and `privacy`
    /// cannot ask for more than the user has.
    pub fn encode_reply(
        &mut self,
        msg_id: i32,
        pdu: &Pdu,
        context_engine: &[u8],
        context_name: &[u8],
        auth: bool,
        privacy: bool,
    ) -> Vec<u8> {
        let use_auth = auth && self.uses_auth();
        let use_priv = privacy && use_auth && self.uses_priv();
        let reportable = !matches!(pdu.ptype, PduType::Response | PduType::Report | PduType::TrapV2);
        let mut flags = if reportable { FLAG_REPORTABLE } else { 0 };
        let time = self.engine_time();
        let mut scoped = scoped_pdu(context_engine, context_name, pdu);
        let mut priv_params = Vec::new();
        if use_priv {
            flags |= FLAG_PRIV;
            self.salt = self.salt.wrapping_add(1);
            let (palg, _) = self.params.privacy.clone().unwrap();
            match palg {
                PrivProtocol::Des => {
                    let mut salt = [0u8; 8];
                    salt[..4].copy_from_slice(&self.boots.to_be_bytes());
                    salt[4..].copy_from_slice(&(self.salt as u32).to_be_bytes());
                    let mut iv = [0u8; 8];
                    for i in 0..8 {
                        iv[i] = self.priv_key[8 + i] ^ salt[i];
                    }
                    let padded = scoped.len().div_ceil(8) * 8;
                    scoped.resize(padded, 0);
                    des_cbc(&self.priv_key, iv, &mut scoped, false);
                    priv_params = salt.to_vec();
                }
                _ => {
                    let salt = self.salt.to_be_bytes();
                    aes_cfb(&self.priv_key, aes_iv(self.boots, time, &salt), &mut scoped, false);
                    priv_params = salt.to_vec();
                }
            }
            scoped = ber::tlv(ber::OCTET_STRING, &scoped);
        }
        let mac_len = match self.params.auth.as_ref().map(|a| a.0).filter(|_| use_auth) {
            Some(alg) => {
                flags |= FLAG_AUTH;
                alg.mac_len()
            }
            None => 0,
        };
        let (mut msg, off) = build(
            msg_id,
            flags,
            &self.engine_id,
            self.boots,
            time,
            self.params.username.as_bytes(),
            &vec![0u8; mac_len],
            &priv_params,
            &scoped,
        );
        if let Some(alg) = self.params.auth.as_ref().map(|a| a.0).filter(|_| use_auth) {
            let mac = hmac(alg, &self.auth_key, &msg);
            msg[off..off + mac_len].copy_from_slice(&mac[..mac_len]);
        }
        msg
    }

    /// Decodes a received message, verifying and decrypting it as its flags
    /// require. Returns the message ID, the PDU, and whether it was authenticated.
    pub fn decode(&mut self, buf: &[u8]) -> Result<Incoming, V3Error> {
        let mut msg = Reader::new(buf).seq()?;
        let version = msg.int()?;
        if version != 3 {
            return Err(BerError(format!("unexpected SNMP version {version}")).into());
        }
        let mut header = msg.seq()?;
        let msg_id = header.int()? as i32;
        let _max_size = header.int()?;
        let flags = header.octets()?.first().copied().unwrap_or(0);
        let model = header.int()?;
        if model != 3 {
            return Err(V3Error::Security(format!("unsupported security model {model}")));
        }
        let mut usm = Reader::new(msg.octets()?).seq()?;
        let engine_id = usm.octets()?.to_vec();
        let boots = usm.int()? as u32;
        let time = usm.int()? as u32;
        let user = usm.octets()?.to_vec();
        let auth_params = usm.octets()?;
        let priv_params = usm.octets()?;

        let mut authenticated = false;
        if flags & FLAG_AUTH != 0 {
            let Some((alg, _)) = self.params.auth else {
                return Err(V3Error::Security("received an authenticated message but no auth is configured".into()));
            };
            if self.engine_id.is_empty() {
                self.set_engine(&engine_id, boots, time);
            }
            if auth_params.len() != alg.mac_len() {
                return Err(V3Error::Security("authentication digest has the wrong length".into()));
            }
            let off = auth_params.as_ptr() as usize - buf.as_ptr() as usize;
            let mut copy = buf.to_vec();
            copy[off..off + auth_params.len()].fill(0);
            let mac = hmac(alg, &self.auth_key, &copy);
            if mac[..alg.mac_len()] != *auth_params {
                return Err(V3Error::Security("authentication digest mismatch on received message".into()));
            }
            authenticated = true;
        }

        let (context_engine_id, context_name, pdu) = if flags & FLAG_PRIV != 0 {
            let Some((palg, _)) = self.params.privacy.clone().filter(|_| authenticated) else {
                return Err(V3Error::Security("received an encrypted message but no privacy is configured".into()));
            };
            let mut data = msg.octets()?.to_vec();
            if priv_params.len() != 8 {
                return Err(V3Error::Security("bad privacy parameters".into()));
            }
            match palg {
                PrivProtocol::Des => {
                    if data.len() % 8 != 0 {
                        return Err(V3Error::Security("bad DES ciphertext length".into()));
                    }
                    let mut iv = [0u8; 8];
                    for i in 0..8 {
                        iv[i] = self.priv_key[8 + i] ^ priv_params[i];
                    }
                    des_cbc(&self.priv_key, iv, &mut data, true);
                }
                _ => aes_cfb(&self.priv_key, aes_iv(boots, time, priv_params), &mut data, true),
            }
            parse_scoped(&data).map_err(|_| V3Error::Security("could not decrypt message (privacy key mismatch)".into()))?
        } else {
            let (tag, content) = msg.read()?;
            if tag != ber::SEQUENCE {
                return Err(BerError("expected scoped PDU".into()).into());
            }
            let mut r = Reader::new(content);
            let context_engine = r.octets()?.to_vec();
            let context_name = r.octets()?.to_vec();
            (context_engine, context_name, Pdu::decode(&mut r)?)
        };
        Ok(Incoming { msg_id, pdu, authenticated, engine_id, boots, time, user, context_engine_id, context_name })
    }
}

pub struct Incoming {
    pub msg_id: i32,
    pub pdu: Pdu,
    pub authenticated: bool,
    pub engine_id: Vec<u8>,
    pub boots: u32,
    pub time: u32,
    pub user: Vec<u8>,
    pub context_engine_id: Vec<u8>,
    pub context_name: Vec<u8>,
}

fn aes_iv(boots: u32, time: u32, salt: &[u8]) -> [u8; 16] {
    let mut iv = [0u8; 16];
    iv[..4].copy_from_slice(&boots.to_be_bytes());
    iv[4..8].copy_from_slice(&time.to_be_bytes());
    iv[8..].copy_from_slice(&salt[..8]);
    iv
}

fn scoped_pdu(context_engine: &[u8], context_name: &[u8], pdu: &Pdu) -> Vec<u8> {
    let mut body = ber::tlv(ber::OCTET_STRING, context_engine);
    body.extend(ber::tlv(ber::OCTET_STRING, context_name));
    body.extend(pdu.encode());
    ber::tlv(ber::SEQUENCE, &body)
}

fn parse_scoped(data: &[u8]) -> Result<(Vec<u8>, Vec<u8>, Pdu), BerError> {
    let mut r = Reader::new(data).seq()?;
    let context_engine = r.octets()?.to_vec();
    let context_name = r.octets()?.to_vec();
    Ok((context_engine, context_name, Pdu::decode(&mut r)?))
}

/// Assembles a v3 message and returns it with the byte offset of the
/// authentication parameters value.
#[allow(clippy::too_many_arguments)]
fn build(
    msg_id: i32,
    flags: u8,
    engine_id: &[u8],
    boots: u32,
    time: u32,
    user: &[u8],
    auth_params: &[u8],
    priv_params: &[u8],
    scoped: &[u8],
) -> (Vec<u8>, usize) {
    let mut global = ber::int(ber::INTEGER, msg_id as i64);
    global.extend(ber::int(ber::INTEGER, 65507));
    global.extend(ber::tlv(ber::OCTET_STRING, &[flags]));
    global.extend(ber::int(ber::INTEGER, 3));
    let mut head = ber::int(ber::INTEGER, 3);
    head.extend(ber::tlv(ber::SEQUENCE, &global));

    let mut usm = ber::tlv(ber::OCTET_STRING, engine_id);
    usm.extend(ber::int(ber::INTEGER, boots as i64));
    usm.extend(ber::int(ber::INTEGER, time as i64));
    usm.extend(ber::tlv(ber::OCTET_STRING, user));
    let auth_in_usm = usm.len() + ber::header_len(auth_params.len());
    usm.extend(ber::tlv(ber::OCTET_STRING, auth_params));
    usm.extend(ber::tlv(ber::OCTET_STRING, priv_params));
    let usm_seq_hdr = ber::header_len(usm.len());
    let usm_seq = ber::tlv(ber::SEQUENCE, &usm);
    let usm_wrap_hdr = ber::header_len(usm_seq.len());
    let usm_wrapped = ber::tlv(ber::OCTET_STRING, &usm_seq);

    let body_len = head.len() + usm_wrapped.len() + scoped.len();
    let offset = ber::header_len(body_len) + head.len() + usm_wrap_hdr + usm_seq_hdr + auth_in_usm;
    let mut body = head;
    body.extend(usm_wrapped);
    body.extend_from_slice(scoped);
    (ber::tlv(ber::SEQUENCE, &body), offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdu::{Value, VarBind};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    // Known answers from RFC 3414 appendix A.3.
    #[test]
    fn rfc3414_key_localization() {
        let engine = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        let ku = password_to_key(AuthProtocol::Md5, b"maplesyrup");
        assert_eq!(hex(&ku), "9faf3283884e92834ebc9847d8edd963");
        assert_eq!(hex(&localize_key(AuthProtocol::Md5, &ku, &engine)), "526f5eed9fcce26f8964c2930787d82b");
        let ku = password_to_key(AuthProtocol::Sha1, b"maplesyrup");
        assert_eq!(hex(&ku), "9fb5cc0381497b3793528939ff788d5d79145211");
        assert_eq!(hex(&localize_key(AuthProtocol::Sha1, &ku, &engine)), "6695febc9288e36282235fc7151f128497b38f3f");
    }

    // RFC 2202 test case 2.
    #[test]
    fn hmac_known_answers() {
        assert_eq!(hex(&hmac(AuthProtocol::Md5, b"Jefe", b"what do ya want for nothing?")), "750c783e6ab0b503eaa86e310a5db738");
        assert_eq!(hex(&hmac(AuthProtocol::Sha1, b"Jefe", b"what do ya want for nothing?")), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79");
        assert_eq!(
            hex(&hmac(AuthProtocol::Sha256, b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn round_trip_every_protocol_pair() {
        let engine = b"\x80\x00\x1f\x88\x80test-engine";
        for auth in AuthProtocol::ALL {
            for privacy in PrivProtocol::ALL {
                let params = V3Params {
                    username: "admin".into(),
                    auth: Some((auth, "authpassword".into())),
                    privacy: Some((privacy, "privpassword".into())),
                    context_name: String::new(),
                };
                let mut a = Usm::new(params.clone());
                let mut b = Usm::new(params);
                a.set_engine(engine, 7, 1000);
                b.set_engine(engine, 7, 1000);
                let pdu = Pdu::request(
                    PduType::Get,
                    42,
                    vec![VarBind::new("1.3.6.1.2.1.1.5.0".parse().unwrap(), Value::OctetString(b"hello world".to_vec()))],
                );
                let wire = a.encode(9, &pdu);
                let got = b.decode(&wire).unwrap();
                assert!(got.authenticated);
                assert_eq!(got.pdu, pdu, "{auth:?}/{privacy:?}");
                // A flipped bit must be rejected.
                let mut bad = wire.clone();
                let n = bad.len() - 3;
                bad[n] ^= 1;
                assert!(b.decode(&bad).is_err());
            }
        }
    }

    #[test]
    fn wrong_password_is_rejected() {
        let mk = |pw: &str| V3Params {
            username: "u".into(),
            auth: Some((AuthProtocol::Sha256, pw.into())),
            privacy: None,
            context_name: String::new(),
        };
        let mut a = Usm::new(mk("correct horse"));
        let mut b = Usm::new(mk("battery staple"));
        a.set_engine(b"engine", 1, 1);
        b.set_engine(b"engine", 1, 1);
        let wire = a.encode(1, &Pdu::request(PduType::Get, 1, vec![]));
        assert!(matches!(b.decode(&wire), Err(V3Error::Security(_))));
    }
}
