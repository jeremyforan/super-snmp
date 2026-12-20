//! End-to-end client tests against an in-process agent, so the suite needs
//! no SNMP software installed.

use std::collections::BTreeMap;
use std::net::UdpSocket;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super_snmp_core::pdu::{self, Pdu, PduType};
use super_snmp_core::v3::{AuthProtocol, PrivProtocol, Usm, V3Params};
use super_snmp_core::{Credentials, Oid, Session, SnmpError, Target, Value, VarBind};

fn oid(s: &str) -> Oid {
    s.parse().unwrap()
}

fn data() -> BTreeMap<Oid, Value> {
    let mut m = BTreeMap::new();
    m.insert(oid("1.3.6.1.2.1.1.1.0"), Value::OctetString(b"Mock agent".to_vec()));
    m.insert(oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(123456));
    m.insert(oid("1.3.6.1.2.1.1.5.0"), Value::OctetString(b"mock".to_vec()));
    for i in 1..=60u32 {
        m.insert(oid(&format!("1.3.6.1.2.1.2.2.1.1.{i}")), Value::Integer(i as i64));
        m.insert(oid(&format!("1.3.6.1.2.1.2.2.1.2.{i}")), Value::OctetString(format!("eth{i}").into_bytes()));
        m.insert(oid(&format!("1.3.6.1.2.1.2.2.1.10.{i}")), Value::Counter32(i * 1000));
    }
    m.insert(oid("1.3.6.1.2.1.31.1.1.1.6.1"), Value::Counter64(u64::MAX));
    m
}

fn answer(db: &mut BTreeMap<Oid, Value>, req: &Pdu, v1: bool) -> Pdu {
    let mut resp = Pdu { ptype: PduType::Response, request_id: req.request_id, error_status: 0, error_index: 0, varbinds: vec![] };
    let next = |db: &BTreeMap<Oid, Value>, o: &Oid| {
        db.range((std::ops::Bound::Excluded(o.clone()), std::ops::Bound::Unbounded)).next().map(|(k, v)| VarBind::new(k.clone(), v.clone()))
    };
    match req.ptype {
        PduType::Get => {
            for vb in &req.varbinds {
                let value = db.get(&vb.oid).cloned().unwrap_or(Value::NoSuchInstance);
                resp.varbinds.push(VarBind::new(vb.oid.clone(), value));
            }
        }
        PduType::GetNext => {
            for (i, vb) in req.varbinds.iter().enumerate() {
                match next(db, &vb.oid) {
                    Some(n) => resp.varbinds.push(n),
                    None if v1 => {
                        resp.error_status = 2;
                        resp.error_index = i as i32 + 1;
                        resp.varbinds = req.varbinds.clone();
                        break;
                    }
                    None => resp.varbinds.push(VarBind::new(vb.oid.clone(), Value::EndOfMibView)),
                }
            }
        }
        PduType::GetBulk => {
            for vb in &req.varbinds {
                let mut cur = vb.oid.clone();
                for _ in 0..req.error_index {
                    match next(db, &cur) {
                        Some(n) => {
                            cur = n.oid.clone();
                            resp.varbinds.push(n);
                        }
                        None => {
                            resp.varbinds.push(VarBind::new(cur.clone(), Value::EndOfMibView));
                            break;
                        }
                    }
                }
            }
        }
        PduType::Set => {
            for (i, vb) in req.varbinds.iter().enumerate() {
                if vb.oid == oid("1.3.6.1.2.1.1.5.0") {
                    db.insert(vb.oid.clone(), vb.value.clone());
                } else {
                    resp.error_status = 17;
                    resp.error_index = i as i32 + 1;
                }
            }
            resp.varbinds = req.varbinds.clone();
        }
        _ => {}
    }
    resp
}

const ENGINE: &[u8] = b"\x80\x00\x1f\x88\x04mock-engine";

/// Starts the agent and returns its port. `v3` enables USM for that user.
fn spawn_agent(v3: Option<V3Params>) -> u16 {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = socket.local_addr().unwrap().port();
    std::thread::spawn(move || {
        let mut db = data();
        let mut usm = v3.map(|p| {
            let mut u = Usm::new(p);
            u.set_engine(ENGINE, 3, 5000);
            u
        });
        let mut buf = [0u8; 65535];
        loop {
            let Ok((n, peer)) = socket.recv_from(&mut buf) else { return };
            let msg = &buf[..n];
            let out = if let Some(usm) = usm.as_mut() {
                // An unauthenticated probe has an empty engine ID: answer with a Report.
                let Ok(inc) = usm.decode(msg) else { continue };
                if inc.engine_id.is_empty() {
                    let report = Pdu {
                        ptype: PduType::Report,
                        request_id: inc.pdu.request_id,
                        error_status: 0,
                        error_index: 0,
                        varbinds: vec![VarBind::new(oid("1.3.6.1.6.3.15.1.1.4.0"), Value::Counter32(1))],
                    };
                    let mut plain = Usm::new(V3Params::default());
                    plain.set_engine(ENGINE, 3, 5000);
                    plain.encode(inc.msg_id, &report)
                } else {
                    if usm.uses_auth() && !inc.authenticated {
                        continue;
                    }
                    let resp = answer(&mut db, &inc.pdu, false);
                    usm.encode(inc.msg_id, &resp)
                }
            } else {
                let Ok((version, community, req)) = pdu::decode_community_message(msg) else { continue };
                if community != b"public" {
                    continue;
                }
                let resp = answer(&mut db, &req, version == 0);
                pdu::encode_community_message(version, &community, &resp)
            };
            let _ = socket.send_to(&out, peer);
        }
    });
    port
}

fn session(port: u16, credentials: Credentials) -> Session {
    Session::open(Target { host: "127.0.0.1".into(), port, credentials, timeout: Duration::from_millis(300), retries: 1 }).unwrap()
}

fn exercise(mut s: Session, v1: bool) {
    let got = s.get(&[oid("1.3.6.1.2.1.1.1.0"), oid("1.3.6.1.2.1.1.3.0")]).unwrap();
    assert_eq!(got[0].value, Value::OctetString(b"Mock agent".to_vec()));
    assert_eq!(got[1].value, Value::TimeTicks(123456));
    assert_eq!(s.get_next(&[oid("1.3.6.1.2.1.1.1.0")]).unwrap()[0].oid, oid("1.3.6.1.2.1.1.3.0"));

    let mut rows = Vec::new();
    let n = s.walk(&oid("1.3.6.1.2.1.2.2"), &AtomicBool::new(false), |vb| rows.push(vb)).unwrap();
    assert_eq!(n, 180);
    assert_eq!(rows.last().unwrap().value, Value::Counter32(60000));

    // Walking to the very end of the agent's data must terminate cleanly.
    let n = s.walk(&oid("1.3.6.1.2.1.31"), &AtomicBool::new(false), |_| {}).unwrap();
    assert_eq!(n, 1);
    // Walking a scalar instance falls back to GET.
    let n = s.walk(&oid("1.3.6.1.2.1.1.5.0"), &AtomicBool::new(false), |_| {}).unwrap();
    assert_eq!(n, 1);

    if v1 {
        assert!(matches!(s.get_bulk(0, 10, &[oid("1.3")]), Err(SnmpError::Protocol(_))));
    } else {
        assert_eq!(s.get_bulk(0, 10, &[oid("1.3.6.1.2.1.2")]).unwrap().len(), 10);
    }

    let name = VarBind::new(oid("1.3.6.1.2.1.1.5.0"), Value::OctetString(b"renamed".to_vec()));
    s.set(vec![name.clone()]).unwrap();
    assert_eq!(s.get(&[name.oid.clone()]).unwrap()[0], name);
    let e = s.set(vec![VarBind::new(oid("1.3.6.1.2.1.1.1.0"), Value::Integer(1))]).unwrap_err();
    assert_eq!(e, SnmpError::Agent { status: 17, index: 1 });

    let cancelled = AtomicBool::new(true);
    assert_eq!(s.walk(&oid("1.3.6.1.2.1.2.2"), &cancelled, |_| {}).unwrap_err(), SnmpError::Cancelled);
}

#[test]
fn community_versions() {
    let port = spawn_agent(None);
    exercise(session(port, Credentials::V1 { community: "public".into() }), true);
    exercise(session(port, Credentials::V2c { community: "public".into() }), false);
}

#[test]
fn wrong_community_times_out() {
    let port = spawn_agent(None);
    let mut s = session(port, Credentials::V2c { community: "wrong".into() });
    assert_eq!(s.get(&[oid("1.3.6.1.2.1.1.1.0")]).unwrap_err(), SnmpError::Timeout);
}

#[test]
fn v3_with_discovery() {
    for (auth, privacy) in [
        (None, None),
        (Some(AuthProtocol::Sha256), None),
        (Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128)),
        (Some(AuthProtocol::Md5), Some(PrivProtocol::Des)),
        (Some(AuthProtocol::Sha512), Some(PrivProtocol::Aes256)),
    ] {
        let params = V3Params {
            username: "operator".into(),
            auth: auth.map(|a| (a, "auth-secret-1".into())),
            privacy: privacy.map(|p| (p, "priv-secret-1".into())),
            context_name: String::new(),
        };
        let port = spawn_agent(Some(params.clone()));
        exercise(session(port, Credentials::V3(params)), false);
    }
}

#[test]
fn v3_wrong_password_fails() {
    let mk = |pw: &str| V3Params {
        username: "operator".into(),
        auth: Some((AuthProtocol::Sha256, pw.into())),
        privacy: None,
        context_name: String::new(),
    };
    let port = spawn_agent(Some(mk("right-password")));
    let mut s = session(port, Credentials::V3(mk("wrong-password")));
    // The mock drops messages it cannot authenticate, as a strict agent may.
    assert_eq!(s.get(&[oid("1.3.6.1.2.1.1.1.0")]).unwrap_err(), SnmpError::Timeout);
}
