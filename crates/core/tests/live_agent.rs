//! Interoperability checks against a real agent. Ignored by default.
//!
//! Start a net-snmp `snmpd` on 127.0.0.1 with the users and communities
//! below, then run:
//! `SSNMP_LIVE_PORT=16161 cargo test -p super-snmp-core --test live_agent -- --ignored`

use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super_snmp_core::v3::{AuthProtocol, PrivProtocol, V3Params};
use super_snmp_core::{Credentials, Oid, Session, SnmpError, Target, Value, VarBind};
// Users expected: noauth; authonly (SHA); md5des (MD5/DES); shaaes (SHA/AES, read-write).
// Passwords: authpass123 / privpass123. Community: public. sysLocation: TestLab.

fn session(credentials: Credentials) -> Session {
    let port = std::env::var("SSNMP_LIVE_PORT").expect("set SSNMP_LIVE_PORT").parse().unwrap();
    Session::open(Target { host: "127.0.0.1".into(), port, credentials, timeout: Duration::from_millis(1500), retries: 1 }).unwrap()
}

fn oid(s: &str) -> Oid {
    s.parse().unwrap()
}

fn v3(user: &str, auth: Option<AuthProtocol>, privacy: Option<PrivProtocol>) -> Credentials {
    Credentials::V3(V3Params {
        username: user.into(),
        auth: auth.map(|a| (a, "authpass123".into())),
        privacy: privacy.map(|p| (p, "privpass123".into())),
        context_name: String::new(),
    })
}

fn check_basics(mut s: Session) {
    let got = s.get(&[oid("1.3.6.1.2.1.1.6.0")]).unwrap();
    assert_eq!(got[0].value, Value::OctetString(b"TestLab".to_vec()));
    let next = s.get_next(&[oid("1.3.6.1.2.1.1")]).unwrap();
    assert_eq!(next[0].oid, oid("1.3.6.1.2.1.1.1.0"));
    let mut rows = Vec::new();
    let n = s.walk(&oid("1.3.6.1.2.1.1"), &AtomicBool::new(false), |vb| rows.push(vb)).unwrap();
    assert!(n > 5, "walk returned {n} rows");
    assert!(rows.windows(2).all(|w| w[0].oid < w[1].oid));
    assert!(rows.iter().all(|vb| vb.oid.starts_with(&oid("1.3.6.1.2.1.1"))));
}

#[test]
#[ignore]
fn v1_and_v2c() {
    check_basics(session(Credentials::V1 { community: "public".into() }));
    check_basics(session(Credentials::V2c { community: "public".into() }));
    let mut s = session(Credentials::V2c { community: "public".into() });
    let bulk = s.get_bulk(0, 5, &[oid("1.3.6.1.2.1.1")]).unwrap();
    assert_eq!(bulk.len(), 5);
    let missing = s.get(&[oid("1.3.6.1.2.1.1.99.0")]).unwrap();
    assert!(missing[0].value.is_exception());
}

#[test]
#[ignore]
fn v3_security_levels() {
    check_basics(session(v3("noauth", None, None)));
    check_basics(session(v3("authonly", Some(AuthProtocol::Sha1), None)));
    check_basics(session(v3("md5des", Some(AuthProtocol::Md5), Some(PrivProtocol::Des))));
    check_basics(session(v3("shaaes", Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128))));
}

#[test]
#[ignore]
fn v3_failures_are_reported() {
    let mut s = session(v3("nobody", None, None));
    let e = s.get(&[oid("1.3.6.1.2.1.1.1.0")]).unwrap_err();
    assert!(matches!(&e, SnmpError::Security(m) if m.contains("unknown user")), "{e}");
    let mut s = session(Credentials::V3(V3Params {
        username: "authonly".into(),
        auth: Some((AuthProtocol::Sha1, "wrongpassword".into())),
        privacy: None,
        context_name: String::new(),
    }));
    let e = s.get(&[oid("1.3.6.1.2.1.1.1.0")]).unwrap_err();
    assert!(matches!(&e, SnmpError::Security(m) if m.contains("wrong digest")), "{e}");
}

#[test]
#[ignore]
fn set_round_trip() {
    let target = oid("1.3.6.1.2.1.1.5.0");
    let mut s = session(v3("shaaes", Some(AuthProtocol::Sha1), Some(PrivProtocol::Aes128)));
    let value = Value::OctetString(b"super-snmp-test".to_vec());
    s.set(vec![VarBind::new(target.clone(), value.clone())]).unwrap();
    assert_eq!(s.get(&[target.clone()]).unwrap()[0].value, value);
}
