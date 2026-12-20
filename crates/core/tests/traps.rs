//! The notification receiver, driven with messages built the way a sending
//! device builds them.

use std::net::SocketAddr;

use super_snmp_core::ber;
use super_snmp_core::pdu::{self, Pdu, PduType};
use super_snmp_core::trap::{Kind, Notification, Outcome, Receiver, TrapVersion};
use super_snmp_core::v3::{AuthProtocol, PrivProtocol, Usm, V3Params};
use super_snmp_core::{Oid, Value, VarBind};

fn oid(s: &str) -> Oid {
    s.parse().unwrap()
}

fn from() -> SocketAddr {
    "192.0.2.7:40001".parse().unwrap()
}

/// A linkDown notification for interface 3, as SNMPv2 sends it.
fn link_down(ptype: PduType) -> Pdu {
    Pdu::request(
        ptype,
        77,
        vec![
            VarBind::new(oid("1.3.6.1.2.1.1.3.0"), Value::TimeTicks(4242)),
            VarBind::new(oid("1.3.6.1.6.3.1.1.4.1.0"), Value::Oid(oid("1.3.6.1.6.3.1.1.5.3"))),
            VarBind::new(oid("1.3.6.1.2.1.2.2.1.1.3"), Value::Integer(3)),
        ],
    )
}

fn accepted(outcome: Outcome) -> Notification {
    match outcome {
        Outcome::Notification(n) => *n,
        other => panic!("expected a notification, got {other:?}"),
    }
}

fn user(auth: Option<AuthProtocol>, privacy: Option<PrivProtocol>) -> V3Params {
    V3Params {
        username: "trapper".into(),
        auth: auth.map(|a| (a, "auth-secret-1".into())),
        privacy: privacy.map(|p| (p, "priv-secret-1".into())),
        context_name: String::new(),
    }
}

#[test]
fn v2c_trap_and_inform() {
    let mut rx = Receiver::new(vec![]);
    let (out, reply) = rx.handle(&pdu::encode_community_message(1, b"public", &link_down(PduType::TrapV2)), from());
    let n = accepted(out);
    assert!(reply.is_none());
    assert_eq!((n.version, n.kind, n.uptime), (TrapVersion::V2c, Kind::Trap, Some(4242)));
    assert_eq!(n.trap_oid, Some(oid("1.3.6.1.6.3.1.1.5.3")));
    assert_eq!(n.varbinds, vec![VarBind::new(oid("1.3.6.1.2.1.2.2.1.1.3"), Value::Integer(3))]);

    // An inform is acknowledged with a Response carrying the same request-id.
    let (out, reply) = rx.handle(&pdu::encode_community_message(1, b"public", &link_down(PduType::Inform)), from());
    assert_eq!(accepted(out).kind, Kind::Inform);
    let (version, community, resp) = pdu::decode_community_message(&reply.unwrap()).unwrap();
    assert_eq!((version, community.as_slice(), resp.ptype, resp.request_id), (1, b"public".as_slice(), PduType::Response, 77));

    // A request is not a notification, and rubbish is reported rather than dropped silently.
    let get = Pdu::request(PduType::Get, 1, vec![VarBind::null(oid("1.3.6.1.2.1.1.1.0"))]);
    assert!(matches!(rx.handle(&pdu::encode_community_message(1, b"public", &get), from()).0, Outcome::Ignored));
    assert!(matches!(rx.handle(b"hello", from()).0, Outcome::Rejected { .. }));
}

/// Builds an SNMPv1 Trap-PDU message by hand.
fn v1_message(generic: i64, specific: i64) -> Vec<u8> {
    let mut vb = ber::oid(&oid("1.3.6.1.2.1.2.2.1.1.3"));
    vb.extend(Value::Integer(3).encode());
    let mut body = ber::oid(&oid("1.3.6.1.4.1.9.1.516"));
    body.extend(ber::tlv(0x40, &[10, 1, 2, 3]));
    body.extend(ber::int(ber::INTEGER, generic));
    body.extend(ber::int(ber::INTEGER, specific));
    body.extend(ber::uint(0x43, 987));
    body.extend(ber::tlv(ber::SEQUENCE, &ber::tlv(ber::SEQUENCE, &vb)));
    let mut msg = ber::int(ber::INTEGER, 0);
    msg.extend(ber::tlv(ber::OCTET_STRING, b"public"));
    msg.extend(ber::tlv(0xA4, &body));
    ber::tlv(ber::SEQUENCE, &msg)
}

#[test]
fn v1_traps_are_named_the_v2_way() {
    let mut rx = Receiver::new(vec![]);
    // Generic trap 2 is linkDown.
    let n = accepted(rx.handle(&v1_message(2, 0), from()).0);
    assert_eq!((n.version, n.uptime, n.agent_address), (TrapVersion::V1, Some(987), Some([10, 1, 2, 3])));
    assert_eq!(n.trap_oid, Some(oid("1.3.6.1.6.3.1.1.5.3")));
    assert_eq!(n.varbinds.len(), 1);
    // Generic 6 means enterprise specific: enterprise.0.specific.
    let n = accepted(rx.handle(&v1_message(6, 42), from()).0);
    assert_eq!(n.trap_oid, Some(oid("1.3.6.1.4.1.9.1.516.0.42")));
}

#[test]
fn v3_traps_use_the_senders_engine() {
    for (auth, privacy) in [
        (None, None),
        (Some(AuthProtocol::Sha1), None),
        (Some(AuthProtocol::Sha256), Some(PrivProtocol::Aes128)),
        (Some(AuthProtocol::Md5), Some(PrivProtocol::Des)),
        (Some(AuthProtocol::Sha512), Some(PrivProtocol::Aes256)),
    ] {
        let params = user(auth, privacy);
        let mut rx = Receiver::new(vec![params.clone()]);
        let mut sender = Usm::new(params);
        sender.set_engine(b"\x80\x00\x1f\x88\x04switch-7", 12, 3456);
        // Two in a row: the second reuses the keys derived for the first.
        for msg_id in [5, 6] {
            let (out, reply) = rx.handle(&sender.encode(msg_id, &link_down(PduType::TrapV2)), from());
            let n = accepted(out);
            assert!(reply.is_none());
            assert_eq!((n.version, n.user.as_str()), (TrapVersion::V3, "trapper"));
            assert_eq!((n.authenticated, n.encrypted), (auth.is_some(), privacy.is_some()), "{auth:?}/{privacy:?}");
            assert_eq!(n.trap_oid, Some(oid("1.3.6.1.6.3.1.1.5.3")));
        }
    }
}

#[test]
fn v3_rejections_say_why() {
    let reason = |rx: &mut Receiver, sender: V3Params| {
        let mut usm = Usm::new(sender);
        usm.set_engine(b"engine-of-the-sender", 1, 1);
        match rx.handle(&usm.encode(1, &link_down(PduType::TrapV2)), from()).0 {
            Outcome::Rejected { reason, .. } => reason,
            other => panic!("expected a rejection, got {other:?}"),
        }
    };
    let mut rx = Receiver::new(vec![user(Some(AuthProtocol::Sha256), None)]);
    let mut stranger = user(Some(AuthProtocol::Sha256), None);
    stranger.username = "nobody".into();
    assert!(reason(&mut rx, stranger).contains("no connection profile defines"));
    let mut wrong = user(Some(AuthProtocol::Sha256), None);
    wrong.auth = Some((AuthProtocol::Sha256, "not the password".into()));
    assert!(reason(&mut rx, wrong).contains("digest mismatch"));
    // The right user name without authentication must not get through.
    assert!(reason(&mut rx, user(None, None)).contains("not authenticated"));
}

#[test]
fn v3_inform_with_engine_discovery() {
    let params = user(Some(AuthProtocol::Sha256), Some(PrivProtocol::Aes128));
    let mut rx = Receiver::new(vec![params.clone()]);
    let mut sender = Usm::new(params);

    // The sender first asks for the receiver's engine ID and gets a Report.
    let (out, reply) = rx.handle(&sender.discovery_message(1, 2), from());
    assert!(matches!(out, Outcome::Ignored));
    let report = sender.decode(&reply.unwrap()).unwrap();
    assert_eq!((report.msg_id, report.pdu.ptype, report.pdu.request_id), (1, PduType::Report, 2));
    assert_eq!(report.engine_id, rx.engine_id());
    sender.set_engine(&report.engine_id, report.boots, report.time);

    // Then it sends the inform, addressed to that engine, and gets a Response.
    // Its context is its own, not the receiver's engine, and must come back unchanged.
    let inform = sender.encode_reply(9, &link_down(PduType::Inform), b"senders-own-engine", b"site-a", true, true);
    let (out, reply) = rx.handle(&inform, from());
    let n = accepted(out);
    assert_eq!((n.kind, n.authenticated, n.encrypted), (Kind::Inform, true, true));
    let ack = sender.decode(&reply.unwrap()).unwrap();
    assert!(ack.authenticated);
    assert_eq!((ack.context_engine_id.as_slice(), ack.context_name.as_slice()), (b"senders-own-engine".as_slice(), b"site-a".as_slice()));
    assert_eq!((ack.msg_id, ack.pdu.ptype, ack.pdu.request_id), (9, PduType::Response, 77));

    // An inform sent authenticated but in the clear is acknowledged in the clear too.
    let inform = sender.encode_reply(10, &link_down(PduType::Inform), b"senders-own-engine", b"", true, false);
    let (out, reply) = rx.handle(&inform, from());
    assert_eq!((accepted(out).authenticated, accepted_encrypted(&reply)), (true, false));
}

/// Whether a v3 message has its privacy flag set.
fn accepted_encrypted(reply: &Option<Vec<u8>>) -> bool {
    super_snmp_core::v3::peek(reply.as_ref().unwrap()).unwrap().encrypted
}
