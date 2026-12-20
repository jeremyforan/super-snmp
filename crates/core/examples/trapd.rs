//! Prints every trap and inform received on a UDP port. A development aid
//! for checking the receiver against real senders:
//!
//! ```sh
//! cargo run -p super-snmp-core --example trapd -- 11162 [v3-user sha1|sha256 auth-password aes128 priv-password]
//! ```

use std::time::Duration;

use super_snmp_core::trap::{Listener, Outcome};
use super_snmp_core::v3::{AuthProtocol, PrivProtocol, V3Params};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let port: u16 = args.first().and_then(|p| p.parse().ok()).unwrap_or(1162);
    let mut users = Vec::new();
    if let [_, user, auth, auth_password, _, priv_password] = args.as_slice() {
        let auth = if auth == "sha256" { AuthProtocol::Sha256 } else { AuthProtocol::Sha1 };
        users.push(V3Params {
            username: user.clone(),
            auth: Some((auth, auth_password.clone())),
            privacy: Some((PrivProtocol::Aes128, priv_password.clone())),
            context_name: String::new(),
        });
    }
    let mut listener = Listener::bind(port, users).unwrap_or_else(|e| {
        eprintln!("{e}");
        std::process::exit(1)
    });
    eprintln!("listening on UDP port {}", listener.port());
    loop {
        match listener.poll(Duration::from_secs(1)) {
            Some(Outcome::Notification(n)) => {
                let oid = n.trap_oid.as_ref().map(|o| o.to_string()).unwrap_or_default();
                println!("{} {:?} {} from {} ({} objects)", n.version.label(), n.kind, oid, n.from, n.varbinds.len());
            }
            Some(Outcome::Rejected { from, reason }) => println!("rejected from {from}: {reason}"),
            Some(Outcome::Ignored) | None => {}
        }
    }
}
