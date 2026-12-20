//! Host availability checks: an ICMP echo and an SNMP request.
//!
//! The two answer different questions. ICMP says the address is alive; the
//! SNMP check says the agent answers with the configured credentials. A
//! device can pass one and fail the other, so both are reported.
//!
//! ICMP uses the operating system's own `ping` command. Sending ICMP directly
//! needs raw sockets, which require administrator rights on Windows and on
//! some Linux setups; `ping` ships with every supported OS and already has
//! the privilege.

use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::client::{Session, Target};
use crate::oid::Oid;
use crate::pdu::Value;

#[derive(Clone, Debug)]
pub struct SnmpReply {
    /// Time for the whole exchange, including SNMPv3 engine discovery.
    pub elapsed: Duration,
    /// sysUpTime in hundredths of a second, when the agent returned it.
    pub uptime: Option<u32>,
}

#[derive(Clone, Debug)]
pub struct PingReport {
    pub icmp: Result<Duration, String>,
    /// `None` when the host has no usable connection profile.
    pub snmp: Option<Result<SnmpReply, String>>,
}

impl PingReport {
    pub fn icmp_ok(&self) -> bool {
        self.icmp.is_ok()
    }
    pub fn snmp_ok(&self) -> bool {
        matches!(self.snmp, Some(Ok(_)))
    }
}

/// Extracts the round-trip time from `ping` output (`time=1.23 ms`, `time<1ms`).
fn parse_time(output: &str) -> Option<Duration> {
    let lower = output.to_lowercase();
    let at = lower.find("time=").or_else(|| lower.find("time<"))? + 5;
    let number: String = lower[at..].chars().take_while(|c| c.is_ascii_digit() || *c == '.').collect();
    let ms: f64 = number.parse().ok()?;
    Some(Duration::from_secs_f64(ms / 1000.0))
}

/// Sends one ICMP echo request and returns the round-trip time.
pub fn icmp(host: &str, timeout: Duration) -> Result<Duration, String> {
    let host = host.trim();
    // The host is passed as an argument to `ping`; never let it look like an option.
    if host.is_empty() || host.starts_with('-') || host.contains(char::is_whitespace) {
        return Err("not a valid address".into());
    }
    let v6 = host.contains(':');
    let secs = timeout.as_secs().max(1).to_string();
    let millis = timeout.as_millis().max(1000).to_string();
    let mut cmd;
    if cfg!(windows) {
        cmd = Command::new("ping");
        cmd.args(["-n", "1", "-w", &millis]);
        if v6 {
            cmd.arg("-6");
        }
    } else if cfg!(target_os = "macos") {
        // macOS has a separate ping6 without a per-packet timeout flag.
        cmd = Command::new(if v6 { "ping6" } else { "ping" });
        cmd.args(["-c", "1"]);
        if !v6 {
            cmd.args(["-t", &secs]);
        }
    } else {
        cmd = Command::new("ping");
        cmd.args(["-c", "1", "-W", &secs]);
        if v6 {
            cmd.arg("-6");
        }
    }
    cmd.arg(host).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let start = Instant::now();
    let mut child = cmd.spawn().map_err(|e| format!("cannot run the system ping command: {e}"))?;
    // Enforce the timeout ourselves too: name resolution inside ping can stall.
    let deadline = start + timeout + Duration::from_secs(2);
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("no reply (timeout)".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(e) => return Err(e.to_string()),
        }
    }
    let elapsed = start.elapsed();
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    // Windows exits 0 for "destination host unreachable"; a real reply carries a TTL.
    let replied = out.status.success() && (!cfg!(windows) || stdout.to_uppercase().contains("TTL="));
    if replied {
        return Ok(parse_time(&stdout).unwrap_or(elapsed));
    }
    let stderr = String::from_utf8_lossy(&out.stderr).to_lowercase();
    Err(
        if stderr.contains("unknown host")
            || stderr.contains("cannot resolve")
            || stderr.contains("not known")
            || stdout.contains("could not find host")
        {
            "host name does not resolve".to_string()
        } else {
            "no reply".to_string()
        },
    )
}

/// Asks the agent for sysUpTime using the host's own credentials.
pub fn snmp(mut target: Target, timeout: Duration) -> Result<SnmpReply, String> {
    // A reachability check should fail fast.
    target.retries = target.retries.min(1);
    target.timeout = timeout;
    let start = Instant::now();
    let mut session = Session::open(target).map_err(|e| e.to_string())?;
    let up_time: Oid = Oid(vec![1, 3, 6, 1, 2, 1, 1, 3, 0]);
    let reply = session.get(std::slice::from_ref(&up_time)).map_err(|e| e.to_string())?;
    let uptime = reply.first().and_then(|vb| match vb.value {
        Value::TimeTicks(t) => Some(t),
        _ => None,
    });
    Ok(SnmpReply { elapsed: start.elapsed(), uptime })
}

/// Runs both checks at the same time, each waiting up to `timeout`. `host` is
/// the bare address for ICMP.
pub fn check(host: &str, target: Option<Target>, timeout: Duration) -> PingReport {
    std::thread::scope(|s| {
        let icmp_job = s.spawn(|| icmp(host, timeout));
        let snmp_result = target.map(|t| snmp(t, timeout));
        let icmp_result = icmp_job.join().unwrap_or_else(|_| Err("ping failed unexpectedly".into()));
        PingReport { icmp: icmp_result, snmp: snmp_result }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ping_output_from_each_os() {
        let mac = "64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.094 ms";
        let linux = "64 bytes from 10.0.0.1: icmp_seq=1 ttl=63 time=12.3 ms";
        let win = "Reply from 10.0.0.1: bytes=32 time<1ms TTL=64";
        let win2 = "Reply from 10.0.0.1: bytes=32 time=23ms TTL=64";
        assert_eq!(parse_time(mac), Some(Duration::from_micros(94)));
        assert_eq!(parse_time(linux), Some(Duration::from_micros(12_300)));
        assert_eq!(parse_time(win), Some(Duration::from_millis(1)));
        assert_eq!(parse_time(win2), Some(Duration::from_millis(23)));
        assert_eq!(parse_time("Request timed out."), None);
    }

    #[test]
    fn rejects_option_like_hosts() {
        for bad in ["", "  ", "-f", "-c 100000 10.0.0.1", "10.0.0.1 -f"] {
            assert_eq!(icmp(bad, Duration::from_secs(1)).unwrap_err(), "not a valid address", "{bad:?}");
        }
    }
}
