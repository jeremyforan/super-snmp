//! Helpers for polling values over time: reading several objects in one
//! request and turning counters into rates.

use crate::client::{Session, SnmpError};
use crate::oid::Oid;
use crate::pdu::Value;

/// The value as a number, when it is one.
pub fn numeric(value: &Value) -> Option<f64> {
    Some(match value {
        Value::Integer(v) => *v as f64,
        Value::Counter32(v) | Value::Gauge32(v) | Value::TimeTicks(v) => *v as f64,
        Value::Counter64(v) => *v as f64,
        _ => return None,
    })
}

/// Counters only ever mean something as a difference between two readings.
pub fn is_counter(value: &Value) -> bool {
    matches!(value, Value::Counter32(_) | Value::Counter64(_))
}

/// Change per second between two readings of a counter, `seconds` apart.
///
/// A 32-bit counter that went backwards is taken to have wrapped once, unless
/// the implied jump is more than half its range, which means the device
/// restarted or the counter was cleared. In that case, and for a 64-bit
/// counter that went backwards, there is no meaningful rate.
pub fn rate(previous: &Value, current: &Value, seconds: f64) -> Option<f64> {
    if seconds <= 0.0 {
        return None;
    }
    let delta = match (previous, current) {
        (Value::Counter32(a), Value::Counter32(b)) if b >= a => (b - a) as f64,
        (Value::Counter32(a), Value::Counter32(b)) => {
            let wrapped = (1u64 << 32) - *a as u64 + *b as u64;
            if wrapped > 1 << 31 {
                return None;
            }
            wrapped as f64
        }
        (Value::Counter64(a), Value::Counter64(b)) if b >= a => (b - a) as f64,
        (Value::Counter64(_), Value::Counter64(_)) => return None,
        (a, b) => numeric(b)? - numeric(a)?,
    };
    Some(delta / seconds)
}

/// GETs many objects, giving each its own result. Objects are grouped into
/// few requests where the protocol allows it; on SNMPv1, where one missing
/// object fails the whole request, each is asked for separately.
pub fn get_many(session: &mut Session, oids: &[Oid]) -> Vec<Result<Value, String>> {
    let one_by_one = |session: &mut Session, oids: &[Oid]| -> Vec<Result<Value, String>> {
        let mut out: Vec<Result<Value, String>> = Vec::with_capacity(oids.len());
        let mut dead: Option<String> = None;
        for oid in oids {
            // After a timeout the rest would only time out too.
            if let Some(e) = &dead {
                out.push(Err(e.clone()));
                continue;
            }
            match session.get(std::slice::from_ref(oid)) {
                Ok(vbs) => out.push(checked(vbs.into_iter().next().map(|vb| vb.value))),
                Err(e) => {
                    if matches!(e, SnmpError::Timeout | SnmpError::Io(_) | SnmpError::Security(_)) {
                        dead = Some(e.to_string());
                    }
                    out.push(Err(e.to_string()));
                }
            }
        }
        out
    };
    if session.is_v1() {
        return one_by_one(session, oids);
    }
    let mut out = Vec::with_capacity(oids.len());
    for chunk in oids.chunks(20) {
        match session.get(chunk) {
            Ok(vbs) if vbs.len() == chunk.len() => out.extend(vbs.into_iter().map(|vb| checked(Some(vb.value)))),
            Ok(_) | Err(SnmpError::Agent { .. }) => out.extend(one_by_one(session, chunk)),
            Err(e) => out.extend(chunk.iter().map(|_| Err(e.to_string()))),
        }
    }
    out
}

fn checked(value: Option<Value>) -> Result<Value, String> {
    match value {
        Some(Value::NoSuchObject) => Err("the device has no such object".into()),
        Some(Value::NoSuchInstance) => Err("the device has no such instance".into()),
        Some(Value::EndOfMibView) => Err("end of the MIB".into()),
        Some(v) => Ok(v),
        None => Err("empty response".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_rates_handle_wrap_and_reset() {
        assert_eq!(rate(&Value::Counter32(1000), &Value::Counter32(3000), 2.0), Some(1000.0));
        // Wrapped once: 96 up to the limit, then 204 more.
        assert_eq!(rate(&Value::Counter32(u32::MAX - 95), &Value::Counter32(204), 3.0), Some(100.0));
        // A drop from a low reading cannot be one wrap: the device restarted.
        assert_eq!(rate(&Value::Counter32(1_000_000_000), &Value::Counter32(5), 1.0), None);
        assert_eq!(rate(&Value::Counter64(10), &Value::Counter64(5), 1.0), None);
        assert_eq!(rate(&Value::Counter64(u64::MAX - 10), &Value::Counter64(u64::MAX), 5.0), Some(2.0));
        assert_eq!(rate(&Value::Gauge32(50), &Value::Gauge32(20), 10.0), Some(-3.0));
        assert_eq!(rate(&Value::Counter32(1), &Value::Counter32(2), 0.0), None);
        assert_eq!(numeric(&Value::OctetString(b"x".to_vec())), None);
    }
}
