//! CSV output for results, monitor samples, traps and discovered devices.

/// Renders rows as RFC 4180 CSV with CRLF line ends.
///
/// Text that a spreadsheet would run as a formula (it comes from devices, so
/// it is not trusted) is prefixed with an apostrophe. Plain numbers are left alone.
pub fn csv<R: AsRef<[String]>>(headers: &[&str], rows: impl IntoIterator<Item = R>) -> String {
    let mut out = String::new();
    let mut line = |cells: &mut dyn Iterator<Item = &str>| {
        let mut first = true;
        for cell in cells {
            if !std::mem::take(&mut first) {
                out.push(',');
            }
            out.push_str(&field(cell));
        }
        out.push_str("\r\n");
    };
    line(&mut headers.iter().copied());
    for row in rows {
        line(&mut row.as_ref().iter().map(String::as_str));
    }
    out
}

fn field(text: &str) -> String {
    let risky = text.starts_with(['=', '+', '-', '@', '\t', '\r']) && text.parse::<f64>().is_err();
    let text = if risky { format!("'{text}") } else { text.to_string() };
    if text.contains([',', '"', '\n', '\r']) || text.starts_with(' ') || text.ends_with(' ') {
        format!("\"{}\"", text.replace('"', "\"\""))
    } else {
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_and_neutralises_formulas() {
        let rows = vec![
            vec!["ifDescr.1".to_string(), "Gi1/0/1, uplink".to_string()],
            vec!["say \"hi\"".to_string(), "-42".to_string()],
            vec!["=cmd|' /C calc'!A0".to_string(), "two\nlines".to_string()],
        ];
        let text = csv(&["Object", "Value"], rows);
        assert_eq!(
            text,
            "Object,Value\r\nifDescr.1,\"Gi1/0/1, uplink\"\r\n\"say \"\"hi\"\"\",-42\r\n'=cmd|' /C calc'!A0,\"two\nlines\"\r\n"
        );
    }
}
