//! Tolerant SMIv1/SMIv2 parser.
//!
//! Real-world MIBs are often malformed, so this parser never gives up on a
//! file: a definition that cannot be parsed is recorded as an issue and
//! skipped, and parsing resumes at the next definition.

use super::model::*;

#[derive(Clone, Debug, PartialEq)]
enum Tok {
    Ident(String),
    Num(i64),
    Str(String),
    Assign,
    Sym(char),
    DotDot,
    Eof,
}

fn lex(src: &str) -> Vec<(Tok, u32)> {
    let b = src.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 6);
    let (mut i, mut line) = (0usize, 1u32);
    while i < b.len() {
        let c = b[i];
        match c {
            b'\n' => {
                line += 1;
                i += 1;
            }
            c if c.is_ascii_whitespace() => i += 1,
            b'-' if b.get(i + 1) == Some(&b'-') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            b'"' => {
                let start_line = line;
                let mut s = Vec::new();
                i += 1;
                while i < b.len() {
                    if b[i] == b'"' {
                        if b.get(i + 1) == Some(&b'"') {
                            s.push(b'"');
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    if b[i] == b'\n' {
                        line += 1;
                    }
                    s.push(b[i]);
                    i += 1;
                }
                i += 1;
                out.push((Tok::Str(String::from_utf8_lossy(&s).into_owned()), start_line));
            }
            b'\'' => {
                // Hex or binary string: 'FF00'H or '0101'B.
                let start = i + 1;
                let mut j = start;
                while j < b.len() && b[j] != b'\'' && b[j] != b'\n' {
                    j += 1;
                }
                let body = String::from_utf8_lossy(&b[start..j.min(b.len())]).into_owned();
                i = (j + 1).min(b.len());
                let radix = match b.get(i) {
                    Some(b'H') | Some(b'h') => 16,
                    Some(b'B') | Some(b'b') => 2,
                    _ => 0,
                };
                if radix != 0 {
                    i += 1;
                }
                let clean: String = body.chars().filter(|c| !c.is_whitespace()).collect();
                match i64::from_str_radix(&clean, if radix == 0 { 16 } else { radix }) {
                    Ok(n) if radix != 0 => out.push((Tok::Num(n), line)),
                    _ => out.push((Tok::Str(body), line)),
                }
            }
            b':' if b[i..].starts_with(b"::=") => {
                out.push((Tok::Assign, line));
                i += 3;
            }
            b'.' if b.get(i + 1) == Some(&b'.') => {
                out.push((Tok::DotDot, line));
                i += 2;
            }
            c if c.is_ascii_digit() || (c == b'-' && b.get(i + 1).is_some_and(|d| d.is_ascii_digit())) => {
                let start = i;
                i += 1;
                while i < b.len() && b[i].is_ascii_digit() {
                    i += 1;
                }
                let text = std::str::from_utf8(&b[start..i]).unwrap_or("0");
                let n = text.parse::<i64>().unwrap_or(if c == b'-' { i64::MIN } else { i64::MAX });
                out.push((Tok::Num(n), line));
            }
            c if c.is_ascii_alphabetic() => {
                let start = i;
                while i < b.len() {
                    let d = b[i];
                    if d.is_ascii_alphanumeric() || d == b'_' {
                        i += 1;
                    } else if d == b'-' && b.get(i + 1) != Some(&b'-') && b.get(i + 1).is_some_and(|n| n.is_ascii_alphanumeric()) {
                        i += 1;
                    } else {
                        break;
                    }
                }
                out.push((Tok::Ident(String::from_utf8_lossy(&b[start..i]).into_owned()), line));
            }
            c if c.is_ascii() => {
                out.push((Tok::Sym(c as char), line));
                i += 1;
            }
            _ => i += 1,
        }
    }
    out.push((Tok::Eof, line));
    out
}

fn macro_kind(name: &str) -> Option<Kind> {
    Some(match name {
        "OBJECT-TYPE" => Kind::ObjectType,
        "MODULE-IDENTITY" => Kind::ModuleIdentity,
        "OBJECT-IDENTITY" => Kind::ObjectIdentity,
        "NOTIFICATION-TYPE" => Kind::NotificationType,
        "TRAP-TYPE" => Kind::TrapType,
        "OBJECT-GROUP" => Kind::ObjectGroup,
        "NOTIFICATION-GROUP" => Kind::NotificationGroup,
        "MODULE-COMPLIANCE" => Kind::ModuleCompliance,
        "AGENT-CAPABILITIES" => Kind::AgentCapabilities,
        _ => return None,
    })
}

struct Parser {
    toks: Vec<(Tok, u32)>,
    pos: usize,
}

type PResult<T> = Result<T, String>;

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].0
    }
    fn peek_at(&self, n: usize) -> &Tok {
        &self.toks[(self.pos + n).min(self.toks.len() - 1)].0
    }
    fn line(&self) -> u32 {
        self.toks[self.pos.min(self.toks.len() - 1)].1
    }
    fn next(&mut self) -> Tok {
        let t = self.peek().clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }
    fn at_eof(&self) -> bool {
        *self.peek() == Tok::Eof
    }
    fn is_ident(&self, n: usize, s: &str) -> bool {
        matches!(self.peek_at(n), Tok::Ident(i) if i == s)
    }
    fn is_sym(&self, n: usize, c: char) -> bool {
        *self.peek_at(n) == Tok::Sym(c)
    }
    fn eat_sym(&mut self, c: char) -> bool {
        let hit = self.is_sym(0, c);
        if hit {
            self.pos += 1;
        }
        hit
    }
    fn ident(&mut self) -> PResult<String> {
        match self.next() {
            Tok::Ident(s) => Ok(s),
            t => Err(format!("expected a name, found {}", describe(&t))),
        }
    }
    fn string(&mut self) -> PResult<String> {
        match self.next() {
            Tok::Str(s) => Ok(s),
            t => Err(format!("expected a quoted string, found {}", describe(&t))),
        }
    }

    /// Skips a balanced group that starts at the current `open` symbol.
    fn skip_group(&mut self, open: char, close: char) {
        let mut depth = 0;
        while !self.at_eof() {
            match self.next() {
                Tok::Sym(c) if c == open => depth += 1,
                Tok::Sym(c) if c == close => {
                    depth -= 1;
                    if depth <= 0 {
                        return;
                    }
                }
                _ => {}
            }
        }
    }

    /// Collects a balanced group as display text, e.g. `(SIZE (0..255))`.
    fn group_text(&mut self, open: char, close: char) -> String {
        let mut depth = 0;
        let mut s = String::new();
        while !self.at_eof() {
            let t = self.next();
            match &t {
                Tok::Sym(c) if *c == open => depth += 1,
                Tok::Sym(c) if *c == close => depth -= 1,
                _ => {}
            }
            match &t {
                Tok::Ident(i) => {
                    if s.ends_with(|c: char| c.is_alphanumeric()) {
                        s.push(' ');
                    }
                    s.push_str(i);
                    s.push(' ');
                }
                Tok::Num(n) => s.push_str(&n.to_string()),
                Tok::Str(v) => s.push_str(&format!("\"{v}\"")),
                Tok::DotDot => s.push_str(".."),
                Tok::Assign => s.push_str("::="),
                Tok::Sym(c) => {
                    if *c == close || *c == '|' {
                        while s.ends_with(' ') {
                            s.pop();
                        }
                    }
                    s.push(*c);
                    if *c == '|' {
                        s.insert(s.len() - 1, ' ');
                        s.push(' ');
                    }
                }
                Tok::Eof => {}
            }
            if depth <= 0 {
                break;
            }
        }
        s
    }

    fn at_definition_start(&self) -> bool {
        matches!(self.peek(), Tok::Ident(_)) && (*self.peek_at(1) == Tok::Assign || self.at_object_definition())
    }

    /// Like `at_definition_start` but ignores `Name ::=`, which inside a
    /// macro is just its last clause (e.g. `MODULE ::= { ... }`).
    fn at_object_definition(&self) -> bool {
        let Tok::Ident(_) = self.peek() else { return false };
        match self.peek_at(1) {
            Tok::Ident(k) if k == "OBJECT" => self.is_ident(2, "IDENTIFIER") && *self.peek_at(3) == Tok::Assign,
            Tok::Ident(k) => k == "MACRO" || macro_kind(k).is_some(),
            _ => false,
        }
    }

    fn recover(&mut self) {
        self.pos += 1;
        while !self.at_eof() && !self.at_definition_start() && !self.is_ident(0, "END") {
            self.pos += 1;
        }
    }

    fn parse_file(&mut self) -> Vec<Module> {
        let mut modules = Vec::new();
        while !self.at_eof() {
            // Find `<Name> [{ oid }] DEFINITIONS ... ::= BEGIN`.
            let Tok::Ident(name) = self.peek().clone() else {
                self.pos += 1;
                continue;
            };
            let mut look = 1;
            if self.is_sym(1, '{') {
                while !matches!(self.peek_at(look), Tok::Sym('}') | Tok::Eof) {
                    look += 1;
                }
                look += 1;
            }
            if !self.is_ident(look, "DEFINITIONS") {
                self.pos += 1;
                continue;
            }
            self.pos += look + 1;
            while !self.at_eof() && !self.is_ident(0, "BEGIN") {
                self.pos += 1;
            }
            self.pos += 1;
            modules.push(self.parse_module(name));
        }
        modules
    }

    fn parse_module(&mut self, name: String) -> Module {
        let mut m = Module { name, ..Default::default() };
        loop {
            if self.at_eof() {
                m.issues.push(Issue { line: self.line(), message: "module is missing its END".into() });
                break;
            }
            if self.is_ident(0, "END") && !self.at_definition_start() {
                self.pos += 1;
                break;
            }
            let line = self.line();
            let start = self.pos;
            let result: PResult<()> = (|| {
                let name = match self.next() {
                    Tok::Ident(n) => n,
                    t => return Err(format!("unexpected {}", describe(&t))),
                };
                match name.as_str() {
                    "IMPORTS" => return self.parse_imports(&mut m),
                    "EXPORTS" => {
                        while !self.at_eof() && !self.eat_sym(';') {
                            self.pos += 1;
                        }
                        return Ok(());
                    }
                    _ => {}
                }
                match self.peek().clone() {
                    Tok::Assign => {
                        self.pos += 1;
                        let t = self.parse_type_assignment(name, line)?;
                        m.types.push(t);
                    }
                    Tok::Ident(k) if k == "MACRO" => {
                        while !self.at_eof() && !self.is_ident(0, "END") {
                            self.pos += 1;
                        }
                        self.pos += 1;
                    }
                    Tok::Ident(k) if k == "OBJECT" && self.is_ident(1, "IDENTIFIER") => {
                        self.pos += 2;
                        if self.next() != Tok::Assign {
                            return Err(format!("expected ::= after '{name} OBJECT IDENTIFIER'"));
                        }
                        let oid = self.parse_oid_value()?;
                        m.defs.push(Definition { name, kind: Kind::ObjectIdentifier, oid, line, ..Default::default() });
                    }
                    Tok::Ident(k) if macro_kind(&k).is_some() => {
                        self.pos += 1;
                        let d = self.parse_macro(name, macro_kind(&k).unwrap(), line)?;
                        m.defs.push(d);
                    }
                    t => return Err(format!("cannot parse definition of '{name}' (unexpected {})", describe(&t))),
                }
                Ok(())
            })();
            if let Err(message) = result {
                m.issues.push(Issue { line, message });
                // Rescan from just after the failed definition's name: the error
                // may have been detected at the start of the next definition.
                self.pos = start;
                self.recover();
            }
        }
        m
    }

    fn parse_imports(&mut self, m: &mut Module) -> PResult<()> {
        let mut symbols = Vec::new();
        loop {
            // A missing ';' is common: stop when the first definition begins.
            if symbols.is_empty() && self.at_definition_start() {
                break;
            }
            match self.next() {
                Tok::Sym(';') => break,
                Tok::Ident(s) if s == "FROM" => {
                    let module = self.ident()?;
                    if self.is_sym(0, '{') {
                        self.skip_group('{', '}');
                    }
                    m.imports.push(Import { module, symbols: std::mem::take(&mut symbols) });
                }
                Tok::Ident(s) => symbols.push(s),
                Tok::Eof => return Err("IMPORTS is not terminated by ';'".into()),
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_type_assignment(&mut self, name: String, line: u32) -> PResult<TypeDef> {
        let mut t = TypeDef { name, line, ..Default::default() };
        if self.is_ident(0, "TEXTUAL-CONVENTION") {
            self.pos += 1;
            loop {
                match self.next() {
                    Tok::Ident(k) => match k.as_str() {
                        "DISPLAY-HINT" => t.display_hint = Some(self.string()?),
                        "STATUS" => t.status = self.ident()?,
                        "DESCRIPTION" => t.description = self.string()?,
                        "REFERENCE" => {
                            self.string()?;
                        }
                        "SYNTAX" => {
                            t.syntax = self.parse_type()?;
                            break;
                        }
                        other => return Err(format!("unexpected '{other}' in TEXTUAL-CONVENTION")),
                    },
                    other => return Err(format!("unexpected {} in TEXTUAL-CONVENTION", describe(&other))),
                }
            }
        } else {
            t.syntax = self.parse_type()?;
        }
        Ok(t)
    }

    fn parse_type(&mut self) -> PResult<Syntax> {
        if self.is_sym(0, '[') {
            self.skip_group('[', ']');
            if self.is_ident(0, "IMPLICIT") || self.is_ident(0, "EXPLICIT") {
                self.pos += 1;
            }
        }
        let mut s = Syntax::default();
        let first = self.ident()?;
        match first.as_str() {
            "SEQUENCE" | "CHOICE" => {
                if self.is_ident(0, "OF") {
                    self.pos += 1;
                    let inner = self.parse_type()?;
                    s.name = "SEQUENCE OF".into();
                    s.sequence_of = Some(inner.name);
                    return Ok(s);
                }
                if self.is_sym(0, '(') {
                    // `SEQUENCE (SIZE (..)) OF X`
                    self.skip_group('(', ')');
                    if self.is_ident(0, "OF") {
                        self.pos += 1;
                        let inner = self.parse_type()?;
                        s.name = "SEQUENCE OF".into();
                        s.sequence_of = Some(inner.name);
                        return Ok(s);
                    }
                }
                s.name = first;
                if self.is_sym(0, '{') {
                    self.skip_group('{', '}');
                }
                return Ok(s);
            }
            "OBJECT" if self.is_ident(0, "IDENTIFIER") => {
                self.pos += 1;
                s.name = "OBJECT IDENTIFIER".into();
            }
            "OCTET" if self.is_ident(0, "STRING") => {
                self.pos += 1;
                s.name = "OCTET STRING".into();
            }
            _ => {
                s.name = first;
                // Module-qualified type reference: `Module.Type`.
                if self.is_sym(0, '.') && matches!(self.peek_at(1), Tok::Ident(_)) {
                    self.pos += 1;
                    s.name = self.ident()?;
                }
            }
        }
        if self.is_sym(0, '{') {
            self.pos += 1;
            loop {
                match self.next() {
                    Tok::Sym('}') => break,
                    Tok::Sym(',') => {}
                    Tok::Ident(label) if self.eat_sym('(') => {
                        if let Tok::Num(n) = self.next() {
                            s.enums.push((label, n));
                        }
                        while !self.at_eof() && !self.eat_sym(')') {
                            self.pos += 1;
                        }
                    }
                    Tok::Eof => return Err("unterminated enumeration".into()),
                    _ => {}
                }
            }
        }
        if self.is_sym(0, '(') {
            s.constraint = Some(self.group_text('(', ')'));
        }
        Ok(s)
    }

    fn parse_oid_value(&mut self) -> PResult<Vec<OidPart>> {
        if !self.eat_sym('{') {
            return Err(format!("expected '{{' to begin an OID value, found {}", describe(self.peek())));
        }
        let mut parts = Vec::new();
        loop {
            match self.next() {
                Tok::Sym('}') => break,
                Tok::Num(n) => parts.push(OidPart::Num(n.clamp(0, u32::MAX as i64) as u32)),
                Tok::Ident(mut name) => {
                    if self.is_sym(0, '.') && matches!(self.peek_at(1), Tok::Ident(_)) {
                        self.pos += 1;
                        name = self.ident()?;
                    }
                    if self.eat_sym('(') {
                        let n = match self.next() {
                            Tok::Num(n) => n.clamp(0, u32::MAX as i64) as u32,
                            t => return Err(format!("expected a number in OID value, found {}", describe(&t))),
                        };
                        self.eat_sym(')');
                        parts.push(OidPart::Named(name, n));
                    } else {
                        parts.push(OidPart::Name(name));
                    }
                }
                t => return Err(format!("unexpected {} in OID value", describe(&t))),
            }
        }
        if parts.is_empty() {
            return Err("empty OID value".into());
        }
        Ok(parts)
    }

    fn name_list(&mut self) -> PResult<Vec<String>> {
        let mut names = Vec::new();
        if !self.eat_sym('{') {
            return Err("expected '{'".into());
        }
        loop {
            match self.next() {
                Tok::Sym('}') => break,
                Tok::Ident(s) if s == "IMPLIED" => {}
                Tok::Ident(s) => names.push(s),
                Tok::Eof => return Err("unterminated list".into()),
                _ => {}
            }
        }
        Ok(names)
    }

    fn parse_macro(&mut self, name: String, kind: Kind, line: u32) -> PResult<Definition> {
        let mut d = Definition { name, kind, line, ..Default::default() };
        let mut enterprise: Option<Vec<OidPart>> = None;
        let mut seen_description = false;
        loop {
            match self.peek().clone() {
                Tok::Assign => {
                    self.pos += 1;
                    break;
                }
                Tok::Eof => return Err(format!("'{}' has no ::= value", d.name)),
                Tok::Sym('{') => self.skip_group('{', '}'),
                Tok::Ident(k) => {
                    // A new definition starting here means this one was never finished.
                    if self.at_object_definition() {
                        return Err(format!("'{}' has no ::= value", d.name));
                    }
                    self.pos += 1;
                    match k.as_str() {
                        "SYNTAX" | "WRITE-SYNTAX" => {
                            let s = self.parse_type()?;
                            if d.syntax.is_none() && k == "SYNTAX" && kind == Kind::ObjectType {
                                d.syntax = Some(s);
                            }
                        }
                        "ACCESS" | "MAX-ACCESS" => {
                            let a = self.ident()?;
                            if d.access.is_empty() {
                                d.access = a;
                            }
                        }
                        "STATUS" => {
                            let s = self.ident()?;
                            if d.status.is_empty() {
                                d.status = s;
                            }
                        }
                        "DESCRIPTION" => {
                            let s = self.string()?;
                            if !seen_description {
                                d.description = s;
                                seen_description = true;
                            }
                        }
                        "UNITS" => d.units = self.string()?,
                        "INDEX" => d.index = self.name_list()?,
                        "AUGMENTS" => d.augments = self.name_list()?.into_iter().next(),
                        "OBJECTS" | "VARIABLES" | "NOTIFICATIONS" => {
                            let l = self.name_list()?;
                            if d.objects.is_empty() {
                                d.objects = l;
                            }
                        }
                        "ENTERPRISE" => {
                            enterprise =
                                Some(if self.is_sym(0, '{') { self.parse_oid_value()? } else { vec![OidPart::Name(self.ident()?)] });
                        }
                        _ => {}
                    }
                }
                _ => self.pos += 1,
            }
        }
        d.oid = match self.peek().clone() {
            Tok::Sym('{') => self.parse_oid_value()?,
            // SMIv1 TRAP-TYPE: the value is the specific-trap number and the
            // OID is enterprise.0.number (RFC 2576 section 3.1).
            Tok::Num(n) if kind == Kind::TrapType => {
                self.pos += 1;
                let mut parts = enterprise.ok_or_else(|| format!("TRAP-TYPE '{}' has no ENTERPRISE", d.name))?;
                parts.push(OidPart::Num(0));
                parts.push(OidPart::Num(n.clamp(0, u32::MAX as i64) as u32));
                parts
            }
            t => return Err(format!("'{}' has an invalid value ({})", d.name, describe(&t))),
        };
        Ok(d)
    }
}

fn describe(t: &Tok) -> String {
    match t {
        Tok::Ident(s) => format!("'{s}'"),
        Tok::Num(n) => format!("number {n}"),
        Tok::Str(_) => "a quoted string".into(),
        Tok::Assign => "'::='".into(),
        Tok::Sym(c) => format!("'{c}'"),
        Tok::DotDot => "'..'".into(),
        Tok::Eof => "end of file".into(),
    }
}

/// Parses every module found in `source`. Never fails: problems are reported
/// in each module's `issues`. Returns an empty list if no module was found.
pub fn parse(source: &str) -> Vec<Module> {
    let mut p = Parser { toks: lex(source), pos: 0 };
    p.parse_file()
}
