//! Parser, resolver, formatting, search and table tests on a small MIB that
//! exercises the constructs real MIBs use, including broken ones.

use std::sync::Arc;

use super_snmp_core::mib::view::{SetType, format_plain};
use super_snmp_core::mib::{Library, MibView, NodeKind, parser};
use super_snmp_core::search::{MatchedOn, SearchIndex};
use super_snmp_core::{Oid, Value, VarBind, table};

const ACME: &str = r#"
-- A comment with "quotes" and ::= noise
ACME-WIDGET-MIB DEFINITIONS ::= BEGIN

IMPORTS
    MODULE-IDENTITY, OBJECT-TYPE, NOTIFICATION-TYPE, Integer32, Counter64, enterprises
        FROM SNMPv2-SMI
    TEXTUAL-CONVENTION, DisplayString, MacAddress
        FROM SNMPv2-TC
    acmeBase
        FROM ACME-SMI;

acmeWidgets MODULE-IDENTITY
    LAST-UPDATED "202401010000Z"
    ORGANIZATION "Acme"
    CONTACT-INFO "nobody"
    DESCRIPTION
        "Widgets.

         Second paragraph with a ""quoted"" word."
    REVISION "202401010000Z"
    DESCRIPTION "Initial."
    ::= { acmeBase 7 }

WidgetState ::= TEXTUAL-CONVENTION
    STATUS current
    DESCRIPTION "State of a widget."
    SYNTAX INTEGER { idle(1), spinning(2), broken(3) }

acmeObjects OBJECT IDENTIFIER ::= { acmeWidgets 1 }

widgetCount OBJECT-TYPE
    SYNTAX Integer32 (0..1000)
    UNITS "widgets"
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Number of widgets installed in the chassis."
    DEFVAL { 0 }
    ::= { acmeObjects 1 }

widgetTable OBJECT-TYPE
    SYNTAX SEQUENCE OF WidgetEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "Table of widgets."
    ::= { acmeObjects 2 }

widgetEntry OBJECT-TYPE
    SYNTAX WidgetEntry
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "One widget."
    INDEX { widgetIndex }
    ::= { widgetTable 1 }

WidgetEntry ::= SEQUENCE {
    widgetIndex Integer32,
    widgetName  DisplayString,
    widgetState WidgetState,
    widgetMac   MacAddress,
    widgetFlags BITS
}

widgetIndex OBJECT-TYPE
    SYNTAX Integer32 (1..2147483647)
    MAX-ACCESS not-accessible
    STATUS current
    DESCRIPTION "Index."
    ::= { widgetEntry 1 }

widgetName OBJECT-TYPE
    SYNTAX DisplayString (SIZE (0..64))
    MAX-ACCESS read-write
    STATUS current
    DESCRIPTION "Administratively assigned name."
    ::= { widgetEntry 2 }

widgetState OBJECT-TYPE
    SYNTAX WidgetState
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Current state."
    ::= { widgetEntry 3 }

widgetBroken OBJECT-TYPE
    SYNTAX
    MAX-ACCESS read-only
    this definition is garbage and has no value

widgetMac OBJECT-TYPE
    SYNTAX MacAddress
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Burned-in address."
    ::= { widgetEntry 4 }

widgetFlags OBJECT-TYPE
    SYNTAX BITS { hot(0), loud(1), wobbly(9) }
    MAX-ACCESS read-only
    STATUS current
    DESCRIPTION "Condition flags."
    ::= { widgetEntry 5 }

widgetFailed NOTIFICATION-TYPE
    OBJECTS { widgetName, widgetState }
    STATUS current
    DESCRIPTION "A widget broke."
    ::= { acmeWidgets 0 1 }

legacyTrap TRAP-TYPE
    ENTERPRISE acmeWidgets
    VARIABLES { widgetName }
    DESCRIPTION "Old style."
    ::= 5

END

ACME-SMI DEFINITIONS ::= BEGIN
IMPORTS enterprises FROM RFC1155-SMI
acme OBJECT IDENTIFIER ::= { enterprises 55555 }
acmeBase OBJECT IDENTIFIER ::= { iso org(3) dod(6) internet(1) private(4) enterprises(1) 55555 2 }
END
"#;

fn view() -> MibView {
    let modules: Vec<_> = parser::parse(ACME).into_iter().map(Arc::new).collect();
    assert_eq!(modules.iter().map(|m| m.name.as_str()).collect::<Vec<_>>(), ["ACME-WIDGET-MIB", "ACME-SMI"]);
    assert_eq!(modules[0].issues.len(), 1, "{:?}", modules[0].issues);
    assert!(modules[0].issues[0].message.contains("widgetBroken"));
    assert!(modules[1].issues.is_empty(), "missing ';' after IMPORTS must be tolerated: {:?}", modules[1].issues);
    MibView::build(&modules)
}

fn oid(s: &str) -> Oid {
    s.parse().unwrap()
}

#[test]
fn resolves_tree_and_kinds() {
    let v = view();
    assert!(v.issues.is_empty(), "{:?}", v.issues);
    let get = |name: &str| v.node(v.lookup_name(name).unwrap_or_else(|| panic!("{name} missing")));
    assert_eq!(get("acmeBase").oid, oid("1.3.6.1.4.1.55555.2"));
    assert_eq!(get("widgetCount").oid, oid("1.3.6.1.4.1.55555.2.7.1.1"));
    assert_eq!(get("widgetCount").kind, NodeKind::Scalar);
    assert_eq!(get("widgetCount").units, "widgets");
    assert_eq!(get("widgetCount").syntax.as_ref().unwrap().declared, "Integer32 (0..1000)");
    assert_eq!(get("widgetTable").kind, NodeKind::Table);
    assert_eq!(get("widgetEntry").kind, NodeKind::Row);
    assert_eq!(get("widgetEntry").index, ["widgetIndex"]);
    assert_eq!(get("widgetName").kind, NodeKind::Column);
    assert_eq!(get("widgetName").syntax.as_ref().unwrap().declared, "DisplayString (SIZE (0..64))");
    assert_eq!(get("widgetFailed").kind, NodeKind::Notification);
    assert_eq!(get("widgetFailed").oid, oid("1.3.6.1.4.1.55555.2.7.0.1"));
    assert_eq!(get("widgetFailed").objects, ["widgetName", "widgetState"]);
    assert_eq!(get("legacyTrap").oid, oid("1.3.6.1.4.1.55555.2.7.0.5"));
    assert_eq!(get("acmeWidgets").description, "Widgets.\n\nSecond paragraph with a \"quoted\" word.");
    assert!(v.lookup_name("widgetBroken").is_none());
    // The definition after the broken one must survive.
    assert_eq!(get("widgetMac").oid, oid("1.3.6.1.4.1.55555.2.7.1.2.1.4"));
    // Well-known roots exist without SNMPv2-SMI being loaded.
    assert_eq!(get("enterprises").oid, oid("1.3.6.1.4.1"));
    let table = v.lookup_name("widgetTable").unwrap();
    let cols: Vec<_> = v.table_columns(table).into_iter().map(|c| v.node(c).name.clone()).collect();
    assert_eq!(cols, ["widgetIndex", "widgetName", "widgetState", "widgetMac", "widgetFlags"]);
    // Tree links: every non-root node hangs off its parent.
    for (id, n) in v.nodes().skip(1) {
        let p = v.node(n.parent.unwrap());
        assert!(p.children.contains(&id) && n.oid.parent().unwrap() == p.oid);
    }
}

#[test]
fn translates_names_and_values() {
    let v = view();
    let base = "1.3.6.1.4.1.55555.2.7.1.2.1";
    assert_eq!(v.format_oid(&oid(&format!("{base}.2.14"))), "widgetName.14");
    assert_eq!(v.format_oid(&oid("1.3.6.1.4.1.4242.1")), "enterprises.4242.1");
    assert_eq!(v.format_oid(&oid("2.5.4")), "joint-iso-ccitt.5.4");
    assert_eq!(MibView::build(&[]).format_oid(&oid("1.3.6.1.2.1.1.1.0")), "mib-2.1.1.0");
    assert_eq!(v.parse_oid("widgetName.14").unwrap(), oid(&format!("{base}.2.14")));
    assert_eq!(v.parse_oid("ACME-WIDGET-MIB::widgetState").unwrap(), oid(&format!("{base}.3")));
    assert_eq!(v.parse_oid(".1.3.6.1").unwrap(), oid("1.3.6.1"));
    assert!(v.parse_oid("OTHER-MIB::widgetState").is_err());
    assert!(v.parse_oid("noSuchThing.1").is_err());

    let f = |col: u32, value: Value| v.format_value(&oid(&format!("{base}.{col}.1")), &value);
    assert_eq!(f(3, Value::Integer(2)), "spinning(2)");
    assert_eq!(f(3, Value::Integer(9)), "9");
    assert_eq!(f(2, Value::OctetString(b"left widget".to_vec())), "left widget");
    assert_eq!(f(4, Value::OctetString(vec![0, 0x1a, 0x2b, 0x3c, 0x4d, 0x5e])), "00:1A:2B:3C:4D:5E");
    assert_eq!(f(5, Value::OctetString(vec![0b1100_0000, 0b0100_0000])), "hot(0), loud(1), wobbly(9)");
    assert_eq!(f(2, Value::Oid(oid(&format!("{base}.3")))), "widgetState");
    assert_eq!(format_plain(&Value::OctetString(vec![0xde, 0xad, 0x00])), "DE AD 00");
    assert_eq!(format_plain(&Value::OctetString(b"text\0".to_vec())), "text");
    assert_eq!(format_plain(&Value::TimeTicks(8_640_000 + 366_105)), "1d 1:01:01.05 (9006105)");
    assert_eq!(format_plain(&Value::IpAddress([10, 0, 0, 1])), "10.0.0.1");

    let state = oid(&format!("{base}.3.1"));
    assert_eq!(v.set_type_for(&state), SetType::Integer);
    assert_eq!(v.set_type_for(&oid(&format!("{base}.2.1"))), SetType::String);
    assert_eq!(v.parse_value(&state, SetType::Integer, "broken").unwrap(), Value::Integer(3));
    assert_eq!(v.parse_value(&state, SetType::Integer, " 2 ").unwrap(), Value::Integer(2));
    assert!(v.parse_value(&state, SetType::Integer, "melted").is_err());
    assert_eq!(v.parse_value(&state, SetType::HexString, "00:1a-2B 3c").unwrap(), Value::OctetString(vec![0, 0x1a, 0x2b, 0x3c]));
    assert!(v.parse_value(&state, SetType::HexString, "0g").is_err());
    assert_eq!(v.parse_value(&state, SetType::IpAddress, "192.0.2.7").unwrap(), Value::IpAddress([192, 0, 2, 7]));
    assert!(v.parse_value(&state, SetType::Gauge32, "4294967296").is_err());
    assert_eq!(v.parse_value(&state, SetType::Oid, "widgetName.1").unwrap(), Value::Oid(oid(&format!("{base}.2.1"))));
}

#[test]
fn search_ranks_sensibly() {
    let v = view();
    let index = SearchIndex::build(&v);
    let names = |q: &str| -> Vec<String> { index.search(q, 10).into_iter().map(|h| v.node(h.node).name.clone()).collect() };
    assert_eq!(names("widgetName")[0], "widgetName");
    assert_eq!(names("widgetname")[0], "widgetName");
    assert_eq!(names("wdgtst")[0], "widgetState", "fuzzy subsequence match");
    assert_eq!(names("1.3.6.1.4.1.55555.2.7.1.1")[0], "widgetCount");
    assert_eq!(names("1.3.6.1.4.1.55555.2.7.1.2.1.2.33")[0], "widgetName", "instance OID finds its object");
    let hits = index.search("chassis", 10);
    assert_eq!((v.node(hits[0].node).name.as_str(), hits[0].matched), ("widgetCount", MatchedOn::Description));
    assert_eq!(names("acme-smi base"), ["acmeBase"]);
    assert!(names("widget zzzz").is_empty(), "every term must match");
    assert!(names("   ").is_empty());
}

#[test]
fn builds_tables() {
    let v = view();
    let t = v.node(v.lookup_name("widgetTable").unwrap()).oid.clone();
    assert_eq!(table::table_oid_for(&v, &v.parse_oid("widgetName.3").unwrap()), Some(t.clone()));
    assert_eq!(table::table_oid_for(&v, &v.parse_oid("widgetEntry").unwrap()), Some(t.clone()));
    assert_eq!(table::table_oid_for(&v, &v.parse_oid("widgetCount").unwrap()), None);
    let vb = |col: u32, idx: u32, value: Value| VarBind::new(t.join(&[1, col, idx]), value);
    let walk = vec![
        vb(2, 1, Value::OctetString(b"a".to_vec())),
        vb(2, 10, Value::OctetString(b"j".to_vec())),
        vb(2, 2, Value::OctetString(b"b".to_vec())),
        vb(3, 1, Value::Integer(1)),
        vb(3, 10, Value::Integer(3)),
        vb(9, 2, Value::Integer(7)),
    ];
    let grid = table::build(&v, &t, &walk);
    let cols: Vec<_> = grid.columns.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(cols, ["widgetName", "widgetState", "widgetEntry.9"], "unused MIB columns dropped, unknown ones kept");
    let idx: Vec<_> = grid.rows.iter().map(|r| r.index.as_str()).collect();
    assert_eq!(idx, ["1", "2", "10"], "rows sort numerically by index");
    assert!(grid.rows.iter().all(|r| r.cells.len() == 3));
    assert!(grid.rows[1].cells[1].is_none() && grid.rows[1].cells[2].is_some());

    // Without any MIB loaded the layout is still inferred.
    let bare = table::build(&MibView::build(&[]), &t, &walk);
    assert_eq!(bare.columns.len(), 3);
    assert_eq!(bare.rows.len(), 3);
}

#[test]
fn garbage_input_never_panics() {
    for src in [
        "",
        "END",
        "X DEFINITIONS ::= BEGIN",
        "X DEFINITIONS ::= BEGIN a OBJECT-TYPE ::= { } END",
        "\"unterminated",
        "X DEFINITIONS ::= BEGIN IMPORTS a FROM",
        "'zz'H ::= {{{{ (((",
    ] {
        let modules: Vec<_> = parser::parse(src).into_iter().map(Arc::new).collect();
        let _ = MibView::build(&modules);
    }
    let truncated: Vec<_> = (0..ACME.len()).step_by(37).filter(|i| ACME.is_char_boundary(*i)).collect();
    for end in truncated {
        let modules: Vec<_> = parser::parse(&ACME[..end]).into_iter().map(Arc::new).collect();
        let _ = MibView::build(&modules);
    }
}

#[test]
fn standard_mibs_are_built_in_and_can_be_turned_off() {
    let dir = std::env::temp_dir().join(format!("ssnmp-std-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let mut lib = Library::open_with_standard(&dir).unwrap();
    assert!(lib.is_bundled("IF-MIB") && lib.is_bundled("SNMPv2-MIB"));
    assert!(lib.remove("IF-MIB").is_err(), "built-in MIBs cannot be removed");
    assert!(lib.contains("IF-MIB"));
    for name in lib.names() {
        assert!(lib.missing_imports(&name).is_empty(), "{name} is bundled without its imports");
        assert!(lib.get(&name).unwrap().issues.is_empty(), "{name} has parse issues");
    }

    // A vendor MIB that imports ifIndex keeps IF-MIB loaded but out of sight.
    let vendor = "VENDOR-MIB DEFINITIONS ::= BEGIN
        IMPORTS enterprises, OBJECT-TYPE, Integer32 FROM SNMPv2-SMI ifIndex FROM IF-MIB;
        vendor OBJECT IDENTIFIER ::= { enterprises 99999 }
        vendorPortTable OBJECT-TYPE SYNTAX SEQUENCE OF VendorPortEntry MAX-ACCESS not-accessible STATUS current DESCRIPTION \"ports\" ::= { vendor 1 }
        vendorPortEntry OBJECT-TYPE SYNTAX VendorPortEntry MAX-ACCESS not-accessible STATUS current DESCRIPTION \"port\" INDEX { ifIndex } ::= { vendorPortTable 1 }
        VendorPortEntry ::= SEQUENCE { vendorPortLoad Integer32 }
        vendorPortLoad OBJECT-TYPE SYNTAX Integer32 MAX-ACCESS read-only STATUS current DESCRIPTION \"load\" ::= { vendorPortEntry 1 }
        END";
    assert_eq!(lib.install_text(vendor).unwrap(), ["VENDOR-MIB"]);
    let off: Vec<String> = lib.names().into_iter().filter(|n| n != "VENDOR-MIB").collect();
    let modules = lib.select_enabled(&[], &off);
    let names: Vec<&str> = modules.iter().map(|m| m.name.as_str()).collect();
    assert!(names.contains(&"IF-MIB"), "an import of an enabled MIB stays loaded");
    assert!(!names.contains(&"LLDP-MIB"), "an unused MIB that is off is not loaded");

    let mut view = MibView::build(&modules);
    view.hide_modules(&off);
    let index = SearchIndex::build(&view);
    assert!(index.search("ifDescr", 10).is_empty(), "objects of a MIB that is off are not searchable");
    assert_eq!(index.search("vendorPortLoad", 10).len(), 1);
    // ...but they still translate, and the tree no longer lists them.
    assert_eq!(view.format_oid(&"1.3.6.1.2.1.2.2.1.2.7".parse().unwrap()), "ifDescr.7");
    let mib2 = view.node(view.lookup_name("mib-2").unwrap());
    assert!(mib2.children.iter().all(|c| view.node(*c).name != "interfaces"));
    let enterprises = view.node(view.lookup_name("enterprises").unwrap());
    assert!(enterprises.children.iter().any(|c| view.node(*c).name == "vendor"));

    assert!(lib.select_enabled(&[], &lib.names()).is_empty(), "everything off loads nothing");
    let _ = std::fs::remove_dir_all(&dir);
}
