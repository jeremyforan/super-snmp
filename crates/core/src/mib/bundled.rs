//! The standard MIBs compiled into the program, so the common objects
//! (system, interfaces, IP, entity, bridge, LLDP) have names on first launch
//! and can never be removed by accident.
//!
//! The files are IETF and IANA modules copied unchanged from the LibreNMS
//! repository, together with everything they import. To change the set, edit
//! this list and add or delete the file under `assets/mibs`.

pub const STANDARD: &[(&str, &str)] = &[
    ("BRIDGE-MIB", include_str!("../../assets/mibs/BRIDGE-MIB.mib")),
    ("ENTITY-MIB", include_str!("../../assets/mibs/ENTITY-MIB.mib")),
    ("ENTITY-SENSOR-MIB", include_str!("../../assets/mibs/ENTITY-SENSOR-MIB.mib")),
    ("EtherLike-MIB", include_str!("../../assets/mibs/EtherLike-MIB.mib")),
    ("HOST-RESOURCES-MIB", include_str!("../../assets/mibs/HOST-RESOURCES-MIB.mib")),
    ("IANA-ADDRESS-FAMILY-NUMBERS-MIB", include_str!("../../assets/mibs/IANA-ADDRESS-FAMILY-NUMBERS-MIB.mib")),
    ("IANA-ENTITY-MIB", include_str!("../../assets/mibs/IANA-ENTITY-MIB.mib")),
    ("IANA-RTPROTO-MIB", include_str!("../../assets/mibs/IANA-RTPROTO-MIB.mib")),
    ("IANAifType-MIB", include_str!("../../assets/mibs/IANAifType-MIB.mib")),
    ("IF-MIB", include_str!("../../assets/mibs/IF-MIB.mib")),
    ("INET-ADDRESS-MIB", include_str!("../../assets/mibs/INET-ADDRESS-MIB.mib")),
    ("IP-FORWARD-MIB", include_str!("../../assets/mibs/IP-FORWARD-MIB.mib")),
    ("IP-MIB", include_str!("../../assets/mibs/IP-MIB.mib")),
    ("LLDP-MIB", include_str!("../../assets/mibs/LLDP-MIB.mib")),
    ("P-BRIDGE-MIB", include_str!("../../assets/mibs/P-BRIDGE-MIB.mib")),
    ("POWER-ETHERNET-MIB", include_str!("../../assets/mibs/POWER-ETHERNET-MIB.mib")),
    ("Q-BRIDGE-MIB", include_str!("../../assets/mibs/Q-BRIDGE-MIB.mib")),
    ("RFC1213-MIB", include_str!("../../assets/mibs/RFC1213-MIB.mib")),
    ("RFC1271-MIB", include_str!("../../assets/mibs/RFC1271-MIB.mib")),
    ("RMON-MIB", include_str!("../../assets/mibs/RMON-MIB.mib")),
    ("RMON2-MIB", include_str!("../../assets/mibs/RMON2-MIB.mib")),
    ("SNMP-FRAMEWORK-MIB", include_str!("../../assets/mibs/SNMP-FRAMEWORK-MIB.mib")),
    ("SNMPv2-MIB", include_str!("../../assets/mibs/SNMPv2-MIB.mib")),
    ("TCP-MIB", include_str!("../../assets/mibs/TCP-MIB.mib")),
    ("TOKEN-RING-RMON-MIB", include_str!("../../assets/mibs/TOKEN-RING-RMON-MIB.mib")),
    ("UDP-MIB", include_str!("../../assets/mibs/UDP-MIB.mib")),
    ("UUID-TC-MIB", include_str!("../../assets/mibs/UUID-TC-MIB.mib")),
];
