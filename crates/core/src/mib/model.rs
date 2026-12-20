//! Parsed, unresolved MIB module contents.

#[derive(Clone, Debug, Default)]
pub struct Module {
    pub name: String,
    pub imports: Vec<Import>,
    pub defs: Vec<Definition>,
    pub types: Vec<TypeDef>,
    /// Problems found while parsing. The rest of the module is still usable.
    pub issues: Vec<Issue>,
}

#[derive(Clone, Debug)]
pub struct Issue {
    pub line: u32,
    pub message: String,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub module: String,
    pub symbols: Vec<String>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    ObjectIdentifier,
    ObjectType,
    ModuleIdentity,
    ObjectIdentity,
    NotificationType,
    TrapType,
    ObjectGroup,
    NotificationGroup,
    ModuleCompliance,
    AgentCapabilities,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OidPart {
    Name(String),
    Num(u32),
    Named(String, u32),
}

#[derive(Clone, Debug, Default)]
pub struct Syntax {
    /// Base type or referenced type name, e.g. `INTEGER`, `DisplayString`, `SEQUENCE OF`.
    pub name: String,
    pub enums: Vec<(String, i64)>,
    /// Size or range constraint as written, e.g. `(SIZE (0..255))`.
    pub constraint: Option<String>,
    pub sequence_of: Option<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Definition {
    pub name: String,
    pub kind: Kind,
    pub oid: Vec<OidPart>,
    pub syntax: Option<Syntax>,
    pub access: String,
    pub status: String,
    pub description: String,
    pub units: String,
    pub index: Vec<String>,
    pub augments: Option<String>,
    /// OBJECTS of a notification or group.
    pub objects: Vec<String>,
    pub line: u32,
}

#[derive(Clone, Debug, Default)]
pub struct TypeDef {
    pub name: String,
    pub syntax: Syntax,
    pub display_hint: Option<String>,
    pub status: String,
    pub description: String,
    pub line: u32,
}
