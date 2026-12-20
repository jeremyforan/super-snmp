//! Turns the varbinds of a table walk into a grid.

use std::collections::BTreeMap;

use crate::mib::{MibView, NodeKind};
use crate::oid::Oid;
use crate::pdu::VarBind;

#[derive(Clone, Debug)]
pub struct TableColumn {
    pub oid: Oid,
    pub name: String,
}

#[derive(Clone, Debug)]
pub struct TableRow {
    /// Instance index, dotted.
    pub index: String,
    pub cells: Vec<Option<VarBind>>,
}

#[derive(Clone, Debug, Default)]
pub struct TableData {
    pub columns: Vec<TableColumn>,
    pub rows: Vec<TableRow>,
}

/// Maps a table, row or column OID to its table OID. `None` if the MIB does
/// not describe `oid` as part of a table.
pub fn table_oid_for(view: &MibView, oid: &Oid) -> Option<Oid> {
    let (id, _) = view.closest(oid)?;
    let node = view.node(id);
    let table = match node.kind {
        NodeKind::Table => id,
        NodeKind::Row => node.parent?,
        NodeKind::Column => view.node(node.parent?).parent?,
        _ => return None,
    };
    Some(view.node(table).oid.clone())
}

/// Builds a grid from a walk of `table`. Works without MIB information by
/// assuming the conventional `table.entry.column.index` layout.
pub fn build(view: &MibView, table: &Oid, varbinds: &[VarBind]) -> TableData {
    let depth = table.len() + 2;
    let mut columns: BTreeMap<Vec<u32>, usize> = BTreeMap::new();
    let mut data = TableData::default();
    if let Some(id) = view.lookup_oid(table) {
        for col in view.table_columns(id) {
            let n = view.node(col);
            columns.insert(n.oid.arcs().to_vec(), data.columns.len());
            data.columns.push(TableColumn { oid: n.oid.clone(), name: n.name.clone() });
        }
    }
    let mut rows: BTreeMap<Vec<u32>, Vec<Option<VarBind>>> = BTreeMap::new();
    for vb in varbinds {
        let arcs = vb.oid.arcs();
        if arcs.len() <= depth || !vb.oid.starts_with(table) {
            continue;
        }
        let (col, index) = arcs.split_at(depth);
        let ci = *columns.entry(col.to_vec()).or_insert_with(|| {
            let oid = Oid(col.to_vec());
            data.columns.push(TableColumn { name: view.format_oid(&oid), oid });
            data.columns.len() - 1
        });
        let cells = rows.entry(index.to_vec()).or_default();
        if cells.len() <= ci {
            cells.resize(ci + 1, None);
        }
        cells[ci] = Some(vb.clone());
    }
    // Drop columns the agent returned nothing for (e.g. not-accessible indexes).
    let used: Vec<bool> = (0..data.columns.len()).map(|i| rows.values().any(|r| r.get(i).is_some_and(|c| c.is_some()))).collect();
    let width = data.columns.len();
    data.rows = rows
        .into_iter()
        .map(|(index, mut cells)| {
            cells.resize(width, None);
            TableRow {
                index: index.iter().map(|a| a.to_string()).collect::<Vec<_>>().join("."),
                cells: cells.into_iter().zip(&used).filter(|(_, u)| **u).map(|(c, _)| c).collect(),
            }
        })
        .collect();
    let mut keep = used.iter();
    data.columns.retain(|_| *keep.next().unwrap());
    data
}
