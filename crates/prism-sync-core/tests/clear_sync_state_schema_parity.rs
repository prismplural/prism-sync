//! Schema parity for `clear_sync_state` (`exec_clear_sync_state` in
//! `storage/rusqlite_storage.rs`).
//!
//! The reset function is a hand-written list of `DELETE FROM <table>`. A new
//! group-scoped table that is not added to it survives a reset or re-pair and
//! leaks the old group's state into the next one. This test does not keep a
//! second list: it opens the real schema, finds every table from
//! `sqlite_master`, seeds one row for the group being cleared and one for an
//! unrelated group, runs the real clear, and checks what is left.
//!
//! A table with a `sync_id` column must be emptied for the cleared group and
//! untouched for the other. A table without one must be listed in
//! `NOT_GROUP_SCOPED` with the reason. `KNOWN_GAPS` is for tables the clear
//! should cover and does not yet; it is kept apart from the exemptions so a
//! gap is never mistaken for a decision.

use prism_sync_core::storage::{RusqliteSyncStorage, SyncStorage};
use rusqlite::{types::Value, Connection};

/// Tables with a `sync_id` column that `clear_sync_state` leaves alone on
/// purpose: (table, reason).
const KEPT_ON_CLEAR: &[(&str, &str)] = &[];

/// KNOWN GAPS: group-scoped tables `clear_sync_state` should empty and does
/// not. Fix the function, then remove the entry: (table, what goes wrong).
const KNOWN_GAPS: &[(&str, &str)] = &[];

/// Tables with no `sync_id` column: (table, why the reset need not touch it).
const NOT_GROUP_SCOPED: &[(&str, &str)] = &[];

const TARGET: &str = "parity-target";
const OTHER: &str = "parity-other";

struct Table {
    name: String,
    /// (column name, declared type)
    columns: Vec<(String, String)>,
}

impl Table {
    fn has(&self, column: &str) -> bool {
        self.columns.iter().any(|(name, _)| name == column)
    }
}

fn tables(conn: &Connection) -> Vec<Table> {
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master \
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .unwrap();
    let names: Vec<String> =
        stmt.query_map([], |row| row.get(0)).unwrap().map(Result::unwrap).collect();
    names
        .into_iter()
        .map(|name| {
            let mut info = conn.prepare(&format!("PRAGMA table_info(\"{name}\")")).unwrap();
            let columns = info
                .query_map([], |row| Ok((row.get::<_, String>(1)?, row.get::<_, String>(2)?)))
                .unwrap()
                .map(Result::unwrap)
                .collect();
            Table { name, columns }
        })
        .collect()
}

/// Insert one row whose `sync_id` is `group`. Every other column gets a value
/// derived from its name and the group, so the two seeded rows never collide
/// on a primary key or unique index.
fn seed(conn: &Connection, table: &Table, group: &str, n: i64) {
    let names: Vec<String> = table.columns.iter().map(|(name, _)| format!("\"{name}\"")).collect();
    let marks: Vec<String> = (1..=names.len()).map(|i| format!("?{i}")).collect();
    let values: Vec<Value> = table
        .columns
        .iter()
        .map(|(name, declared)| {
            let declared = declared.to_ascii_uppercase();
            if name == "sync_id" {
                Value::Text(group.to_string())
            } else if declared.contains("INT")
                || declared.contains("BOOL")
                || declared.contains("NUM")
            {
                Value::Integer(n)
            } else if declared.contains("REAL")
                || declared.contains("FLOA")
                || declared.contains("DOUB")
            {
                Value::Real(n as f64)
            } else if declared.contains("BLOB") || declared.is_empty() {
                Value::Blob(format!("{group}-{name}").into_bytes())
            } else {
                Value::Text(format!("{group}-{name}"))
            }
        })
        .collect();
    conn.execute(
        &format!(
            "INSERT INTO \"{}\" ({}) VALUES ({})",
            table.name,
            names.join(", "),
            marks.join(", ")
        ),
        rusqlite::params_from_iter(values),
    )
    .unwrap_or_else(|e| panic!("could not seed a {group} row into {}: {e}", table.name));
}

fn rows_for(conn: &Connection, table: &str, group: &str) -> i64 {
    conn.query_row(
        &format!("SELECT COUNT(*) FROM \"{table}\" WHERE sync_id = ?1"),
        [group],
        |row| row.get(0),
    )
    .unwrap()
}

fn listed(list: &[(&str, &str)], table: &str) -> bool {
    list.iter().any(|(name, _)| *name == table)
}

#[test]
fn clear_sync_state_empties_every_table_with_a_sync_id_column() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sync.db");
    let storage = RusqliteSyncStorage::new(Connection::open(&path).unwrap()).unwrap();

    // A second connection to the same file: the storage owns its own.
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "PRAGMA busy_timeout = 5000;
         PRAGMA foreign_keys = OFF;
         PRAGMA ignore_check_constraints = ON;",
    )
    .unwrap();

    let all = tables(&conn);
    let scoped: Vec<&Table> = all.iter().filter(|t| t.has("sync_id")).collect();
    assert!(
        scoped.iter().any(|t| t.name == "sync_metadata") && scoped.len() >= 5,
        "schema discovery found too little; the test would pass vacuously"
    );

    let unscoped: Vec<&str> = all
        .iter()
        .filter(|t| !t.has("sync_id") && !listed(NOT_GROUP_SCOPED, &t.name))
        .map(|t| t.name.as_str())
        .collect();
    assert!(
        unscoped.is_empty(),
        "tables with no sync_id column that are not in NOT_GROUP_SCOPED: {unscoped:?}. \
         Give the table a sync_id column and clear it in exec_clear_sync_state, or list it \
         with the reason a reset need not touch it."
    );

    for table in &scoped {
        seed(&conn, table, TARGET, 1);
        seed(&conn, table, OTHER, 2);
    }

    let mut tx = storage.begin_tx().unwrap();
    tx.clear_sync_state(TARGET).unwrap();
    tx.commit().unwrap();

    let mut survivors = Vec::new();
    let mut collateral = Vec::new();
    let mut stale = Vec::new();
    for table in &scoped {
        let name = table.name.as_str();
        let left = rows_for(&conn, name, TARGET);
        let excused = listed(KEPT_ON_CLEAR, name) || listed(KNOWN_GAPS, name);
        if left > 0 && !excused {
            survivors.push(name);
        }
        if left == 0 && excused {
            stale.push(name);
        }
        if rows_for(&conn, name, OTHER) != 1 {
            collateral.push(name);
        }
    }

    assert!(
        survivors.is_empty(),
        "clear_sync_state left rows for the cleared group in: {survivors:?}. Add a \
         `DELETE FROM <table> WHERE sync_id = ?1` to exec_clear_sync_state \
         (storage/rusqlite_storage.rs), or list the table in KEPT_ON_CLEAR with the reason."
    );
    assert!(
        collateral.is_empty(),
        "clear_sync_state removed another group's rows from: {collateral:?}"
    );
    assert!(
        stale.is_empty(),
        "listed in KEPT_ON_CLEAR or KNOWN_GAPS but now cleared: {stale:?}. Remove the entry."
    );

    let known: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
    for (name, _) in KEPT_ON_CLEAR.iter().chain(KNOWN_GAPS).chain(NOT_GROUP_SCOPED) {
        assert!(known.contains(name), "list entry for a table that no longer exists: {name}");
    }
    for (name, _) in NOT_GROUP_SCOPED {
        assert!(
            !scoped.iter().any(|t| t.name == *name),
            "{name} has a sync_id column now; remove it from NOT_GROUP_SCOPED"
        );
    }
}
