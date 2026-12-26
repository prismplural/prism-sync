//! Schema parity for the relay's `db::delete_sync_group`.
//!
//! `delete_sync_group` is a hand-written list of `DELETE FROM <table>`. A new
//! per-group table that is not added to it (and has no cascading foreign key)
//! keeps a deleted group's rows on the relay forever. This test does not keep
//! a second list: it opens the real relay schema, finds every table from
//! `sqlite_master`, seeds one row for the group being deleted and one for an
//! unrelated group, runs the real delete, and checks what is left.
//!
//! A table is group-scoped when it has a `sync_id` column, or a `sharing_id`
//! column (sharing tables hang off the group through `sharing_id_mappings`),
//! or a `recipient_id` column (sharing-init payloads address a sharing id).
//! Such a table must be emptied for the deleted group and untouched for the
//! other. A table with none of these must be listed in `NOT_GROUP_SCOPED`
//! with the reason. `KNOWN_GAPS` is for tables the delete should cover and
//! does not yet; it is kept apart from the exemptions so a gap is never
//! mistaken for a decision.

use prism_sync_relay::db::{self, Database};
use rusqlite::{types::Value, Connection};

/// Group-scoped tables `delete_sync_group` leaves alone on purpose:
/// (table, reason).
const KEPT_ON_DELETE: &[(&str, &str)] = &[];

/// KNOWN GAPS: group-scoped tables `delete_sync_group` should empty and does
/// not. Fix the function, then remove the entry: (table, what goes wrong).
const KNOWN_GAPS: &[(&str, &str)] = &[];

/// Tables with no group column (`sync_id`, `sharing_id`, `recipient_id`):
/// (table, why deleting a group need not touch it).
const NOT_GROUP_SCOPED: &[(&str, &str)] = &[
    ("counters", "relay-wide metrics counters"),
    ("relay_meta", "relay-wide key/value metadata (log lineage token)"),
    ("pairing_sessions", "pre-group pairing rendezvous; no sync or device linkage, expires by TTL"),
    (
        "signed_request_nonces",
        "replay cache keyed by device id and nonce only; rows expire by TTL \
         (cleanup_expired_signed_request_nonces)",
    ),
];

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
/// on a primary key or unique index, and so a `sharing_id` (or `device_id`)
/// has the same value in every table for the same group.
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
            } else if name == "recipient_id" || name == "sender_id" {
                // Sharing-init payloads address the group's sharing id.
                Value::Text(format!("{group}-sharing_id"))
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

/// The column that ties a table to a group, and the value it holds for `group`.
fn scope(table: &Table, group: &str) -> Option<(&'static str, String)> {
    if table.has("sync_id") {
        Some(("sync_id", group.to_string()))
    } else if table.has("sharing_id") {
        Some(("sharing_id", format!("{group}-sharing_id")))
    } else if table.has("recipient_id") {
        Some(("recipient_id", format!("{group}-sharing_id")))
    } else {
        None
    }
}

fn rows_for(conn: &Connection, table: &Table, group: &str) -> i64 {
    let (column, value) = scope(table, group).unwrap();
    conn.query_row(
        &format!("SELECT COUNT(*) FROM \"{}\" WHERE \"{column}\" = ?1", table.name),
        [value],
        |row| row.get(0),
    )
    .unwrap()
}

fn listed(list: &[(&str, &str)], table: &str) -> bool {
    list.iter().any(|(name, _)| *name == table)
}

#[test]
fn delete_sync_group_empties_every_group_scoped_table() {
    let database = Database::in_memory().unwrap();
    database
        .with_conn(|conn| {
            let all = tables(conn);
            let scoped: Vec<&Table> = all.iter().filter(|t| scope(t, TARGET).is_some()).collect();
            assert!(
                scoped.iter().any(|t| t.name == "sync_groups") && scoped.len() >= 10,
                "schema discovery found too little; the test would pass vacuously"
            );

            let unscoped: Vec<&str> = all
                .iter()
                .filter(|t| scope(t, TARGET).is_none() && !listed(NOT_GROUP_SCOPED, &t.name))
                .map(|t| t.name.as_str())
                .collect();
            assert!(
                unscoped.is_empty(),
                "tables with no group column that are not in NOT_GROUP_SCOPED: \
                 {unscoped:?}. Scope the table to a group and delete from it in \
                 delete_sync_group, or list it with the reason."
            );

            // Seed with constraints off: the rows only need to exist, and the
            // generated values do not satisfy every CHECK or foreign key.
            conn.execute_batch("PRAGMA foreign_keys = OFF; PRAGMA ignore_check_constraints = ON;")?;
            for table in &scoped {
                seed(conn, table, TARGET, 1);
                seed(conn, table, OTHER, 2);
            }
            conn.execute_batch("PRAGMA ignore_check_constraints = OFF; PRAGMA foreign_keys = ON;")?;

            db::delete_sync_group(conn, TARGET)?;

            let mut survivors = Vec::new();
            let mut collateral = Vec::new();
            let mut stale = Vec::new();
            for table in &scoped {
                let name = table.name.as_str();
                let left = rows_for(conn, table, TARGET);
                let excused = listed(KEPT_ON_DELETE, name) || listed(KNOWN_GAPS, name);
                if left > 0 && !excused {
                    survivors.push(name);
                }
                if left == 0 && excused {
                    stale.push(name);
                }
                if rows_for(conn, table, OTHER) != 1 {
                    collateral.push(name);
                }
            }

            assert!(
                survivors.is_empty(),
                "delete_sync_group left rows for the deleted group in: {survivors:?}. Add a \
                 DELETE for the table to delete_sync_group (src/db.rs), or list it in \
                 KEPT_ON_DELETE with the reason."
            );
            assert!(
                collateral.is_empty(),
                "delete_sync_group removed another group's rows from: {collateral:?}"
            );
            assert!(
                stale.is_empty(),
                "listed in KEPT_ON_DELETE or KNOWN_GAPS but now emptied: {stale:?}. Remove \
                 the entry."
            );

            let known: Vec<&str> = all.iter().map(|t| t.name.as_str()).collect();
            for (name, _) in KEPT_ON_DELETE.iter().chain(KNOWN_GAPS).chain(NOT_GROUP_SCOPED) {
                assert!(
                    known.contains(name),
                    "list entry for a table that no longer exists: {name}"
                );
            }
            for (name, _) in NOT_GROUP_SCOPED {
                assert!(
                    !scoped.iter().any(|t| t.name == *name),
                    "{name} is group-scoped now; remove it from NOT_GROUP_SCOPED"
                );
            }
            Ok(())
        })
        .unwrap();
}
