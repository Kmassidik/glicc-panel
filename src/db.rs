use rusqlite::{params, Connection};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub ts: i64,
    pub user: String,
    pub action: String,
    pub target: String,
}

#[derive(Clone)]
pub struct Database {
    conn: Arc<Mutex<Connection>>,
}

impl Database {
    pub fn open(path: &str) -> Result<Self, String> {
        if let Some(parent) = Path::new(path).parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .map_err(|e| format!("create db dir failed: {e}"))?;
            }
        }
        let conn = Connection::open(path).map_err(|e| format!("open sqlite failed: {e}"))?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts INTEGER NOT NULL,
                user TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL
            );",
        )
        .map_err(|e| format!("init sqlite schema failed: {e}"))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn record(&self, user: &str, action: &str, target: &str) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        if let Ok(conn) = self.conn.lock() {
            let _ = conn.execute(
                "INSERT INTO audit_log (ts, user, action, target) VALUES (?1, ?2, ?3, ?4)",
                params![ts, user, action, target],
            );
        }
    }

    pub fn recent(&self, limit: usize) -> Vec<AuditEntry> {
        let Ok(conn) = self.conn.lock() else {
            return vec![];
        };
        let Ok(mut stmt) = conn.prepare(
            "SELECT id, ts, user, action, target FROM audit_log ORDER BY id DESC LIMIT ?1",
        ) else {
            return vec![];
        };
        let rows = stmt.query_map(params![limit as i64], |row| {
            Ok(AuditEntry {
                id: row.get(0)?,
                ts: row.get(1)?,
                user: row.get(2)?,
                action: row.get(3)?,
                target: row.get(4)?,
            })
        });
        match rows {
            Ok(iter) => iter.filter_map(Result::ok).collect(),
            Err(_) => vec![],
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_record_and_recent_ordering() {
        let db = Database::open(":memory:").unwrap();
        db.record("kur", "instance.create", "box-1");
        db.record("kur", "console.open", "box-1");
        let entries = db.recent(10);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].action, "console.open");
        assert_eq!(entries[1].action, "instance.create");
        assert_eq!(db.recent(1).len(), 1);
    }
}
