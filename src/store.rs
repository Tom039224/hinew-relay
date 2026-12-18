//! SQLite persistence for messages. Bodies are stored exactly as received from
//! hi.new: age ciphertext stays encrypted at rest and is only decrypted on read.

use crate::hinew::Envelope;
use crate::util::now_secs;
use anyhow::Result;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard};

const SCHEMA: &str = r#"
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS messages (
    id          INTEGER PRIMARY KEY,      -- hi.new message id
    sender      TEXT NOT NULL,
    tag         TEXT,
    group_json  TEXT,
    enc         TEXT NOT NULL,
    bytes       INTEGER,
    created_at  TEXT,
    fetched_at  INTEGER NOT NULL,
    body        TEXT NOT NULL,
    state       TEXT NOT NULL DEFAULT 'unread' CHECK (state IN ('unread','read','acked')),
    acked_at    INTEGER
);
CREATE INDEX IF NOT EXISTS messages_state ON messages(state, id);
CREATE TABLE IF NOT EXISTS sent (
    local_id    INTEGER PRIMARY KEY AUTOINCREMENT,
    remote_id   INTEGER,
    recipient   TEXT NOT NULL,
    enc         TEXT NOT NULL,
    sent_at     INTEGER NOT NULL,
    self_copy   TEXT NOT NULL,            -- plaintext sealed to our own key
    replayed    INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS oauth_clients (
    client_id     TEXT PRIMARY KEY,
    client_name   TEXT,
    redirect_uris TEXT NOT NULL,          -- JSON array
    created_at    INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS oauth_codes (
    code_hash      TEXT PRIMARY KEY,
    client_id      TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    scope          TEXT NOT NULL,
    expires_at     INTEGER NOT NULL,
    used           INTEGER NOT NULL DEFAULT 0,
    family         TEXT                    -- token family issued from this code
);
CREATE TABLE IF NOT EXISTS oauth_tokens (
    token_hash  TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('access','refresh')),
    client_id   TEXT NOT NULL,
    scope       TEXT NOT NULL,
    family      TEXT NOT NULL,
    expires_at  INTEGER NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS oauth_tokens_family ON oauth_tokens(family);
"#;

#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>);

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let conn = Connection::open(path)?;
        Self::init(conn)
    }

    #[cfg(test)]
    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.execute_batch(SCHEMA)?;
        Ok(Self(Arc::new(Mutex::new(conn))))
    }

    pub fn conn(&self) -> MutexGuard<'_, Connection> {
        // A poisoned lock only means another thread panicked mid-operation;
        // SQLite keeps the database consistent, so keep going.
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct MessageHeader {
    pub id: i64,
    pub from: String,
    pub tag: Option<String>,
    pub group: Option<serde_json::Value>,
    pub encrypted: bool,
    pub bytes: Option<i64>,
    pub created_at: Option<String>,
    pub state: String,
}

#[derive(Debug, Clone)]
pub struct StoredMessage {
    pub header: MessageHeader,
    pub body: String,
}

pub struct MessageStore {
    db: Db,
}

impl MessageStore {
    pub fn new(db: Db) -> Self {
        Self { db }
    }

    /// Inserts envelopes not seen before. Returns how many were new.
    pub fn insert_new(&self, envelopes: &[Envelope]) -> Result<usize> {
        let mut conn = self.db.conn();
        let tx = conn.transaction()?;
        let mut inserted = 0;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO messages
                 (id, sender, tag, group_json, enc, bytes, created_at, fetched_at, body)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            )?;
            let now = now_secs();
            for e in envelopes {
                let group = e.group.as_ref().map(|g| clip(&g.to_string(), 512));
                let from = clip(&e.from, 64);
                let tag = e.tag.as_deref().map(|t| clip(t, 32));
                let created = e.created_at.as_deref().map(|t| clip(t, 40));
                inserted += stmt.execute(params![
                    e.id, from, tag, group, e.enc, e.bytes, created, now, e.body
                ])?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn list(&self, include_read: bool, limit: u32) -> Result<Vec<MessageHeader>> {
        let conn = self.db.conn();
        let sql = if include_read {
            "SELECT id, sender, tag, group_json, enc, bytes, created_at, state
             FROM messages ORDER BY id DESC LIMIT ?1"
        } else {
            "SELECT id, sender, tag, group_json, enc, bytes, created_at, state
             FROM messages WHERE state = 'unread' ORDER BY id DESC LIMIT ?1"
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(params![limit], row_to_header)?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    pub fn unread_count(&self) -> Result<i64> {
        let conn = self.db.conn();
        Ok(conn.query_row("SELECT COUNT(*) FROM messages WHERE state = 'unread'", [], |r| {
            r.get(0)
        })?)
    }

    pub fn get(&self, id: i64) -> Result<Option<StoredMessage>> {
        let conn = self.db.conn();
        let row = conn
            .query_row(
                "SELECT id, sender, tag, group_json, enc, bytes, created_at, state, body
                 FROM messages WHERE id = ?1",
                params![id],
                |r| {
                    Ok(StoredMessage {
                        header: row_to_header(r)?,
                        body: r.get(8)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    /// Marks a message read unless it is already acked.
    pub fn mark_read(&self, id: i64) -> Result<()> {
        self.db.conn().execute(
            "UPDATE messages SET state = 'read' WHERE id = ?1 AND state = 'unread'",
            params![id],
        )?;
        Ok(())
    }

    /// Of the given ids, those that exist locally, and those already acked.
    pub fn partition_known(&self, ids: &[i64]) -> Result<(Vec<i64>, Vec<i64>)> {
        let conn = self.db.conn();
        let mut known = Vec::new();
        let mut unknown = Vec::new();
        for &id in ids {
            let exists: Option<i64> = conn
                .query_row("SELECT id FROM messages WHERE id = ?1", params![id], |r| r.get(0))
                .optional()?;
            if exists.is_some() {
                known.push(id);
            } else {
                unknown.push(id);
            }
        }
        Ok((known, unknown))
    }

    pub fn mark_acked(&self, ids: &[i64]) -> Result<()> {
        let mut conn = self.db.conn();
        let tx = conn.transaction()?;
        let now = now_secs();
        for &id in ids {
            tx.execute(
                "UPDATE messages SET state = 'acked', acked_at = ?2 WHERE id = ?1",
                params![id, now],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn record_sent(
        &self,
        remote_id: Option<i64>,
        recipient: &str,
        enc: &str,
        self_copy: &str,
        replayed: bool,
    ) -> Result<()> {
        self.db.conn().execute(
            "INSERT INTO sent (remote_id, recipient, enc, sent_at, self_copy, replayed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![remote_id, recipient, enc, now_secs(), self_copy, replayed],
        )?;
        Ok(())
    }
}

/// Caps metadata the sender controls before it reaches the model.
fn clip(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

fn row_to_header(r: &rusqlite::Row<'_>) -> rusqlite::Result<MessageHeader> {
    let group: Option<String> = r.get(3)?;
    let enc: String = r.get(4)?;
    Ok(MessageHeader {
        id: r.get(0)?,
        from: r.get(1)?,
        tag: r.get(2)?,
        group: group.and_then(|g| serde_json::from_str(&g).ok()),
        encrypted: enc == "age",
        bytes: r.get(5)?,
        created_at: r.get(6)?,
        state: r.get(7)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(id: i64, from: &str) -> Envelope {
        Envelope {
            id,
            from: from.into(),
            tag: Some("granted".into()),
            enc: "age".into(),
            bytes: Some(10),
            body: format!("cipher-{id}"),
            created_at: Some("2026-12-01T00:00:00Z".into()),
            group: None,
        }
    }

    #[test]
    fn insert_is_idempotent() {
        let s = MessageStore::new(Db::open_in_memory().unwrap());
        assert_eq!(s.insert_new(&[env(1, "a"), env(2, "b")]).unwrap(), 2);
        assert_eq!(s.insert_new(&[env(2, "b"), env(3, "c")]).unwrap(), 1);
        assert_eq!(s.unread_count().unwrap(), 3);
    }

    #[test]
    fn state_transitions() {
        let s = MessageStore::new(Db::open_in_memory().unwrap());
        s.insert_new(&[env(1, "a"), env(2, "b")]).unwrap();
        s.mark_read(1).unwrap();
        assert_eq!(s.list(false, 10).unwrap().iter().map(|m| m.id).collect::<Vec<_>>(), vec![2]);
        s.mark_acked(&[1, 2]).unwrap();
        s.mark_read(2).unwrap(); // must not downgrade acked
        let all = s.list(true, 10).unwrap();
        assert!(all.iter().all(|m| m.state == "acked"));
        assert_eq!(s.get(1).unwrap().unwrap().body, "cipher-1");
    }

    #[test]
    fn partition_known_ids() {
        let s = MessageStore::new(Db::open_in_memory().unwrap());
        s.insert_new(&[env(1, "a")]).unwrap();
        let (k, u) = s.partition_known(&[1, 9]).unwrap();
        assert_eq!((k, u), (vec![1], vec![9]));
    }

    #[test]
    fn records_sent_copy() {
        let db = Db::open_in_memory().unwrap();
        let s = MessageStore::new(db.clone());
        s.record_sent(Some(5), "bob", "age", "sealed", false).unwrap();
        let n: i64 = db.conn().query_row("SELECT COUNT(*) FROM sent", [], |r| r.get(0)).unwrap();
        assert_eq!(n, 1);
    }
}
