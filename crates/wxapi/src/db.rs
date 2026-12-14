//! SQLite storage for the multi-tenant service.
//!
//! Everything a bound account needs to survive a restart lives here: the
//! session row (status, QR, login link), the account state itself, the sync
//! cursor, the message history and the contact cache. One file, opened with
//! WAL so a reader never blocks the sync loop's writer.

use anyhow::{Context, Result};
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};
use wxproto::client::AccountState;
use wxproto::media::{StoredChat, StoredContact, StoredMessage};

#[derive(Clone)]
pub struct Db {
    conn: Arc<Mutex<Connection>>,
}

#[derive(Clone, Debug)]
pub struct SessionRow {
    pub id: String,
    pub status: String,
    pub login_link: Option<String>,
    pub created_at: i64,
    pub own_username: Option<String>,
    pub uin: Option<i64>,
    pub device_name: String,
}

impl Db {
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)
                    .with_context(|| format!("create {}", parent.display()))?;
            }
        }
        let conn = Connection::open(path).with_context(|| format!("open {}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let db = Self {
            conn: Arc::new(Mutex::new(conn)),
        };
        db.migrate()?;
        Ok(db)
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute_batch(
            r#"
            CREATE TABLE IF NOT EXISTS sessions (
                id            TEXT PRIMARY KEY,
                created_at    INTEGER NOT NULL,
                updated_at    INTEGER NOT NULL,
                status        TEXT NOT NULL,
                login_link    TEXT,
                qr_png        BLOB,
                qr_created_at INTEGER,
                device_name   TEXT NOT NULL,
                account_json  TEXT,
                own_username  TEXT,
                uin           INTEGER,
                cursor        BLOB,
                attempt_json  TEXT,
                last_error    TEXT,
                cookie        BLOB
            );
            CREATE TABLE IF NOT EXISTS messages (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id   TEXT NOT NULL,
                peer         TEXT NOT NULL,
                sender       TEXT NOT NULL,
                outgoing     INTEGER NOT NULL,
                message_type INTEGER NOT NULL,
                text         TEXT NOT NULL,
                at           INTEGER NOT NULL,
                UNIQUE(session_id, at, peer, sender, message_type, text)
            );
            CREATE INDEX IF NOT EXISTS messages_by_peer
                ON messages(session_id, peer, id);
            CREATE TABLE IF NOT EXISTS contacts (
                session_id  TEXT NOT NULL,
                username    TEXT NOT NULL,
                nickname    TEXT,
                remark      TEXT,
                is_group    INTEGER NOT NULL,
                PRIMARY KEY(session_id, username)
            );
            "#,
        )?;
        // Older databases predate attempt_json; adding it twice is harmless.
        let _ = conn.execute("ALTER TABLE sessions ADD COLUMN attempt_json TEXT", []);
        let _ = conn.execute("ALTER TABLE sessions ADD COLUMN last_error TEXT", []);
        let _ = conn.execute("ALTER TABLE sessions ADD COLUMN cookie BLOB", []);
        Ok(())
    }

    pub fn save_attempt(&self, id: &str, json: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET attempt_json = ?2 WHERE id = ?1",
            params![id, json],
        )?;
        Ok(())
    }

    pub fn attempt_json(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT attempt_json FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn clear_attempt(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET attempt_json = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    /// Sessions that were mid-login: a restart should keep polling them rather
    /// than throwing the scan away.
    pub fn resumable_logins(&self) -> Result<Vec<(String, String)>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT id, attempt_json FROM sessions
             WHERE attempt_json IS NOT NULL AND status IN ('pending', 'scanned')",
        )?;
        let rows = statement
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn create_session(&self, id: &str, device_name: &str, now: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT INTO sessions (id, created_at, updated_at, status, device_name)
             VALUES (?1, ?2, ?2, 'pending', ?3)",
            params![id, now, device_name],
        )?;
        Ok(())
    }

    pub fn set_qr(&self, id: &str, link: &str, png: &[u8], now: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET login_link = ?2, qr_png = ?3, qr_created_at = ?4, updated_at = ?4
             WHERE id = ?1",
            params![id, link, png, now],
        )?;
        Ok(())
    }

    pub fn clear_qr(&self, id: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET qr_png = NULL, login_link = NULL WHERE id = ?1",
            params![id],
        )?;
        Ok(())
    }

    pub fn set_error(&self, id: &str, message: &str) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET last_error = ?2 WHERE id = ?1",
            params![id, message],
        )?;
        Ok(())
    }

    pub fn last_error(&self, id: &str) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT last_error FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn set_status(&self, id: &str, status: &str, now: i64) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![id, status, now],
        )?;
        Ok(())
    }

    pub fn session(&self, id: &str) -> Result<Option<SessionRow>> {
        let conn = self.conn.lock().unwrap();
        let row = conn
            .query_row(
                "SELECT id, status, login_link, created_at, own_username, uin, device_name
                 FROM sessions WHERE id = ?1",
                params![id],
                |row| {
                    Ok(SessionRow {
                        id: row.get(0)?,
                        status: row.get(1)?,
                        login_link: row.get(2)?,
                        created_at: row.get(3)?,
                        own_username: row.get(4)?,
                        uin: row.get(5)?,
                        device_name: row.get(6)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn list_sessions(&self) -> Result<Vec<SessionRow>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT id, status, login_link, created_at, own_username, uin, device_name
             FROM sessions ORDER BY created_at DESC",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok(SessionRow {
                    id: row.get(0)?,
                    status: row.get(1)?,
                    login_link: row.get(2)?,
                    created_at: row.get(3)?,
                    own_username: row.get(4)?,
                    uin: row.get(5)?,
                    device_name: row.get(6)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    pub fn qr_png(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row("SELECT qr_png FROM sessions WHERE id = ?1", params![id], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(blob)
    }

    /// Insert a session that is already bound, from credentials obtained
    /// elsewhere (an existing `account.json`). Skips the QR flow entirely.
    pub fn insert_bound_session(&self, id: &str, device_name: &str, json: &str, now: i64) -> Result<()> {
        let account: AccountState = serde_json::from_str(json)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO sessions
             (id, created_at, updated_at, status, device_name, account_json, own_username, uin)
             VALUES (?1, ?2, ?2, 'bound', ?3, ?4, ?5, ?6)",
            params![id, now, device_name, json, account.own_username, account.uin as i64],
        )?;
        Ok(())
    }

    pub fn save_account(&self, id: &str, account: &AccountState, now: i64) -> Result<()> {
        let json = serde_json::to_string(account)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions
             SET account_json = ?2, own_username = ?3, uin = ?4, status = 'bound',
                 updated_at = ?5, login_link = NULL, qr_png = NULL
             WHERE id = ?1",
            params![id, json, account.own_username, account.uin as i64, now],
        )?;
        Ok(())
    }

    pub fn account(&self, id: &str) -> Result<Option<AccountState>> {
        let conn = self.conn.lock().unwrap();
        let json: Option<String> = conn
            .query_row(
                "SELECT account_json FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten();
        match json {
            Some(json) => Ok(Some(serde_json::from_str(&json)?)),
            None => Ok(None),
        }
    }

    /// The most recently bound account, for callers that do not pin a session.
    pub fn latest_bound_session(&self) -> Result<Option<String>> {
        let conn = self.conn.lock().unwrap();
        let id = conn
            .query_row(
                "SELECT id FROM sessions WHERE account_json IS NOT NULL
                 ORDER BY updated_at DESC LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?;
        Ok(id)
    }

    pub fn bound_sessions(&self) -> Result<Vec<String>> {
        let conn = self.conn.lock().unwrap();
        let mut statement =
            conn.prepare("SELECT id FROM sessions WHERE account_json IS NOT NULL")?;
        let ids = statement
            .query_map([], |row| row.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids)
    }

    pub fn cursor(&self, id: &str) -> Result<Vec<u8>> {
        let conn = self.conn.lock().unwrap();
        let blob: Option<Vec<u8>> = conn
            .query_row("SELECT cursor FROM sessions WHERE id = ?1", params![id], |row| {
                row.get(0)
            })
            .optional()?
            .flatten();
        Ok(blob.unwrap_or_default())
    }

    /// The cookie is a live session token: the service rotates it on replies,
    /// so it has to be written back or the next process starts with a stale one.
    pub fn save_cookie(&self, id: &str, cookie: &[u8]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET cookie = ?2 WHERE id = ?1",
            params![id, cookie],
        )?;
        Ok(())
    }

    pub fn cookie(&self, id: &str) -> Result<Option<Vec<u8>>> {
        let conn = self.conn.lock().unwrap();
        Ok(conn
            .query_row(
                "SELECT cookie FROM sessions WHERE id = ?1",
                params![id],
                |row| row.get(0),
            )
            .optional()?
            .flatten())
    }

    pub fn save_cursor(&self, id: &str, cursor: &[u8]) -> Result<()> {
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "UPDATE sessions SET cursor = ?2 WHERE id = ?1",
            params![id, cursor],
        )?;
        Ok(())
    }

    pub fn insert_messages(&self, id: &str, messages: &[StoredMessage]) -> Result<usize> {
        if messages.is_empty() {
            return Ok(0);
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        let mut inserted = 0usize;
        {
            let mut statement = tx.prepare(
                "INSERT OR IGNORE INTO messages
                 (session_id, peer, sender, outgoing, message_type, text, at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?;
            for message in messages {
                inserted += statement.execute(params![
                    id,
                    message.peer,
                    message.from,
                    message.outgoing as i64,
                    i64::from(message.message_type),
                    message.text,
                    i64::from(message.at),
                ])?;
            }
        }
        tx.commit()?;
        Ok(inserted)
    }

    pub fn messages(&self, id: &str, peer: Option<&str>, limit: usize) -> Result<Vec<StoredMessage>> {
        let conn = self.conn.lock().unwrap();
        let mut out = Vec::new();
        let limit = limit.clamp(1, 500) as i64;
        match peer {
            Some(peer) => {
                let mut statement = conn.prepare(
                    "SELECT peer, sender, outgoing, message_type, text, at
                     FROM messages WHERE session_id = ?1 AND peer = ?2
                     ORDER BY at DESC, id DESC LIMIT ?3",
                )?;
                let rows = statement.query_map(params![id, peer, limit], read_message)?;
                for row in rows {
                    out.push(row?);
                }
            }
            None => {
                let mut statement = conn.prepare(
                    "SELECT peer, sender, outgoing, message_type, text, at
                     FROM messages WHERE session_id = ?1
                     ORDER BY at DESC, id DESC LIMIT ?2",
                )?;
                let rows = statement.query_map(params![id, limit], read_message)?;
                for row in rows {
                    out.push(row?);
                }
            }
        }
        out.reverse();
        Ok(out)
    }

    pub fn chats(&self, id: &str, limit: usize) -> Result<Vec<StoredChat>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT m.peer, m.text, m.at, c.remark, c.nickname, c.is_group
             FROM messages m
             JOIN (
                 SELECT peer, MAX(id) AS last_id
                 FROM messages WHERE session_id = ?1 GROUP BY peer
             ) pick ON pick.last_id = m.id
             LEFT JOIN contacts c ON c.session_id = m.session_id AND c.username = m.peer
             WHERE m.session_id = ?1
             ORDER BY m.at DESC LIMIT ?2",
        )?;
        let rows = statement.query_map(params![id, limit.clamp(1, 500) as i64], |row| {
            let peer: String = row.get(0)?;
            let last_text: String = row.get(1)?;
            let last_at: i64 = row.get(2)?;
            let remark: Option<String> = row.get(3)?;
            let nickname: Option<String> = row.get(4)?;
            let is_group: i64 = row.get(5).unwrap_or(0);
            let display = remark
                .filter(|s| !s.is_empty())
                .or_else(|| nickname.filter(|s| !s.is_empty()))
                .unwrap_or_else(|| peer.clone());
            let is_group = is_group != 0 || peer.ends_with("@chatroom");
            Ok(StoredChat {
                peer,
                display,
                unread: 0,
                last_text,
                last_at: last_at as u32,
                is_group,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Add or update a few contacts without touching the rest of the book.
    pub fn upsert_contacts(&self, id: &str, contacts: &[StoredContact]) -> Result<()> {
        if contacts.is_empty() {
            return Ok(());
        }
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        {
            let mut statement = tx.prepare(
                "INSERT OR REPLACE INTO contacts (session_id, username, nickname, remark, is_group)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for contact in contacts {
                statement.execute(params![
                    id,
                    contact.username,
                    contact.nickname,
                    contact.remark,
                    contact.is_group as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn replace_contacts(&self, id: &str, contacts: &[StoredContact]) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM contacts WHERE session_id = ?1", params![id])?;
        {
            let mut statement = tx.prepare(
                "INSERT OR REPLACE INTO contacts (session_id, username, nickname, remark, is_group)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            for contact in contacts {
                statement.execute(params![
                    id,
                    contact.username,
                    contact.nickname,
                    contact.remark,
                    contact.is_group as i64,
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    pub fn contacts(&self, id: &str) -> Result<Vec<StoredContact>> {
        let conn = self.conn.lock().unwrap();
        let mut statement = conn.prepare(
            "SELECT username, nickname, remark, is_group FROM contacts
             WHERE session_id = ?1 ORDER BY username",
        )?;
        let rows = statement.query_map(params![id], |row| {
            Ok(StoredContact {
                username: row.get(0)?,
                nickname: row.get(1)?,
                remark: row.get(2)?,
                is_group: row.get::<_, i64>(3)? != 0,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn resolve(&self, id: &str, target: &str) -> Result<Option<String>> {
        let target = target.trim();
        if target.is_empty() {
            return Ok(None);
        }
        if target.starts_with("wxid_") || target.ends_with("@chatroom") {
            return Ok(Some(target.to_string()));
        }
        {
            let conn = self.conn.lock().unwrap();
            let found: Option<String> = conn
                .query_row(
                    "SELECT username FROM contacts
                     WHERE session_id = ?1 AND (remark = ?2 OR nickname = ?2 OR username = ?2)
                     ORDER BY (remark = ?2) DESC LIMIT 1",
                    params![id, target],
                    |row| row.get(0),
                )
                .optional()?;
            if found.is_some() {
                return Ok(found);
            }
        }
        // Nothing in the address book. A bare legacy id ("legacyid") has no
        // prefix to recognise it by, but the bridge echoes back the peer ids it
        // received, and those are exact - so an identity-looking string is kept
        // rather than rejected. Display names (CJK, spaces) still 404.
        let looks_like_id = target.len() >= 3
            && target.len() <= 64
            && target
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '@' | '.'))
            && !target.chars().all(|c| c.is_ascii_digit());
        Ok(looks_like_id.then(|| target.to_string()))
    }

    pub fn delete_session(&self, id: &str) -> Result<()> {
        let mut conn = self.conn.lock().unwrap();
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM messages WHERE session_id = ?1", params![id])?;
        tx.execute("DELETE FROM contacts WHERE session_id = ?1", params![id])?;
        tx.execute("DELETE FROM sessions WHERE id = ?1", params![id])?;
        tx.commit()?;
        Ok(())
    }
}

fn read_message(row: &rusqlite::Row<'_>) -> rusqlite::Result<StoredMessage> {
    Ok(StoredMessage {
        peer: row.get(0)?,
        from: row.get(1)?,
        outgoing: row.get::<_, i64>(2)? != 0,
        message_type: row.get::<_, i64>(3)? as i32,
        text: row.get(4)?,
        at: row.get::<_, i64>(5)? as u32,
        raw: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_db() -> (std::path::PathBuf, Db) {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = std::env::temp_dir().join(format!("wxapid-db-{}-{nanos}", std::process::id()));
        let db = Db::open(&dir.join("test.db")).expect("open the test database");
        (dir, db)
    }

    #[test]
    fn sessions_messages_and_names_round_trip() {
        let (dir, db) = temp_db();
        db.create_session("s1", "dev", 1).expect("create");
        assert_eq!(db.session("s1").unwrap().unwrap().status, "pending");

        db.replace_contacts(
            "s1",
            &[StoredContact {
                username: "wxid_a".into(),
                nickname: Some("Nick".into()),
                remark: Some("备注".into()),
                is_group: false,
            }],
        )
        .expect("contacts");
        assert_eq!(db.resolve("s1", "备注").unwrap().as_deref(), Some("wxid_a"));
        assert_eq!(db.resolve("s1", "Nick").unwrap().as_deref(), Some("wxid_a"));
        // An identity-looking string is passed through even when the address book has
        // never heard of it - that is how a bare legacy id reaches the bridge. A
        // display name is not, so a typo still 404s instead of being sent to.
        assert_eq!(db.resolve("s1", "nobody").unwrap().as_deref(), Some("nobody"));
        assert!(db.resolve("s1", "有 人").unwrap().is_none());
        assert!(db.resolve("s1", "张三").unwrap().is_none());
        // A raw identity is passed through without a lookup.
        assert_eq!(
            db.resolve("s1", "wxid_zzz").unwrap().as_deref(),
            Some("wxid_zzz")
        );

        let message = StoredMessage {
            peer: "wxid_a".into(),
            from: "wxid_a".into(),
            outgoing: false,
            message_type: 1,
            text: "hi".into(),
            at: 42,
            raw: None,
        };
        assert_eq!(db.insert_messages("s1", std::slice::from_ref(&message)).unwrap(), 1);
        // The same message from another sync page must not double up.
        assert_eq!(db.insert_messages("s1", &[message]).unwrap(), 0);

        let stored = db.messages("s1", None, 10).unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(stored[0].text, "hi");
        let chats = db.chats("s1", 10).unwrap();
        assert_eq!(chats.len(), 1);
        assert_eq!(chats[0].display, "备注");

        db.save_cursor("s1", &[7, 8]).unwrap();
        assert_eq!(db.cursor("s1").unwrap(), vec![7, 8]);
        db.delete_session("s1").unwrap();
        assert!(db.session("s1").unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
