//! Incremental SQLite propagation peer store (`<storagepath>/peers.db`),
//! inspired by `ratspeak/rsLXMF` v1.5.2 (`peer_store.rs`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};

pub const DB_FILE: &str = "peers.db";
const CURRENT_VERSION: i64 = 1;

pub const MSG_STATE_HANDLED: i64 = 1;
pub const MSG_STATE_UNHANDLED: i64 = 2;

pub struct StoredPeer {
    pub destination_hash: Vec<u8>,
    pub record: Vec<u8>,
    pub handled_ids: Vec<Vec<u8>>,
    pub unhandled_ids: Vec<Vec<u8>>,
}

pub struct PeerStore {
    db_path: PathBuf,
    conn: Connection,
    last_fingerprints: HashMap<Vec<u8>, [u8; 32]>,
}

impl PeerStore {
    pub fn open(db_path: PathBuf) -> Result<Self, String> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("create peer store dir: {e}"))?;
        }
        let conn = Connection::open(&db_path).map_err(|e| format!("open peers.db: {e}"))?;
        conn.execute_batch(
            "PRAGMA auto_vacuum = INCREMENTAL;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA journal_size_limit = 8388608;
             PRAGMA cache_size = -1024;
             PRAGMA busy_timeout = 5000;",
        )
        .map_err(|e| format!("configure peers.db pragmas: {e}"))?;

        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| format!("read peers.db user_version: {e}"))?;
        if version > CURRENT_VERSION {
            return Err(format!(
                "peers.db user_version {version} is newer than supported {CURRENT_VERSION}"
            ));
        }

        conn.execute_batch(&format!(
            "CREATE TABLE IF NOT EXISTS peers (
                 destination_hash BLOB PRIMARY KEY,
                 record           BLOB NOT NULL,
                 updated          REAL NOT NULL
             );
             CREATE TABLE IF NOT EXISTS peer_messages (
                 peer_hash    BLOB NOT NULL,
                 transient_id BLOB NOT NULL,
                 state        INTEGER NOT NULL,
                 PRIMARY KEY (peer_hash, transient_id)
             ) WITHOUT ROWID;
             CREATE INDEX IF NOT EXISTS idx_peer_messages_tid ON peer_messages (transient_id);
             PRAGMA user_version = {CURRENT_VERSION};"
        ))
        .map_err(|e| format!("init peers.db schema: {e}"))?;

        Ok(Self { db_path, conn, last_fingerprints: HashMap::new() })
    }

    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn put_peer(&self, destination_hash: &[u8], record: &[u8], updated: f64) -> bool {
        self.conn
            .execute(
                "INSERT INTO peers (destination_hash, record, updated) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(destination_hash) DO UPDATE SET \
                   record = excluded.record, \
                   updated = excluded.updated",
                params![destination_hash, record, updated],
            )
            .is_ok()
    }

    pub fn remove_peer(&mut self, destination_hash: &[u8]) -> bool {
        self.last_fingerprints.remove(destination_hash);
        let Ok(tx) = self.conn.transaction() else { return false };
        let ok = tx
            .execute("DELETE FROM peer_messages WHERE peer_hash = ?1", params![destination_hash])
            .and_then(|_| tx.execute("DELETE FROM peers WHERE destination_hash = ?1", params![destination_hash]))
            .is_ok();
        if ok { tx.commit().is_ok() } else { false }
    }

    pub fn set_message_state(&self, peer_hash: &[u8], transient_id: &[u8], state: i64) -> bool {
        self.conn
            .execute(
                "INSERT INTO peer_messages (peer_hash, transient_id, state) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(peer_hash, transient_id) DO UPDATE SET state = excluded.state",
                params![peer_hash, transient_id, state],
            )
            .is_ok()
    }

    pub fn prune_transient_id(&mut self, transient_id: &[u8]) -> usize {
        self.last_fingerprints.clear();
        self.conn
            .execute("DELETE FROM peer_messages WHERE transient_id = ?1", params![transient_id])
            .unwrap_or(0)
    }

    fn snapshot_fingerprint(
        record: &[u8],
        handled_ids: &[Vec<u8>],
        unhandled_ids: &[Vec<u8>],
    ) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update((record.len() as u64).to_le_bytes());
        h.update(record);
        h.update((handled_ids.len() as u64).to_le_bytes());
        for id in handled_ids {
            h.update(id);
        }
        h.update((unhandled_ids.len() as u64).to_le_bytes());
        for id in unhandled_ids {
            h.update(id);
        }
        h.finalize().into()
    }

    /// Persist a peer snapshot only if its record or handled/unhandled IDs changed
    /// since the last write/load. Returns `Ok(true)` if written, `Ok(false)` if unchanged.
    pub fn save_peer_snapshot_if_changed(
        &mut self,
        destination_hash: &[u8],
        record: &[u8],
        updated: f64,
        handled_ids: &[Vec<u8>],
        unhandled_ids: &[Vec<u8>],
    ) -> Result<bool, String> {
        let fp = Self::snapshot_fingerprint(record, handled_ids, unhandled_ids);
        if self.last_fingerprints.get(destination_hash) == Some(&fp) {
            return Ok(false);
        }
        self.save_peer_snapshot(destination_hash, record, updated, handled_ids, unhandled_ids)?;
        self.last_fingerprints.insert(destination_hash.to_vec(), fp);
        Ok(true)
    }

    pub fn save_peer_snapshot(
        &mut self,
        destination_hash: &[u8],
        record: &[u8],
        updated: f64,
        handled_ids: &[Vec<u8>],
        unhandled_ids: &[Vec<u8>],
    ) -> Result<(), String> {
        let fp = Self::snapshot_fingerprint(record, handled_ids, unhandled_ids);
        let tx = self.conn.transaction().map_err(|e| format!("begin peer snapshot tx: {e}"))?;
        tx.execute(
            "INSERT INTO peers (destination_hash, record, updated) VALUES (?1, ?2, ?3) \
             ON CONFLICT(destination_hash) DO UPDATE SET \
               record = excluded.record, \
               updated = excluded.updated",
            params![destination_hash, record, updated],
        )
        .map_err(|e| format!("upsert peer record: {e}"))?;
        tx.execute("DELETE FROM peer_messages WHERE peer_hash = ?1", params![destination_hash])
            .map_err(|e| format!("clear peer_messages: {e}"))?;
        {
            let mut stmt = tx
                .prepare_cached(
                    "INSERT INTO peer_messages (peer_hash, transient_id, state) VALUES (?1, ?2, ?3) \
                     ON CONFLICT(peer_hash, transient_id) DO UPDATE SET state = excluded.state",
                )
                .map_err(|e| format!("prepare peer_messages: {e}"))?;
            for tid in handled_ids {
                stmt.execute(params![destination_hash, tid.as_slice(), MSG_STATE_HANDLED])
                    .map_err(|e| format!("insert handled peer msg: {e}"))?;
            }
            for tid in unhandled_ids {
                stmt.execute(params![destination_hash, tid.as_slice(), MSG_STATE_UNHANDLED])
                    .map_err(|e| format!("insert unhandled peer msg: {e}"))?;
            }
        }
        tx.commit().map_err(|e| format!("commit peer snapshot: {e}"))?;
        self.last_fingerprints.insert(destination_hash.to_vec(), fp);
        Ok(())
    }

    pub fn load_all(&self) -> Vec<StoredPeer> {
        let mut map: HashMap<Vec<u8>, StoredPeer> = HashMap::new();
        if let Ok(mut stmt) = self.conn.prepare("SELECT destination_hash, record FROM peers") {
            if let Ok(rows) = stmt.query_map([], |row| Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))) {
                for (dest, record) in rows.flatten() {
                    map.insert(
                        dest.clone(),
                        StoredPeer {
                            destination_hash: dest,
                            record,
                            handled_ids: Vec::new(),
                            unhandled_ids: Vec::new(),
                        },
                    );
                }
            }
        }
        if let Ok(mut stmt) = self.conn.prepare("SELECT peer_hash, transient_id, state FROM peer_messages") {
            if let Ok(rows) = stmt.query_map([], |row| {
                Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?, row.get::<_, i64>(2)?))
            }) {
                for (peer_hash, tid, state) in rows.flatten() {
                    if let Some(peer) = map.get_mut(&peer_hash) {
                        if state == MSG_STATE_HANDLED {
                            peer.handled_ids.push(tid);
                        } else if state == MSG_STATE_UNHANDLED {
                            peer.unhandled_ids.push(tid);
                        }
                    }
                }
            }
        }
        map.into_values().collect()
    }

    pub fn incremental_vacuum(&self) {
        let _ = self.conn.execute_batch("PRAGMA incremental_vacuum(64);");
    }
}
