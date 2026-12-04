//! What the pool keeps on disk (brief PP-5, mine/poolstore.py): the window of the last accepted
//! shares and the count of blocks found, in a sqlite file of the pool's own, `pool.sqlite3`, with
//! the same schema as the Python reference. Every accepted share is one committed transaction (WAL,
//! `synchronous=NORMAL`: a killed process loses nothing that was committed).

use std::path::{Path, PathBuf};

use rusqlite::{params, Connection, OptionalExtension};

use goose_rules::hash::Addr;

use crate::Fault;

pub const DB_NAME: &str = "pool.sqlite3";
pub const SCHEMA: u32 = 1;

const SQL: &str = "CREATE TABLE meta (k TEXT PRIMARY KEY, v BLOB NOT NULL);
CREATE TABLE shares (seq INTEGER PRIMARY KEY AUTOINCREMENT, addr BLOB NOT NULL, t INTEGER NOT NULL);";

fn f(e: rusqlite::Error) -> Fault {
    Fault(format!("the pool's file: {e}"))
}

pub struct PoolStore {
    window: i64,
    pub path: PathBuf,
    db: Connection,
}

impl PoolStore {
    pub fn open(data_dir: &Path, chain_id: &[u8], window: usize) -> Result<PoolStore, Fault> {
        std::fs::create_dir_all(data_dir).map_err(|e| Fault(format!("the pool's folder: {e}")))?;
        let path = data_dir.join(DB_NAME);
        let fresh = !path.exists();
        let db = Connection::open(&path).map_err(|e| Fault(format!("the pool's file cannot be read: {e}")))?;
        let s = PoolStore {
            window: window as i64,
            path,
            db,
        };
        let bad = |e: rusqlite::Error| Fault(format!("the pool's file cannot be read: {e}"));
        s.db.pragma_update(None, "journal_mode", "WAL").map_err(bad)?;
        s.db.pragma_update(None, "synchronous", "NORMAL").map_err(bad)?;
        let has_meta: bool =
            s.db.query_row("SELECT name FROM sqlite_master WHERE name='meta'", [], |_| Ok(()))
                .optional()
                .map_err(bad)?
                .is_some();
        if fresh || !has_meta {
            s.db.execute_batch(&format!("BEGIN;{SQL}COMMIT;")).map_err(bad)?;
            s.put("schema", SCHEMA.to_string().as_bytes())?;
            s.put("chain_id", chain_id)?;
            s.put("blocks", b"0")?;
        } else if s.get("chain_id")?.as_deref() != Some(chain_id)
            || s.get("schema")?.as_deref() != Some(SCHEMA.to_string().as_bytes())
        {
            return Err(Fault(
                "the pool's file belongs to another chain or another schema".into(),
            ));
        }
        Ok(s)
    }

    fn get(&self, k: &str) -> Result<Option<Vec<u8>>, Fault> {
        self.db
            .query_row("SELECT v FROM meta WHERE k=?", [k], |r| r.get::<_, Vec<u8>>(0))
            .optional()
            .map_err(f)
    }

    fn put(&self, k: &str, v: &[u8]) -> Result<(), Fault> {
        self.db
            .execute("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", params![k, v])
            .map_err(f)?;
        Ok(())
    }

    fn blocks(&self) -> Result<u64, Fault> {
        match self.get("blocks")? {
            None => Ok(0),
            Some(v) => String::from_utf8(v)
                .ok()
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| Fault("the pool's file is damaged: the count of blocks".into())),
        }
    }

    /// ([(seq, addr)] oldest first, blocks found).
    pub fn load(&self) -> Result<(Vec<(i64, Addr)>, u64), Fault> {
        let mut st = self
            .db
            .prepare("SELECT seq, addr FROM shares ORDER BY seq DESC LIMIT ?")
            .map_err(f)?;
        let mut rows: Vec<(i64, Addr)> = st
            .query_map([self.window], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))
            .map_err(f)?
            .map(|r| {
                let (s, a) = r.map_err(f)?;
                let a = <[u8; 32]>::try_from(a.as_slice())
                    .map_err(|_| Fault("the pool's file is damaged: an address".into()))?;
                Ok((s, a))
            })
            .collect::<Result<_, Fault>>()?;
        rows.reverse();
        Ok((rows, self.blocks()?))
    }

    /// One transaction: the share in, what fell out of the window gone, and the block count when
    /// the share made a block. Returns its sequence number.
    pub fn add_share(&mut self, addr: &Addr, t: u64, block: bool) -> Result<i64, Fault> {
        let window = self.window;
        let n = if block { self.blocks()? + 1 } else { 0 };
        let tx = self
            .db
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(f)?;
        tx.execute(
            "INSERT INTO shares(addr, t) VALUES (?, ?)",
            params![&addr[..], t as i64],
        )
        .map_err(f)?;
        let seq = tx.last_insert_rowid();
        tx.execute("DELETE FROM shares WHERE seq <= ?", [seq - window])
            .map_err(f)?;
        if block {
            tx.execute(
                "INSERT OR REPLACE INTO meta(k, v) VALUES ('blocks', ?)",
                [n.to_string().into_bytes()],
            )
            .map_err(f)?;
        }
        tx.commit().map_err(f)?;
        Ok(seq)
    }

    pub fn check(&self) -> bool {
        self.db
            .query_row("PRAGMA integrity_check", [], |r| r.get::<_, String>(0))
            .is_ok_and(|s| s == "ok")
    }
}
