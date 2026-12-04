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

/// Rust node addition (`GET /pool/stats`): what each miner did on each UTC day. Created when it is missing,
/// so a pool file made before it opens as before; the schema number stays 1 and the Python reference,
/// which does not read this table, can still open the file.
const SQL_DAYS: &str = "CREATE TABLE IF NOT EXISTS miner_days (
    addr BLOB NOT NULL, day INTEGER NOT NULL,
    shares INTEGER NOT NULL DEFAULT 0, blocks INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 0,
    last INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (addr, day)) WITHOUT ROWID;";

pub const DAY: u64 = 86_400;

/// One miner's totals: shares, blocks and seconds of work for today, the last 7 UTC days (today
/// included) and all time, and the time of its last share.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MinerTotals {
    pub addr: Addr,
    pub shares: [u64; 3], // day, week, all
    pub blocks: [u64; 3], // day, week, all
    pub active: [u64; 3], // seconds with a share coming in
    pub last: u64,
}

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
        s.db.execute_batch(SQL_DAYS).map_err(bad)?;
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
    /// `active` is the seconds this share adds to the miner's time at work.
    pub fn add_share(&mut self, addr: &Addr, t: u64, block: bool, active: u64) -> Result<i64, Fault> {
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
        tx.execute(
            "INSERT INTO miner_days(addr, day, shares, blocks, active, last) VALUES (?, ?, 1, ?, ?, ?)
             ON CONFLICT(addr, day) DO UPDATE SET shares = shares + 1, blocks = blocks + excluded.blocks,
             active = active + excluded.active, last = MAX(last, excluded.last)",
            params![&addr[..], (t / DAY) as i64, block as i64, active as i64, t as i64],
        )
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

    /// A handle for reading the numbers of `/pool/stats` on a connection of its own, so that the scans
    /// run outside the pool's lock.
    pub fn reader(&self) -> StatsReader {
        StatsReader {
            path: self.path.clone(),
        }
    }
}

/// Reads `miner_days` on its own connection (WAL: it does not wait for the pool's writes).
pub struct StatsReader {
    path: PathBuf,
}

pub struct StatsRead {
    pub shares: [u64; 3],
    pub blocks: [u64; 3],
    pub miners_all: u64,
    pub miners: Vec<MinerTotals>,
}

impl StatsReader {
    pub fn read(&self, now: u64, limit: usize) -> Result<StatsRead, Fault> {
        let db = Connection::open(&self.path).map_err(f)?;
        db.busy_timeout(std::time::Duration::from_secs(2)).map_err(f)?;
        let (shares, blocks) = pool_totals(&db, now)?;
        Ok(StatsRead {
            shares,
            blocks,
            miners_all: miner_count(&db)?,
            miners: miner_totals(&db, now, limit)?,
        })
    }
}

/// The `limit` miners with the most shares of all time, with their totals as of `now`.
fn miner_totals(db: &Connection, now: u64, limit: usize) -> Result<Vec<MinerTotals>, Fault> {
    let today = (now / DAY) as i64;
    let week = today - 6;
    let mut st = db
            .prepare(
                "SELECT addr,
                    SUM(CASE WHEN day = ?1 THEN shares ELSE 0 END), SUM(CASE WHEN day >= ?2 THEN shares ELSE 0 END), SUM(shares),
                    SUM(CASE WHEN day = ?1 THEN blocks ELSE 0 END), SUM(CASE WHEN day >= ?2 THEN blocks ELSE 0 END), SUM(blocks),
                    SUM(CASE WHEN day = ?1 THEN active ELSE 0 END), SUM(CASE WHEN day >= ?2 THEN active ELSE 0 END), SUM(active),
                    MAX(last)
                 FROM miner_days GROUP BY addr ORDER BY SUM(shares) DESC, addr LIMIT ?3",
            )
            .map_err(f)?;
    let rows = st
        .query_map(params![today, week, limit as i64], |r| {
            let n = |i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
            Ok((
                r.get::<_, Vec<u8>>(0)?,
                [n(1)?, n(2)?, n(3)?],
                [n(4)?, n(5)?, n(6)?],
                [n(7)?, n(8)?, n(9)?],
                n(10)?,
            ))
        })
        .map_err(f)?;
    let mut out = Vec::new();
    for r in rows {
        let (a, shares, blocks, active, last) = r.map_err(f)?;
        let addr =
            <[u8; 32]>::try_from(a.as_slice()).map_err(|_| Fault("the pool's file is damaged: an address".into()))?;
        out.push(MinerTotals {
            addr,
            shares,
            blocks,
            active,
            last,
        });
    }
    Ok(out)
}

/// The whole pool's shares and blocks for [day, week, all], whoever the miner (not only the listed ones).
fn pool_totals(db: &Connection, now: u64) -> Result<([u64; 3], [u64; 3]), Fault> {
    let today = (now / DAY) as i64;
    let week = today - 6;
    db
            .query_row(
                "SELECT COALESCE(SUM(CASE WHEN day = ?1 THEN shares END), 0), COALESCE(SUM(CASE WHEN day >= ?2 THEN shares END), 0),
                        COALESCE(SUM(shares), 0),
                        COALESCE(SUM(CASE WHEN day = ?1 THEN blocks END), 0), COALESCE(SUM(CASE WHEN day >= ?2 THEN blocks END), 0),
                        COALESCE(SUM(blocks), 0) FROM miner_days",
                params![today, week],
                |r| {
                    let n = |i: usize| r.get::<_, i64>(i).map(|v| v.max(0) as u64);
                    Ok(([n(0)?, n(1)?, n(2)?], [n(3)?, n(4)?, n(5)?]))
                },
            )
            .map_err(f)
}

/// Miners with any share, all time.
fn miner_count(db: &Connection) -> Result<u64, Fault> {
    db.query_row("SELECT COUNT(DISTINCT addr) FROM miner_days", [], |r| {
        r.get::<_, i64>(0)
    })
    .map(|v| v as u64)
    .map_err(f)
}
