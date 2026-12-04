//! 04 §1 and §4: the proof of work, the target check and chain work. Mirrors `chain3/goose3/pow.py`.
//!
//! POW_ALGO 2 (`pow-test`, test networks only): pow_hash = H("pow-test", header bytes).
//! POW_ALGO 1 (RandomX v1.2.1, light mode): key = H("randomx-key", u64(height // EPOCH_BLOCKS)).

use std::sync::Mutex;

use goose_ffi::randomx;

use crate::bigint::U512;
use crate::hash::{h, Hash};
use crate::params::{Params, POW_RANDOMX, POW_TEST};

/// key = H("randomx-key", u64(EPOCH)), EPOCH = height // EPOCH_BLOCKS (04 §1)
pub fn epoch_key(p: &Params, height: u64) -> Hash {
    h(&p.net_id, "randomx-key", &(height / p.epoch_blocks).to_le_bytes())
}

/// The 32-byte proof-of-work hash of a header (194 bytes). The height is read from the header.
pub fn pow_hash(p: &Params, header: &[u8]) -> Hash {
    let mut hb = [0u8; 8];
    hb.copy_from_slice(&header[2..10]);
    pow_hash_at(p, header, u64::from_le_bytes(hb))
}

/// As [`pow_hash`], with the height given (for RandomX, whose key depends on it).
pub fn pow_hash_at(p: &Params, header: &[u8], height: u64) -> Hash {
    match p.pow_algo {
        POW_TEST => h(&p.net_id, "pow-test", header),
        POW_RANDOMX => randomx_hash(&epoch_key(p, height), header),
        _ => unreachable!("06 §1 refuses any other POW_ALGO"),
    }
}

/// be(pow_hash) <= be(target)
pub fn meets_target(hash: &Hash, target: &[u8; 32]) -> bool {
    hash[..] <= target[..]
}

/// 04 §4: work(block) = 2^256 // (be(target) + 1), at least 1.
pub fn work_of_target(target: &U512) -> U512 {
    let w = U512::pow2(256).div(&target.add(&U512::from_u64(1)));
    if w.is_zero() {
        U512::from_u64(1)
    } else {
        w
    }
}

/// 07 §5: the data of three epochs is kept (e - 1, e and e + 1 of the tip).
pub const KEEP_KEYS: usize = 3;

struct Entry {
    key: Hash,
    vm: randomx::Vm,
}

static CACHES: Mutex<Vec<Entry>> = Mutex::new(Vec::new());

/// RandomX(key, data), light mode. The three most recently used keys keep their cache and VM;
/// a fourth frees the oldest. One lock covers the whole call (a VM is not shared between threads).
pub fn randomx_hash(key: &Hash, data: &[u8]) -> Hash {
    let mut c = CACHES.lock().unwrap_or_else(|e| e.into_inner());
    let pos = c.iter().position(|e| &e.key == key);
    let mut entry = match pos {
        Some(i) => c.remove(i),
        None => {
            while c.len() >= KEEP_KEYS {
                c.remove(0);
            }
            let cache =
                randomx::Cache::new(randomx::recommended_flags(), key).expect("RandomX: no memory for the cache");
            let vm = randomx::Vm::from_cache(&cache).expect("RandomX: could not create a VM");
            Entry { key: *key, vm }
        }
    };
    let out = entry.vm.hash(data);
    c.push(entry);
    out
}
