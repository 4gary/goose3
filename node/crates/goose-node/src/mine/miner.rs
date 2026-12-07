//! The miner: threads that look for nonces (mine/miner.py). It knows nothing of pools, peers or
//! the core.
//!
//! `set_job(job_id, header, target, share)`: a whole header with any nonce (format 1: 194 bytes, the last 8
//! change; format 2: 190 bytes, the 4 bytes at 39 change, and when that u32 range runs out the extranonce
//! rolls, see `hdrfmt::with_nonce`) (01 §5). A new job replaces the old one at once: a thread compares the job's number after every
//! hash and so drops the old header within one hash. `poll()` gives what was found since the last
//! call: (job_id, nonce, hash, is_block), for every hash that meets the share target (the target when
//! none was given).

use std::collections::{HashSet, VecDeque};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use goose_rules::codec::{HEADER_XMRIG, XMRIG_NONCE_AT};
use goose_rules::hash::{prefix, Hash};
use goose_rules::params::{Params, POW_TEST};
use goose_rules::pow;
use sha3::{Digest, Sha3_256};

use super::rx;
use crate::net::guard::log;

/// This close to the end of an epoch the data of the next key is built in the background.
pub const PREFETCH_BLOCKS: u64 = 64;
const RATE_WINDOW: f64 = 60.0;
const FOUND_MAX: usize = 100_000;

/// (job id, nonce, hash, meets the block target)
pub type Found = (String, u64, Hash, bool);

struct Job {
    job_id: String,
    base: Vec<u8>, // the whole header, its nonce bytes zero
    target: Hash,
    share: Hash,
    key: Option<Hash>,
}

struct Worker {
    retire: Arc<AtomicBool>,
    marks: Arc<Mutex<VecDeque<(f64, u64)>>>, // (seconds since the miner started, cumulative hashes)
    handle: Option<JoinHandle<()>>,
}

struct Inner {
    params: Arc<Params>,
    t0: Instant,
    cur: Mutex<(u64, Option<Arc<Job>>)>, // (the job's number, the job the threads work on)
    gen: AtomicU64,
    wake: Condvar,
    pending: Mutex<Option<Arc<Job>>>, // the newest job, waiting for the data of its key
    found: Mutex<VecDeque<Found>>,
    stop: AtomicBool,
    faults: AtomicU64,
    logged: Mutex<HashSet<String>>,
}

pub struct Miner {
    inner: Arc<Inner>,
    workers: Mutex<Vec<Worker>>,
}

fn random_u64() -> u64 {
    static SPREAD: AtomicU64 = AtomicU64::new(0);
    let mut b = [0u8; 8];
    if ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).is_err() {
        // no random numbers from the system: the clock and a counter still spread the threads
        let t = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        return (t.as_nanos() as u64) ^ SPREAD.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
    }
    u64::from_le_bytes(b)
}

impl Inner {
    fn fault(&self, what: String) {
        self.faults.fetch_add(1, Ordering::Relaxed);
        let key: String = what.chars().take(80).collect();
        if self.logged.lock().unwrap().insert(key) {
            log::error(&format!("a mining thread failed: {what}")); // a fault is logged once
        }
    }

    fn push_found(&self, f: Found) {
        let mut q = self.found.lock().unwrap();
        if q.len() >= FOUND_MAX {
            q.pop_front();
        }
        q.push_back(f);
    }

    fn set_cur(&self, job: Option<Arc<Job>>) {
        let mut g = self.cur.lock().unwrap();
        g.0 += 1;
        g.1 = job;
        self.gen.store(g.0, Ordering::SeqCst);
        self.wake.notify_all();
    }
}

enum Hasher {
    Test(Vec<u8>),
    Rx(Hash, goose_ffi::randomx::Vm),
}

impl Hasher {
    fn hash(&mut self, msg: &[u8]) -> Hash {
        match self {
            Hasher::Test(pre) => {
                let mut d = Sha3_256::new();
                d.update(&pre[..]);
                d.update(msg);
                d.finalize().into()
            }
            Hasher::Rx(_, vm) => vm.hash(msg),
        }
    }
}

fn work(m: &Inner, retire: &AtomicBool, marks: &Mutex<VecDeque<(f64, u64)>>) {
    let mut hasher: Option<Hasher> = None;
    let mut hashes: u64 = 0;
    let mut last_mark = 0.0f64;
    while !m.stop.load(Ordering::Relaxed) && !retire.load(Ordering::Relaxed) {
        let (gen, job) = {
            let g = m.cur.lock().unwrap();
            match &g.1 {
                Some(j) => (g.0, j.clone()),
                None => {
                    let _ = m.wake.wait_timeout(g, Duration::from_millis(50)).unwrap();
                    continue;
                }
            }
        };
        let fresh = match (&hasher, &job.key) {
            (Some(Hasher::Test(_)), None) => false,
            (Some(Hasher::Rx(k, _)), Some(j)) => k != j,
            _ => true,
        };
        if fresh {
            hasher = None;
            hasher = Some(match &job.key {
                None => Hasher::Test(prefix(&m.params.net_id, "pow-test").expect("the pow-test tag")),
                Some(k) => match rx::STORE.mining_vm(k) {
                    Ok(vm) => Hasher::Rx(*k, vm),
                    Err(e) => {
                        m.fault(e);
                        std::thread::sleep(Duration::from_secs(1));
                        continue;
                    }
                },
            });
        }
        let h = hasher.as_mut().unwrap();
        let fmt = m.params.header_format;
        let mut buf = job.base.clone();
        let xn_at = crate::hdrfmt::extranonce_at(fmt);
        let xn0 = u64::from_le_bytes(buf[xn_at..xn_at + 8].try_into().unwrap());
        // format 2: a u32 nonce that carries into the high half on wrap, which rolls the extranonce
        let mut nonce = if fmt == HEADER_XMRIG { random_u64() & 0xffff_ffff } else { random_u64() };
        let mut rolled = true;
        let mut n: u64 = 0;
        while m.gen.load(Ordering::Relaxed) == gen && !retire.load(Ordering::Relaxed) && !m.stop.load(Ordering::Relaxed)
        {
            if fmt == HEADER_XMRIG {
                buf[XMRIG_NONCE_AT..XMRIG_NONCE_AT + 4].copy_from_slice(&(nonce as u32).to_le_bytes());
                if rolled {
                    buf[xn_at..xn_at + 8].copy_from_slice(&xn0.wrapping_add(nonce >> 32).to_le_bytes());
                    rolled = false;
                }
            } else {
                buf[186..194].copy_from_slice(&nonce.to_le_bytes());
            }
            let d = h.hash(&buf);
            n += 1;
            if pow::meets_target_fmt(&d, &job.share, fmt) {
                m.push_found((job.job_id.clone(), nonce, d, pow::meets_target_fmt(&d, &job.target, fmt)));
            }
            nonce = nonce.wrapping_add(1);
            if fmt == HEADER_XMRIG && nonce as u32 == 0 {
                rolled = true; // the u32 range ran out: the next extranonce
            }
            if n & 15 == 0 {
                hashes += 16;
                let now = m.t0.elapsed().as_secs_f64();
                if now - last_mark >= 0.5 {
                    last_mark = now;
                    let mut mk = marks.lock().unwrap();
                    mk.push_back((now, hashes));
                    while mk.len() > 2 && mk[1].0 < now - RATE_WINDOW {
                        mk.pop_front();
                    }
                }
            }
        }
        hashes += n & 15;
        marks.lock().unwrap().push_back((m.t0.elapsed().as_secs_f64(), hashes));
    }
}

impl Miner {
    pub fn new(params: Arc<Params>) -> Miner {
        Miner {
            inner: Arc::new(Inner {
                params,
                t0: Instant::now(),
                cur: Mutex::new((0, None)),
                gen: AtomicU64::new(0),
                wake: Condvar::new(),
                pending: Mutex::new(None),
                found: Mutex::new(VecDeque::new()),
                stop: AtomicBool::new(false),
                faults: AtomicU64::new(0),
                logged: Mutex::new(HashSet::new()),
            }),
            workers: Mutex::new(Vec::new()),
        }
    }

    // ------------------------------------------------------------------ jobs
    /// `header`: a whole header (194 bytes in format 1, 190 in format 2); `target` and `share` big-endian (the
    /// share target is the target when None).
    pub fn set_job(&self, job_id: String, header: &[u8], target: Hash, share: Option<Hash>) {
        let m = &self.inner;
        assert_eq!(header.len(), m.params.header_len(), "a header has the length of the network's format");
        let height = u64::from_le_bytes(header[2..10].try_into().unwrap());
        let key = if m.params.pow_algo == POW_TEST {
            None
        } else {
            Some(pow::epoch_key(&m.params, height))
        };
        let job = Arc::new(Job {
            job_id,
            base: header.to_vec(),
            target,
            share: share.unwrap_or(target),
            key,
        });
        if let Some(k) = key {
            let eb = m.params.epoch_blocks;
            if height % eb >= eb.saturating_sub(PREFETCH_BLOCKS) {
                rx::STORE.prepare(&pow::epoch_key(&m.params, height + eb));
            }
            if !rx::STORE.is_ready(&k) {
                *m.pending.lock().unwrap() = Some(job.clone());
                rx::STORE.prepare(&k);
                let inner = m.clone();
                // the old job (the old key) goes on until the data is there
                let _ = std::thread::Builder::new().name("miner-key".into()).spawn(move || {
                    let ok = rx::STORE.cache(&k).is_some();
                    let mut p = inner.pending.lock().unwrap();
                    if p.as_ref().is_some_and(|x| Arc::ptr_eq(x, &job)) {
                        *p = None;
                        if ok {
                            inner.set_cur(Some(job));
                        }
                    }
                });
                return;
            }
        }
        let mut p = m.pending.lock().unwrap();
        *p = None;
        m.set_cur(Some(job));
    }

    /// No work: the threads idle (a node that is not ready builds no blocks).
    pub fn clear_job(&self) {
        let mut p = self.inner.pending.lock().unwrap();
        *p = None;
        self.inner.set_cur(None);
    }

    pub fn poll(&self) -> Vec<Found> {
        self.inner.found.lock().unwrap().drain(..).collect()
    }

    // ------------------------------------------------------------------ threads
    pub fn set_threads(&self, n: usize) {
        let mut ws = self.workers.lock().unwrap();
        ws.retain(|w| w.handle.as_ref().is_some_and(|h| !h.is_finished()));
        while ws.len() > n {
            let w = ws.pop().unwrap();
            w.retire.store(true, Ordering::SeqCst);
        }
        self.inner.wake.notify_all();
        while ws.len() < n && !self.inner.stop.load(Ordering::SeqCst) {
            let retire = Arc::new(AtomicBool::new(false));
            let marks = Arc::new(Mutex::new(VecDeque::new()));
            let (m, r, mk) = (self.inner.clone(), retire.clone(), marks.clone());
            let handle = std::thread::Builder::new().name("miner".into()).spawn(move || {
                // a thread whose hashing panics starts over (the supervisor of the Python miner)
                while !m.stop.load(Ordering::SeqCst) && !r.load(Ordering::SeqCst) {
                    match catch_unwind(AssertUnwindSafe(|| work(&m, &r, &mk))) {
                        Ok(()) => break,
                        Err(e) => {
                            let what = e
                                .downcast_ref::<String>()
                                .cloned()
                                .or_else(|| e.downcast_ref::<&str>().map(|s| s.to_string()))
                                .unwrap_or_else(|| "panic".into());
                            m.fault(what);
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            });
            match handle {
                Ok(h) => ws.push(Worker {
                    retire,
                    marks,
                    handle: Some(h),
                }),
                Err(_) => {
                    self.inner.fault("no thread for the miner".into());
                    break;
                }
            }
        }
    }

    pub fn threads(&self) -> usize {
        self.workers
            .lock()
            .unwrap()
            .iter()
            .filter(|w| w.handle.as_ref().is_some_and(|h| !h.is_finished()))
            .count()
    }

    pub fn faults(&self) -> u64 {
        self.inner.faults.load(Ordering::Relaxed)
    }

    /// Hashes a second over the last minute.
    pub fn hashrate(&self) -> f64 {
        let now = self.inner.t0.elapsed().as_secs_f64();
        let mut total = 0.0;
        for w in self.workers.lock().unwrap().iter() {
            let marks: Vec<(f64, u64)> = w.marks.lock().unwrap().iter().copied().collect();
            if marks.len() < 2 {
                continue;
            }
            let mut old = marks[0];
            for mk in &marks {
                if mk.0 >= now - RATE_WINDOW {
                    break;
                }
                old = *mk;
            }
            let new = marks[marks.len() - 1];
            let dt = new.0 - old.0;
            if dt > 0.0 {
                total += (new.1 - old.1) as f64 / dt;
            }
        }
        total
    }

    pub fn stop(&self) {
        self.inner.stop.store(true, Ordering::SeqCst);
        self.inner.wake.notify_all();
        let mut ws = self.workers.lock().unwrap();
        for w in ws.iter() {
            w.retire.store(true, Ordering::SeqCst);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        for w in ws.iter_mut() {
            if let Some(h) = w.handle.take() {
                while !h.is_finished() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
                if h.is_finished() {
                    let _ = h.join();
                }
            }
        }
        ws.clear();
    }
}

impl Drop for Miner {
    fn drop(&mut self) {
        self.stop();
    }
}
