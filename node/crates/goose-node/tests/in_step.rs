//! Issue 209: a node that has only just reached a peer must not call itself in step (synced, free to
//! mine) while that peer states a much longer chain. Node policy only: no chain rule is involved.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::net::limits::NetLimits;
use goose_node::net::node::{Node, Options, BEHIND_BLOCKS};
use goose_node::testnet::test_values;
use goose_rules::bigint::U512;
use goose_rules::params::Params;
use goose_rules::pow;

const START_TARGET: &str = "904625697166532776746648320380374280103671755200316906558262375061821325311";
const POW_LIMIT: &str = "7237005577332262213973186563042994240829374041602535252466099000494570602495";
const GENESIS: u64 = 1_800_000_000;

fn params() -> Arc<Params> {
    let tp = vec![format!("START_TARGET={START_TARGET}"), format!("POW_LIMIT={POW_LIMIT}")];
    Arc::new(Params::new(test_values("goosecoin-3-test", &tp, Some(GENESIS as i128)).unwrap()).unwrap())
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("goose-in-step-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn open(dir: &Path) -> Core {
    Core::open(params(), dir, None, &[], U512::ZERO, Limits::default()).unwrap()
}

/// Mines one block on the tip at clock `now`.
fn mine(core: &mut Core, now: u64) {
    let p = core.params.clone();
    let t = core.template([7u8; 32], &[], now, 0).unwrap();
    let (h, b) = (t.header.unwrap(), t.body.unwrap());
    let mut hdr = h.clone();
    hdr.extend_from_slice(&[0u8; 8]);
    let mut target = [0u8; 32];
    target.copy_from_slice(&hdr[50..82]);
    let mut nonce = 0u64;
    loop {
        hdr[186..194].copy_from_slice(&nonce.to_le_bytes());
        if pow::meets_target(&pow::pow_hash(&p, &hdr), &target) {
            break;
        }
        nonce += 1;
    }
    let mut blk = hdr;
    blk.extend_from_slice(&b);
    assert_eq!(core.offer_block(&None, &blk, now).unwrap().status, "accepted");
}

fn opts(peers: Vec<String>, alone: bool, at: u64) -> Options {
    let real = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Options {
        host: "127.0.0.1".into(),
        port: 0,
        public: alone,
        peers,
        proxies: vec![],
        allow_private: true,
        origins: vec![],
        alone,
        discovery: false,
        start_sync: !alone,
        clock_offset: at as i64 - real as i64,
    }
}

/// A node with no peer thread: its peers are filled in by hand.
fn bare(name: &str) -> (Arc<Node>, PathBuf) {
    let d = dir(name);
    let core = open(&d);
    let o = opts(vec!["http://127.0.0.1:9".into()], false, GENESIS + 10);
    let o = Options { start_sync: false, ..o };
    (Node::new(core, NetLimits::default(), o, None).unwrap(), d)
}

const PEER: &str = "http://127.0.0.1:9";

/// The peer answered just now and states `height` with a lot of work.
fn state(n: &Node, height: u64, work: u64, empty: u32) {
    let mono = n.peers.mono();
    n.peers
        .with(PEER, |p| {
            p.connected = true;
            p.last_ok = Some(mono);
            p.empty = empty;
            p.claim = Some((height, U512::from_u64(work)));
        })
        .expect("the peer is known");
    n.heard();
}

#[test]
fn a_peer_with_a_much_longer_chain_keeps_the_node_not_in_step() {
    let (n, d) = bare("longer");
    assert!(!n.in_step(), "nobody has answered yet");
    state(&n, 9_100, u64::MAX, 0);
    assert!(
        n.heard_recently(),
        "the peer answered, which was all the old check looked at"
    );
    assert!(n.behind_peers());
    assert!(!n.in_step(), "a stale tip must not count as synced");
    n.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_peer_a_block_or_two_ahead_does_not_count_as_behind() {
    let (n, d) = bare("near");
    let tip = n.tip();
    state(&n, tip.height + BEHIND_BLOCKS - 1, u64::MAX, 0);
    assert!(n.in_step(), "a block found elsewhere a moment ago is not catching up");
    state(&n, tip.height + BEHIND_BLOCKS, u64::MAX, 0);
    assert!(!n.in_step());
    n.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_peer_that_claims_more_and_shows_nothing_does_not_hold_the_node_back() {
    let (n, d) = bare("empty");
    state(&n, 9_100, u64::MAX, 1);
    assert!(
        n.in_step(),
        "a lying peer must not be able to stop mining by words alone"
    );
    n.stop();
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_peer_with_less_work_never_counts() {
    let (n, d) = bare("less");
    // more height but less work than the tip's: not a chain to catch up to
    state(&n, 9_100, 0, 0);
    assert!(n.in_step());
    n.stop();
    let _ = std::fs::remove_dir_all(&d);
}

/// The reproduction from issue 209 over real HTTP: a fresh node syncs from a node that holds a longer
/// chain. At no moment may it report in step while it is still short of that chain.
#[test]
fn a_fresh_node_is_never_in_step_before_it_holds_the_peers_chain() {
    const LEN: u64 = 80;
    let (da, db) = (dir("serve"), dir("fresh"));
    let mut c = open(&da);
    for k in 1..=LEN {
        mine(&mut c, GENESIS + 30 * k);
    }
    let at = GENESIS + 30 * LEN + 5;
    let a = Node::new(c, NetLimits::default(), opts(vec![], true, at), None).unwrap();
    a.start();
    let url = format!("http://127.0.0.1:{}", a.port());
    let fast = NetLimits {
        sync_every: 0.05,
        ..NetLimits::default()
    };
    let b = Node::new(open(&db), fast, opts(vec![url], false, at), None).unwrap();
    b.start();

    let top = a.tip().height;
    let stop = Arc::new(AtomicBool::new(false));
    let watcher = {
        let (b, stop) = (b.clone(), stop.clone());
        std::thread::spawn(move || {
            let mut bad = Vec::new();
            let mut seen_in_step = false;
            while !stop.load(Ordering::SeqCst) {
                let h = b.tip().height;
                if b.in_step() {
                    seen_in_step = true;
                    if h + BEHIND_BLOCKS <= top {
                        bad.push(h);
                    }
                }
                std::thread::sleep(Duration::from_micros(200));
            }
            (bad, seen_in_step)
        })
    };
    let end = Instant::now() + Duration::from_secs(30);
    while b.tip().height < top && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(b.tip().height, top, "the fresh node caught up");
    // after the catch-up the node must come to be in step
    while !b.in_step() && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(20));
    }
    stop.store(true, Ordering::SeqCst);
    let (bad, seen) = watcher.join().unwrap();
    assert!(bad.is_empty(), "in step while at heights {bad:?} of {top}");
    assert!(seen, "the node never came to be in step after catching up");
    b.stop();
    a.stop();
    let _ = std::fs::remove_dir_all(&da);
    let _ = std::fs::remove_dir_all(&db);
}
