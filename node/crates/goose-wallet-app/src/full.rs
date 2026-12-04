//! The Full wallet's own node, in this process: the Rust node (goose-node) on the loopback address
//! only, with its folder under the wallet's. The wallet asks it over that address, as any wallet
//! asks a node; the node is reachable from this PC only and holds no key (mining pays an address,
//! and a pool sign-in is signed by the wallet).

use std::fs::File;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};

use goose_node::core::Core;
use goose_node::limits::Limits;
use goose_node::mine::member::Signin;
use goose_node::net::limits::NetLimits;
use goose_node::net::node::{Node, Options};
use goose_rules::bigint::U512;
use goose_rules::hash::Addr;
use goose_rules::params::Params;

use crate::backend::Config;

pub struct FullNode {
    pub node: Arc<Node>,
    pub url: String,
    _lock: File,
}

fn lock_folder(dir: &Path) -> Result<File, String> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .read(true)
        .open(dir.join("node.lock"))
        .map_err(|e| format!("cannot open the node's folder: {e}"))?;
    if f.try_lock().is_err() {
        return Err("another wallet or node is using this folder; close it first".into());
    }
    Ok(f)
}

impl FullNode {
    /// `pool`: the goose pool's node, the first peer when no peers were given (it is a node the
    /// person already chose to trust for light mode).
    pub fn start(cfg: &Config, p: Arc<Params>, pool: &str) -> Result<FullNode, String> {
        let dir = cfg.data.join("node");
        std::fs::create_dir_all(&dir).map_err(|e| format!("cannot make the node's folder: {e}"))?;
        let lock = lock_folder(&dir)?;
        let core = Core::open(p, &dir, None, &[], U512::ZERO, Limits::default())
            .map_err(|f| format!("the node cannot start: {}", f.0))?;
        let opts = Options {
            host: "127.0.0.1".into(),
            port: 0, // any free port, on this PC only
            public: false,
            peers: if cfg.peers.is_empty() && !pool.is_empty() {
                vec![pool.to_string()]
            } else {
                cfg.peers.clone()
            },
            proxies: vec![],
            allow_private: cfg.allow_private_peers,
            origins: vec![],
            alone: false,
            discovery: true,
            start_sync: true,
            clock_offset: 0,
        };
        let node = Node::new(core, NetLimits::default(), opts, Some(&dir))
            .map_err(|e| format!("the node cannot open its loopback port: {e}"))?;
        node.start();
        let url = format!("http://127.0.0.1:{}", node.port());
        Ok(FullNode { node, url, _lock: lock })
    }

    /// Mining to `miner` alone, or for the pool at `pool` with the wallet's sign-in.
    pub fn set_mining(
        &self,
        on: bool,
        threads: usize,
        miner: Addr,
        pool: Option<(String, Signin)>,
    ) -> Result<(), String> {
        let r = (|| match pool {
            Some((url, hello)) => {
                self.node.set_pool(Some(url), Some(hello))?;
                self.node.set_mining(on, threads, None)
            }
            None => {
                self.node.set_pool(None, None)?;
                self.node.set_mining(on, threads, Some(miner))
            }
        })();
        r.map_err(|e| e.detail)
    }

    pub fn status(&self) -> Map<String, Value> {
        let mut d = Map::new();
        self.node.mining_status(&mut d);
        d
    }

    pub fn peers(&self) -> usize {
        self.node.peers.active_urls().len()
    }

    pub fn synced(&self) -> bool {
        self.node.heard_recently()
    }

    pub fn stop(&self) {
        self.node.close_mining();
        self.node.request_stop("the wallet closed");
        let _ = self.node.wait_stop(Duration::from_secs(5));
        self.node.stop();
    }
}
