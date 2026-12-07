//! The wallet on goosecoin-3-xmrig, the private network stock XMRig mines (header format 2): a development
//! build joins it with `--net goosecoin-3-xmrig --dev-test-net`; a wallet that joins goosecoin-3 by itself
//! refuses it without the flag, and a program that joins a test network by itself needs no flag.

use serde_json::{json, Value};

use goose_wallet_app::backend::{check_net, Backend, Config, Edition};

const NET: &str = "goosecoin-3-xmrig";

fn open(dir: &std::path::Path, ed: Edition, pool: Option<&str>) -> std::sync::Arc<Backend> {
    let b = Backend::open(Config {
        edition: Some(ed),
        data: dir.to_path_buf(),
        net: NET.into(),
        test_params: vec![],
        genesis_time: None,
        peers: vec![],
        pool_url: pool.map(String::from),
        allow_private_peers: true,
    })
    .unwrap();
    // never touch the GPU mode of a real BOINC on the PC that runs the test
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    b.set_science_port(l.local_addr().unwrap().port());
    drop(l);
    b
}

fn ok(v: Value) -> Value {
    assert_eq!(v["ok"], Value::Bool(true), "{v}");
    v
}

#[test]
fn only_a_dev_flag_takes_a_released_wallet_onto_the_xmrig_net() {
    let e = check_net("goosecoin-3", NET, false).unwrap_err();
    assert!(e.contains("--dev-test-net") && e.contains(NET), "{e}");
    assert!(check_net("goosecoin-3", NET, true).is_ok());
    assert!(
        check_net("goosecoin-3-test", NET, false).is_ok(),
        "a build that is not pinned refuses nothing"
    );
}

#[test]
fn a_wallet_with_its_own_node_starts_on_the_xmrig_net_at_its_genesis() {
    let tmp = std::env::temp_dir().join(format!("goose-app-xmrig-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    let w = open(&tmp.join("full"), Edition::Full, None);
    let info = ok(w.call("app.info", &json!({})));
    assert_eq!(info["net"], NET, "{info}");
    assert_eq!(info["edition"], "full", "{info}");
    let made = ok(w.call("wallet.create", &json!({"password": "hunter22", "passphrase": null})));
    assert_eq!(made["words"].as_str().unwrap().split(' ').count(), 24);
    // its key file is for this network and no other
    let text = std::fs::read_to_string(tmp.join("full").join("wallet.key")).unwrap();
    assert!(text.contains(NET), "key file names the network");
    w.close();

    // a light wallet needs a goose pool, as on every network
    let e = Backend::open(Config {
        edition: Some(Edition::Mini),
        data: tmp.join("mini"),
        net: NET.into(),
        test_params: vec![],
        genesis_time: None,
        peers: vec![],
        pool_url: None,
        allow_private_peers: true,
    })
    .err()
    .expect("no pool, no light wallet");
    assert!(e.contains("--pool"), "{e}");
    let mini = open(&tmp.join("mini2"), Edition::Mini, Some("http://127.0.0.1:9"));
    assert_eq!(ok(mini.call("app.info", &json!({})))["net"], NET);
    mini.close();
    let _ = std::fs::remove_dir_all(&tmp);
}
