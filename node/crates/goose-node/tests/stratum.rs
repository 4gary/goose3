//! goosestratum against a pretend pool: XMRig's login, job and submit, and what reaches the pool.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use goose_rules::crypto::{PK_BYTES, SIG_BYTES};
use serde_json::{json, Value};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A pool on a free port that answers hello, work and share, and keeps the shares it was given.
fn fake_pool(shares: Arc<Mutex<Vec<Value>>>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for mut s in l.incoming().flatten() {
            let mut buf = vec![0u8; 8192];
            let mut n = 0;
            let mut head_end = None;
            while head_end.is_none() {
                let k = s.read(&mut buf[n..]).unwrap_or(0);
                if k == 0 {
                    break;
                }
                n += k;
                head_end = buf[..n].windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4);
            }
            let Some(he) = head_end else { continue };
            let head = String::from_utf8_lossy(&buf[..he]).to_string();
            let want: usize = head
                .lines()
                .find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap()))
                .unwrap_or(0);
            while n < he + want {
                n += s.read(&mut buf[n..]).unwrap();
            }
            let body = &buf[he..he + want];
            let first = head.lines().next().unwrap().to_string();
            let out = if first.contains("/pool/hello") {
                json!({"ok": true, "session": "5e55", "extranonce": "1", "until": "9999999999"})
            } else if first.contains("/pool/work") {
                let mut h = vec![0u8; 190];
                h[2..10].copy_from_slice(&9u64.to_le_bytes());
                h[182..190].copy_from_slice(&100u64.to_le_bytes());
                let mut st = [0xffu8; 32];
                st[..8].copy_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]);
                json!({"ok": true, "job": "7.5e55", "header": hex(&h), "target": hex(&[0u8; 32]),
                       "share_target": hex(&st), "height": "9"})
            } else {
                shares.lock().unwrap().push(serde_json::from_slice(body).unwrap());
                json!({"ok": true, "block": false})
            };
            let t = out.to_string();
            let _ = write!(s, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{t}", t.len());
        }
    });
    port
}

fn line(r: &mut BufReader<TcpStream>) -> Value {
    let mut s = String::new();
    r.read_line(&mut s).unwrap();
    serde_json::from_str(&s).unwrap()
}

#[test]
fn xmrig_logs_in_gets_a_job_and_its_share_reaches_the_pool() {
    let shares = Arc::new(Mutex::new(Vec::new()));
    let pool = fake_pool(shares.clone());
    let dir = std::env::temp_dir().join(format!("stratum-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join("signin.json");
    let hello = json!({"addr": hex(&[1u8; 32]), "pk": hex(&vec![2u8; PK_BYTES]), "expiry": "9999999999",
                       "sig": hex(&vec![3u8; SIG_BYTES])});
    std::fs::write(&f, hello.to_string()).unwrap();
    let mine = TcpListener::bind("127.0.0.1:0").unwrap();
    let lport = mine.local_addr().unwrap().port();
    drop(mine);
    let mut child = Command::new(env!("CARGO_BIN_EXE_goosestratum"))
        .args(["--net", "goosecoin-3-xmrig", "--pool", &format!("http://127.0.0.1:{pool}")])
        .args(["--signin", f.to_str().unwrap(), "--listen", &format!("127.0.0.1:{lport}")])
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut conn = None;
    for _ in 0..100 {
        if let Ok(c) = TcpStream::connect(("127.0.0.1", lport)) {
            conn = Some(c);
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let mut c = conn.expect("the shim did not listen");
    c.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let mut r = BufReader::new(c.try_clone().unwrap());
    std::thread::sleep(Duration::from_millis(500));
    writeln!(c, r#"{{"id":1,"jsonrpc":"2.0","method":"login","params":{{"login":"x","pass":"x","agent":"XMRig"}}}}"#).unwrap();
    let a = line(&mut r);
    assert_eq!(a["id"], 1);
    assert_eq!(a["result"]["status"], "OK");
    let job = &a["result"]["job"];
    assert_eq!(job["algo"], "rx/0");
    assert_eq!(job["job_id"], "7.5e55");
    assert_eq!(job["target"], "0600000000000000");
    assert_eq!(job["blob"].as_str().unwrap().len(), 380);
    writeln!(c, r#"{{"id":2,"jsonrpc":"2.0","method":"submit","params":{{"id":"x","job_id":"7.5e55","nonce":"01020304","result":"00"}}}}"#).unwrap();
    let a = line(&mut r);
    assert_eq!(a["id"], 2);
    assert_eq!(a["result"]["status"], "OK");
    // the first miner is number 0: the nonce is the u32 as the blob holds it
    assert_eq!(*shares.lock().unwrap(), vec![json!({"session": "5e55", "job": "7.5e55", "nonce": "67305985"})]);
    child.kill().unwrap();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_classic_net_is_refused() {
    let o = Command::new(env!("CARGO_BIN_EXE_goosestratum"))
        .args(["--net", "goosecoin-3-test", "--pool", "http://127.0.0.1:1", "--signin", "/nonexistent"])
        .output()
        .unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("HEADER_FORMAT 2"));
}
