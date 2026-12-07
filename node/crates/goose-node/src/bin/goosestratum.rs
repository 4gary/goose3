//! goosestratum --net goosecoin-3-xmrig --pool URL --signin FILE [--listen HOST:PORT]
//!
//! The Stratum shim: stock XMRig (`xmrig -o 127.0.0.1:3333 -a rx/0`) mines for a goose pool through it.
//! The sign-in is the wallet's (INTERFACE §5), the same file `goosenode --join-pool` takes; this
//! program never signs. Its messages are in `goose_node::stratum`.

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use goose_node::mine::member::Signin;
use goose_node::net::client::fetch;
use goose_node::net::limits::NetLimits;
use goose_node::net::mining::{hello_json, read_hello, signin_url_ok};
use goose_node::net::wire::{id32, parse_object, peer_address};
use goose_node::stratum::*;
use goose_node::testnet::start_params;
use goose_rules::params::Params;

const ANSWER: usize = 16_384;
const WORK_EVERY: Duration = Duration::from_secs(3);
const MAX_MINERS: u32 = 64;
const LOGIN_BY: Duration = Duration::from_secs(30);
const IDLE_MAX: Duration = Duration::from_secs(600);

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

struct Up {
    url: (String, String, u16),
    signin: Signin,
    session: Option<String>,
    job: Option<(u64, PoolJob)>, // (generation, work)
    gen: u64,
    lim: NetLimits,
}

fn call_pool(
    url: &(String, String, u16),
    lim: &NetLimits,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<serde_json::Map<String, Value>, String> {
    let (s, h, p) = url;
    let (_, r, _) = fetch(s, h, *p, method, path, body.as_ref(), ANSWER, false, lim).map_err(|e| e.to_string())?;
    if r.get("ok") == Some(&Value::Bool(true)) {
        Ok(r)
    } else {
        Err(r.get("error").and_then(Value::as_str).unwrap_or("no answer").to_string())
    }
}

impl Up {
    fn call(&self, method: &str, path: &str, body: Option<Value>) -> Result<serde_json::Map<String, Value>, String> {
        call_pool(&self.url, &self.lim, method, path, body)
    }

    fn hello(&mut self) -> Result<String, String> {
        let r = self.call("POST", "/pool/hello", Some(hello_json(&self.signin)))?;
        let s = r.get("session").and_then(Value::as_str).ok_or("no session")?.to_string();
        self.session = Some(s.clone());
        Ok(s)
    }

    /// Ask for work; a new job id raises the generation.
    fn refresh(&mut self) -> Result<(), String> {
        if self.session.is_none() {
            self.hello()?;
        }
        let s = self.session.clone().unwrap();
        let r = match self.call("GET", &format!("/pool/work?session={s}"), None) {
            Err(e) if e == "no_session" => {
                self.session = None;
                return Err(e);
            }
            x => x?,
        };
        let text = |k: &str| r.get(k).and_then(Value::as_str).ok_or(format!("no {k}"));
        let job = text("job")?.to_string();
        if self.job.as_ref().is_some_and(|(_, j)| j.job == job) {
            return Ok(());
        }
        let hx = text("header")?;
        if !hx.is_ascii() || hx.len() % 2 != 0 {
            return Err("bad header".into());
        }
        let header = (0..hx.len() / 2)
            .map(|i| u8::from_str_radix(&hx[2 * i..2 * i + 2], 16).map_err(|_| "bad header".to_string()))
            .collect::<Result<Vec<u8>, _>>()?;
        let share_target = id32(r.get("share_target").ok_or("no share_target")?, "share_target").map_err(|e| e.detail)?;
        let height = text("height")?.parse().map_err(|_| "bad height".to_string())?;
        self.gen += 1;
        self.job = Some((self.gen, PoolJob { job, header, share_target, height }));
        Ok(())
    }
}

fn serve(mut s: TcpStream, up: Arc<Mutex<Up>>, params: Arc<Params>, k: u32) {
    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
    let mut buf: Vec<u8> = Vec::new();
    let mut sent_gen = 0u64;
    let mut logged_in = false;
    let mut chunk = [0u8; 2048];
    let (born, mut heard) = (Instant::now(), Instant::now());
    let send = |s: &mut TcpStream, line: String| s.write_all(format!("{line}\n").as_bytes()).is_ok();
    loop {
        // a new job for a logged-in miner
        if logged_in {
            let j = lock(&up).job.clone();
            if let Some((g, j)) = j {
                if g != sent_gen {
                    match job_object(&params, &j, k) {
                        Ok(o) => {
                            sent_gen = g;
                            if !send(&mut s, job_push(o)) {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            }
        }
        match s.read(&mut chunk) {
            Ok(0) => return,
            Ok(n) => {
                heard = Instant::now();
                buf.extend_from_slice(&chunk[..n])
            }
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
            Err(_) => return,
        }
        if (!logged_in && born.elapsed() > LOGIN_BY) || heard.elapsed() > IDLE_MAX {
            return;
        }
        if buf.len() > LINE_MAX && !buf.contains(&b'\n') {
            return;
        }
        while let Some(i) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=i).collect();
            let Ok(line) = std::str::from_utf8(&line) else { return };
            if line.trim().is_empty() {
                continue;
            }
            let out = match parse_request(line.trim()) {
                Err(m) => error_reply(Value::Null, &m),
                Ok((id, Request::Keepalived)) => ok_reply(id, "KEEPALIVED"),
                Ok((id, Request::Login)) => {
                    let mut u = lock(&up);
                    let why = u.refresh().err();
                    match (u.session.clone(), u.job.clone()) {
                        (Some(sess), Some((g, j))) => match job_object(&params, &j, k) {
                            Ok(o) => {
                                sent_gen = g;
                                logged_in = true;
                                login_reply(id, &sess, o)
                            }
                            Err(m) => error_reply(id, &m),
                        },
                        _ => error_reply(id, &why.unwrap_or_else(|| "the pool has no work now".into())),
                    }
                }
                Ok((id, Request::Submit { job_id, nonce })) => {
                    // the pool is called without the lock, so a slow share holds up no other miner
                    let (sess, url, lim) = {
                        let u = lock(&up);
                        (u.session.clone(), u.url.clone(), u.lim.clone())
                    };
                    match sess {
                        None => error_reply(id, "not signed in to the pool"),
                        Some(sess) => {
                            let body = json!({"session": sess, "job": job_id, "nonce": pool_nonce(k, nonce).to_string()});
                            match call_pool(&url, &lim, "POST", "/pool/share", Some(body)) {
                                Ok(_) => ok_reply(id, "OK"),
                                Err(e) => error_reply(id, &e),
                            }
                        }
                    }
                }
            };
            if !send(&mut s, out) {
                return;
            }
        }
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let (mut net, mut pool, mut signin, mut listen) = (None, None, None, "127.0.0.1:3333".to_string());
    while let Some(a) = args.next() {
        let v = args.next().ok_or(format!("{a} wants a value"))?;
        match a.as_str() {
            "--net" => net = Some(v),
            "--pool" => pool = Some(v),
            "--signin" => signin = Some(v),
            "--listen" => listen = v,
            _ => return Err(format!("unknown flag {a}")),
        }
    }
    let (net, pool, signin) = (
        net.ok_or("usage: goosestratum --net goosecoin-3-xmrig --pool URL --signin FILE [--listen HOST:PORT]")?,
        pool.ok_or("--pool is needed")?,
        signin.ok_or("--signin is needed")?,
    );
    let params = Arc::new(start_params(&net, &[], None, None)?);
    if params.header_format != goose_rules::codec::HEADER_XMRIG {
        return Err(format!("{net} has no header that XMRig can mine (HEADER_FORMAT 2 only)"));
    }
    let url = peer_address(&pool).ok_or("--pool wants an address like https://host:port")?;
    if !signin_url_ok(&pool) {
        return Err("a sign-in is sent only over https, or to a pool on this machine".into());
    }
    let raw = std::fs::read(&signin).map_err(|e| format!("cannot read --signin: {e}"))?;
    let hello = parse_object(&raw[..raw.len().min(65536)], 4)
        .and_then(|o| read_hello(&o))
        .map_err(|e| format!("--signin is not a sign-in: {}", e.detail))?;
    let up = Arc::new(Mutex::new(Up { url, signin: hello, session: None, job: None, gen: 0, lim: NetLimits::default() }));
    let l = TcpListener::bind(&listen).map_err(|e| format!("cannot listen on {listen}: {e}"))?;
    {
        let up = up.clone();
        std::thread::spawn(move || loop {
            let t = Instant::now();
            if let Err(e) = lock(&up).refresh() {
eprintln!("goosestratum: the pool gave no work: {e} (if the sign-in has expired, make a new one with the wallet and restart)");
            }
            std::thread::sleep(WORK_EVERY.saturating_sub(t.elapsed()));
        });
    }
    eprintln!("goosestratum: waiting for XMRig on {listen}");
    let next = AtomicU32::new(0);
    let live: Arc<Mutex<HashMap<u32, ()>>> = Arc::default();
    for c in l.incoming().flatten() {
        let k = next.fetch_add(1, Ordering::Relaxed) % MAX_MINERS;
        if lock(&live).insert(k, ()).is_some() {
            continue; // all numbers are in use: refuse this miner
        }
        let (up, params, live) = (up.clone(), params.clone(), live.clone());
        std::thread::spawn(move || {
            serve(c, up, params, k);
            lock(&live).remove(&k);
        });
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("goosestratum: {e}");
        std::process::exit(2);
    }
}
