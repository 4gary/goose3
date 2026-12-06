//! The pool's report desk (`POST /pool/report`, issue #107): a person's bug report goes on to the
//! maintainer's Discord channel through a webhook. The pool never keeps or forwards who sent it:
//! the message holds the text, the app version and the system, nothing else. The webhook link is a
//! secret: it is read once from `GOOSE_REPORT_WEBHOOK`, is never printed or logged, and a link that
//! is not a Discord webhook closes the desk.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::wire::{bad, Refused, W};

pub const TEXT_MIN: usize = 5;
pub const TEXT_MAX: usize = 1000;
pub const FIELD_MAX: usize = 40;
/// reports one peer may send, and all peers together, in one hour
pub const PER_PEER: usize = 3;
pub const PER_POOL: usize = 60;
const HOUR: Duration = Duration::from_secs(3600);
const PEERS_MAX: usize = 4096;
/// Discord refuses a message of 2,000 characters or more
const CONTENT_MAX: usize = 1900;

/// Sends one JSON message to a webhook link; returns whether Discord took it. Tests put a fake here.
pub type Sender = Arc<dyn Fn(&str, &Value) -> bool + Send + Sync>;

/// (host, path) of a Discord webhook link, or None for anything else.
pub fn parse_webhook(url: &str) -> Option<(&str, &str)> {
    let rest = url.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let id_token = path.strip_prefix("/api/webhooks/")?;
    let ok = matches!(host, "discord.com" | "discordapp.com")
        && id_token.split('/').count() == 2
        && id_token
            .split('/')
            .all(|p| !p.is_empty() && p.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-'));
    ok.then_some((host, path))
}

struct Counts {
    all: VecDeque<Instant>,
    peers: HashMap<String, VecDeque<Instant>>,
}

pub struct Desk {
    url: Option<String>,
    send: Sender,
    counts: Mutex<Counts>,
}

impl Desk {
    /// A desk for this link (closed if it is none or no Discord webhook).
    pub fn new(url: Option<String>, send: Sender) -> Desk {
        let url = url.filter(|u| parse_webhook(u).is_some());
        Desk {
            url,
            send,
            counts: Mutex::new(Counts {
                all: VecDeque::new(),
                peers: HashMap::new(),
            }),
        }
    }

    /// The desk of a pool: its link from `GOOSE_REPORT_WEBHOOK` (read once), sent over HTTPS.
    pub fn from_env(lim: super::limits::NetLimits) -> Desk {
        let url = std::env::var("GOOSE_REPORT_WEBHOOK").ok();
        Desk::new(url, Arc::new(move |url, msg| post(url, msg, &lim)))
    }

    pub fn closed() -> Desk {
        Desk::new(None, Arc::new(|_, _| false))
    }

    pub fn is_open(&self) -> bool {
        self.url.is_some()
    }

    /// Takes one report from `peer` at time `now`, or says why not (429).
    fn admit(&self, peer: &str, now: Instant) -> W<()> {
        let mut c = self.counts.lock().unwrap();
        let old = |t: &Instant| now.saturating_duration_since(*t) >= HOUR;
        while c.all.front().is_some_and(old) {
            c.all.pop_front();
        }
        c.peers.retain(|_, q| {
            while q.front().is_some_and(old) {
                q.pop_front();
            }
            !q.is_empty()
        });
        let mine = c.peers.get(peer).map_or(0, |q| q.len());
        if c.all.len() >= PER_POOL || mine >= PER_PEER || (mine == 0 && c.peers.len() >= PEERS_MAX) {
            return Err(Refused::new(
                "too_many",
                "the report desk has had enough reports for now, try later",
                429,
            ));
        }
        c.all.push_back(now);
        c.peers.entry(peer.to_string()).or_default().push_back(now);
        Ok(())
    }

    /// Checks the report, takes it into the limits and sends it on a background thread.
    pub fn report(&self, text: &str, app: &str, os: &str, peer: &str) -> W<()> {
        let Some(url) = self.url.clone() else {
            return Err(Refused::new("not_ready", "the report desk is closed", 503));
        };
        let msg = message(&text_ok(text)?, &field_ok(app, "app")?, &field_ok(os, "os")?);
        self.admit(peer, Instant::now())?;
        let send = self.send.clone();
        std::thread::spawn(move || {
            send(&url, &msg);
        });
        Ok(())
    }
}

/// The text of a report: 5 to 1,000 characters once trimmed, no control character but the line break.
pub fn text_ok(s: &str) -> W<String> {
    let t = s.trim();
    let n = t.chars().count();
    if !(TEXT_MIN..=TEXT_MAX).contains(&n) {
        return Err(bad(format!("text: {TEXT_MIN} to {TEXT_MAX} characters")));
    }
    if t.chars().any(|c| c.is_control() && c != '\n') {
        return Err(bad("text: no control characters"));
    }
    Ok(t.to_string())
}

/// `app` or `os`: up to 40 of letters, digits, space and . _ + -
pub fn field_ok(s: &str, name: &str) -> W<String> {
    let t = s.trim();
    if t.len() > FIELD_MAX || !t.bytes().all(|c| c.is_ascii_alphanumeric() || b" ._+-".contains(&c)) {
        return Err(bad(format!(
            "{name}: up to {FIELD_MAX} of letters, digits, space and . _ + -"
        )));
    }
    Ok(t.to_string())
}

/// The Discord message: no mention can fire (`allowed_mentions` is empty and every `@` is broken),
/// and the content stays under Discord's bound. Nothing about the sender goes in.
pub fn message(text: &str, app: &str, os: &str) -> Value {
    let head = format!("Report from the wallet (app {}, system {}):\n", app, os);
    let content: String = format!("{head}{text}")
        .replace('@', "@\u{200b}")
        .chars()
        .take(CONTENT_MAX)
        .collect();
    json!({"content": content, "allowed_mentions": {"parse": []}})
}

fn post(url: &str, msg: &Value, lim: &super::limits::NetLimits) -> bool {
    let Some((host, path)) = parse_webhook(url) else {
        return false;
    };
    matches!(
        super::client::post_json_status("https", host, 443, path, msg, lim),
        Ok(200..=299)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_limits_hold_per_peer_and_for_the_pool_and_pass_with_the_hour() {
        let d = Desk::closed();
        let t0 = Instant::now();
        for p in 0..PER_POOL / PER_PEER {
            for _ in 0..PER_PEER {
                d.admit(&format!("peer{p}"), t0).unwrap();
            }
            assert_eq!(d.admit(&format!("peer{p}"), t0).unwrap_err().status, 429);
        }
        assert_eq!(d.admit("another", t0).unwrap_err().status, 429); // the pool is full
        d.admit("another", t0 + HOUR).unwrap(); // an hour later all is forgotten
    }

    #[test]
    fn the_message_holds_no_mention_and_stays_short() {
        let m = message(&"@everyone ".repeat(300), "1.0", "Linux");
        assert!(m["content"].as_str().unwrap().chars().count() <= CONTENT_MAX);
        assert!(!m["content"].as_str().unwrap().contains("@everyone"));
        assert_eq!(m["allowed_mentions"], json!({"parse": []}));
    }
}
