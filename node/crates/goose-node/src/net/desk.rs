//! The pool's report desk (`POST /pool/report`, issue #107): a person's bug report goes on to the
//! maintainer's Discord channel through a webhook. The sender's peer key stays in memory for up to
//! an hour for the rate limit only; it is never written or sent on: the message holds the text, the
//! app version and the system, nothing else. The webhook link is a
//! secret: it is read once from `GOOSE_REPORT_WEBHOOK`, is never printed or logged, and a link that
//! is not a Discord webhook closes the desk.

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use super::guard::log;
use super::wire::{bad, Refused, W};

pub const TEXT_MIN: usize = 5;
pub const TEXT_MAX: usize = 1000;
pub const FIELD_MAX: usize = 40;
/// reports one peer may send, and all peers together, in one hour
pub const PER_PEER: usize = 3;
pub const PER_POOL: usize = 60;
const HOUR: Duration = Duration::from_secs(3600);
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
        let url = std::env::var("GOOSE_REPORT_WEBHOOK").ok().map(|u| u.trim().to_string());
        let d = Desk::new(url, Arc::new(move |url, msg| post(url, msg, &lim)));
        if d.is_open() {
            log::info("report desk open");
        } else {
            log::info("report desk closed (link is not a Discord webhook)");
        }
        d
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
        if c.all.len() >= PER_POOL || mine >= PER_PEER {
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
            if !send(&url, &msg) {
                log::warn("report desk: Discord did not take a report");
            }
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
    if t.chars()
        .any(|c| (c.is_control() && c != '\n' && c != '\t') || invisible(c))
    {
        return Err(bad("text: no control characters"));
    }
    Ok(t.to_string())
}

/// Format and separator characters that stay refused: bidi overrides and isolates, U+200B, U+2028/9 and
/// the like. Joiners and direction marks (U+200C-200F) and the soft hyphen are ordinary text.
fn invisible(c: char) -> bool {
    matches!(c,
        '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{180e}'
        | '\u{200b}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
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
    let head = format!("Report from the wallet (app {app}, system {os}):\n```\n");
    // the text sits in a code block, so no markdown or link acts; its own fences are turned into quotes
    let room = CONTENT_MAX - head.chars().count() - 4;
    let body: String = text
        .replace("```", "\x27\x27\x27")
        .replace('@', "@\u{200b}")
        .chars()
        .take(room)
        .collect();
    json!({"content": format!("{head}{body}\n```"), "allowed_mentions": {"parse": []}, "flags": 4})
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
        assert_eq!(m["flags"], 4);
        let m = message("a ```bad``` fence", "1", "x");
        assert_eq!(m["content"].as_str().unwrap().matches("```").count(), 2);
    }

    #[test]
    fn invisible_characters_are_refused() {
        for t in ["abc\u{202e}def", "abc\u{200b}def", "abc\u{2028}def", "abc\u{feff}def"] {
            assert!(text_ok(t).is_err(), "{t:?}");
        }
        for t in [
            "a\u{202a}bcde",
            "a\u{2066}bcde",
            "a\u{2069}bcde",
            "a\u{2029}bcde",
            "a\u{0}bcde",
            "a\u{1b}bcde",
        ] {
            assert!(text_ok(t).is_err(), "{t:?}");
        }
        for t in [
            "plain text\nline two",
            "at main\n\tat run",
            "a\u{200c}b\u{200d}c\u{200e}d\u{200f}e",
            "soft\u{ad}hyphen",
        ] {
            assert!(text_ok(t).is_ok(), "{t:?}");
        }
    }
}
