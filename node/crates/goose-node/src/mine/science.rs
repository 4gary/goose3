//! How fast each worker of Kessler@Home team 79 (GOOSECOIN) is doing science, for `GET /pool/science` (a Rust
//! node addition, read-only). The pool reads the project's public statistics files `/stats/user.gz` and
//! `/stats/host.gz` itself, at most once an hour and only when someone asks, keeps the last good answer in
//! memory and serves that: wallets never contact the statistics site.
//!
//! Hosts are the workers. A host belongs to the team when its user does. Only numbers (and the name of a
//! graphics card model, cleaned) are taken: no user name, cpid or host name is read into the answer. Every size
//! is bounded. Nothing here touches the chain or the pool's shares.

use std::sync::Mutex;

use serde_json::{json, Value};

use super::team::gunzip;
pub use super::team::{Source, KEEP, MAX_XML, RETRY, TEAM};

/// The host file is bigger than the others: about 1 MB packed for four thousand hosts.
pub const MAX_PACKED: usize = 4 << 20;
/// The most workers an answer lists, and the longest card name kept.
const SHOWN: usize = 100;
const GPU_LEN: usize = 48;
/// The most of one host's `misc` text looked at.
const MISC_MAX: usize = 64 << 10;
/// BOINC's recent average credit halves every 7 days; it is credit per day.
const HALF_LIFE: f64 = 7.0 * 86_400.0;

#[derive(Clone, Debug, PartialEq)]
pub struct Worker {
    pub id: u64,
    pub user: u64,
    pub gpu: Option<String>,
    pub credit: u64,
    pub credit_hour: f64,
    pub last_seen: Option<u64>,
}

fn field<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let i = s.find(&format!("<{name}>"))? + name.len() + 2;
    Some(s[i..i + s[i..].find(&format!("</{name}>"))?].trim())
}

fn num(s: &str, name: &str) -> Option<f64> {
    field(s, name)?
        .parse::<f64>()
        .ok()
        .filter(|c| c.is_finite() && *c >= 0.0)
}

fn whole(s: &str, name: &str) -> Option<u64> {
    field(s, name)?.parse::<u64>().ok()
}

/// Credit an hour from BOINC's recent average (credit a day, stamped at `at`), decayed to `now`.
/// A stamp in the future is not decayed; the answer is never negative.
pub fn per_hour(expavg: f64, at: f64, now: u64) -> f64 {
    let age = (now as f64 - at).max(0.0);
    let v = expavg * 0.5f64.powf(age / HALF_LIFE) / 24.0;
    if v.is_finite() && v > 0.0 {
        v
    } else {
        0.0
    }
}

/// The first card's model name from a host's `misc` JSON: at most 48 characters of `A-Za-z0-9 ._()+-/`,
/// else None.
fn gpu(host: &str) -> Option<String> {
    let misc = field(host, "misc")?;
    let misc = misc.strip_prefix("<![CDATA[").unwrap_or(misc);
    let misc = misc.strip_suffix("]]>").unwrap_or(misc);
    if misc.len() > MISC_MAX {
        return None;
    }
    let v: Value = serde_json::from_str(misc).ok()?;
    let m: String = v
        .get("gpus")?
        .get(0)?
        .get("model")?
        .as_str()?
        .chars()
        .take(GPU_LEN)
        .collect();
    let m = m.trim();
    let ok = |c: char| c.is_ascii_alphanumeric() || " ._()+-/".contains(c);
    (!m.is_empty() && m.chars().all(ok)).then(|| m.to_string())
}

/// The ids of the users on `team` in BOINC's user export; None when the file holds no user at all.
fn team_users(xml: &[u8], team: u64) -> Option<std::collections::HashSet<u64>> {
    let text = String::from_utf8_lossy(xml);
    let (mut seen, mut ours) = (false, std::collections::HashSet::new());
    for part in text.split("<user>").skip(1) {
        let part = part.split("</user>").next().unwrap_or("");
        let Some(id) = whole(part, "id") else { continue };
        seen = true;
        if whole(part, "teamid") == Some(team) {
            ours.insert(id);
        }
    }
    seen.then_some(ours)
}

/// All the team's workers (hosts whose user is on the team), fastest first, and the file's read at `now`.
/// None when either file holds no entry that reads (damaged or not the export).
pub fn workers(user_xml: &[u8], host_xml: &[u8], team: u64, now: u64) -> Option<Vec<Worker>> {
    let users = team_users(user_xml, team)?;
    let text = String::from_utf8_lossy(host_xml);
    let (mut seen, mut out) = (false, Vec::new());
    for part in text.split("<host>").skip(1) {
        let part = part.split("</host>").next().unwrap_or("");
        let (Some(id), Some(user)) = (whole(part, "id"), whole(part, "userid")) else {
            continue;
        };
        seen = true;
        if !users.contains(&user) {
            continue;
        }
        let at = num(part, "expavg_time").unwrap_or(0.0);
        out.push(Worker {
            id,
            user,
            gpu: gpu(part),
            credit: num(part, "total_credit").unwrap_or(0.0) as u64,
            credit_hour: per_hour(num(part, "expavg_credit").unwrap_or(0.0), at, now),
            last_seen: whole(part, "rpc_time"),
        });
    }
    if !seen {
        return None;
    }
    out.sort_by(|a, b| b.credit_hour.total_cmp(&a.credit_hour).then(a.id.cmp(&b.id)));
    Some(out)
}

/// The listed part of the answer: at most 100 workers and how many there are.
fn shown(all: &[Worker]) -> (Vec<Value>, usize) {
    let list = all
        .iter()
        .take(SHOWN)
        .map(|w| {
            json!({"id": w.id, "user": w.user, "gpu": w.gpu, "credit": w.credit,
                "credit_hour": (w.credit_hour * 10.0).round() / 10.0, "last_seen": w.last_seen})
        })
        .collect();
    (list, all.len())
}

#[derive(Default)]
struct Inner {
    source: Option<Source>,
    tried: Option<u64>,
    good: bool,
    busy: bool,
    last: Option<(u64, Vec<Value>, usize)>, // time of the read, the listed workers, all of them
}

/// The pool's knowledge of the team's workers. Off (always "not ready", nothing fetched) until `watch`.
#[derive(Default)]
pub struct ScienceStats {
    inner: Mutex<Inner>,
}

impl ScienceStats {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Turns the reading on: the statistics site.
    pub fn watch(&self, source: Source) {
        self.lock().source = Some(source);
    }

    /// The source to read now, when a read is due and none runs; the caller reads it and calls `done`.
    pub fn due(&self, now: u64) -> Option<Source> {
        let mut g = self.lock();
        let wait = if g.good { KEEP } else { RETRY };
        if g.busy || g.tried.is_some_and(|t| now >= t && now - t < wait) {
            return None;
        }
        let s = g.source.clone()?;
        (g.busy, g.tried) = (true, Some(now));
        Some(s)
    }

    /// The end of a read: a good one replaces the answer, a failed one keeps the last.
    pub fn done(&self, now: u64, got: Option<Vec<Worker>>) {
        let mut g = self.lock();
        (g.busy, g.good) = (false, got.is_some());
        if let Some(all) = got {
            let (list, n) = shown(&all);
            g.last = Some((now, list, n));
        }
    }

    /// The answer of `GET /pool/science`.
    pub fn answer(&self) -> Value {
        match &self.lock().last {
            None => json!({"ok": true, "team": TEAM, "ready": false}),
            Some((t, list, n)) => {
                json!({"ok": true, "team": TEAM, "ready": true, "updated": t, "workers": list, "count": n})
            }
        }
    }
}

/// One read of the two statistics files. None for any failure (logged in words).
pub fn read(source: &Source, now: u64, lim: &crate::net::limits::NetLimits) -> Option<Vec<Worker>> {
    let (scheme, host, port) = source;
    let get = |path: &str, max: usize| match crate::net::client::fetch_bytes(scheme, host, *port, path, max, lim) {
        Ok((200, body, _)) => gunzip(&body, MAX_XML),
        _ => None,
    };
    let got = get("/stats/user.gz", super::team::MAX_PACKED)
        .and_then(|u| get("/stats/host.gz", MAX_PACKED).and_then(|h| workers(&u, &h, TEAM, now)));
    if got.is_none() {
        crate::net::guard::log::warn("the science statistics could not be read; the pool keeps what it has");
    }
    got
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 2_000_000_000;

    fn users() -> Vec<u8> {
        b"<users>\n<user><id>1</id><name>a &amp; b</name><teamid>79</teamid></user>\n\
<user><id>2</id><teamid>5</teamid></user>\n<user><id>3</id></user>\n<user><id>4</id><teamid>79</teamid></user>\n\
<user><name>no id</name><teamid>79</teamid></user>\n</users>"
            .to_vec()
    }

    fn host(id: u64, user: u64, total: &str, avg: &str, at: u64, extra: &str) -> String {
        format!(
            "<host><id>{id}</id><userid>{user}</userid><total_credit>{total}</total_credit>\
<expavg_credit>{avg}</expavg_credit><expavg_time>{at}</expavg_time>{extra}</host>\n"
        )
    }

    fn misc(model: &str) -> String {
        format!("<misc><![CDATA[{{\"gpus\":[{{\"model\":\"{model}\"}},{{\"model\":\"second\"}}]}}]]></misc><rpc_time>1999999000</rpc_time>")
    }

    #[test]
    fn hosts_join_their_user_and_other_teams_are_left_out() {
        let h = format!(
            "<hosts>{}{}{}{}{}</hosts>",
            host(10, 1, "1234.6", "240", NOW, &misc("GeForce RTX 2080 Ti")),
            host(11, 2, "5", "999", NOW, ""),
            host(12, 3, "5", "999", NOW, ""),
            host(13, 4, "7", "48", NOW, ""),
            host(14, 9, "5", "999", NOW, "")
        );
        let w = workers(&users(), h.as_bytes(), TEAM, NOW).unwrap();
        let ids: Vec<_> = w.iter().map(|w| (w.id, w.user)).collect();
        assert_eq!(ids, [(10, 1), (13, 4)]);
        assert_eq!((w[0].credit, w[0].credit_hour), (1234, 10.0));
        assert_eq!(w[0].gpu.as_deref(), Some("GeForce RTX 2080 Ti"));
        assert_eq!(w[0].last_seen, Some(1_999_999_000));
        // missing rpc_time and missing misc are null
        assert_eq!((w[1].last_seen, w[1].gpu.clone(), w[1].credit_hour), (None, None, 2.0));
    }

    #[test]
    fn the_recent_average_decays_by_a_half_every_seven_days() {
        assert_eq!(per_hour(240.0, NOW as f64, NOW), 10.0);
        let week = 7 * 86_400;
        assert!((per_hour(240.0, (NOW - week) as f64, NOW) - 5.0).abs() < 1e-9);
        assert!((per_hour(240.0, (NOW - 2 * week) as f64, NOW) - 2.5).abs() < 1e-9);
        assert_eq!(
            per_hour(240.0, (NOW + 5000) as f64, NOW),
            10.0,
            "a future stamp is not decayed"
        );
        assert_eq!(per_hour(-5.0, NOW as f64, NOW), 0.0);
        assert_eq!(per_hour(f64::NAN, NOW as f64, NOW), 0.0);
        let h = host(1, 1, "1", "240", NOW - 7 * 86_400, "");
        let w = workers(&users(), format!("<hosts>{h}</hosts>").as_bytes(), TEAM, NOW).unwrap();
        assert_eq!(w[0].credit_hour, 5.0);
    }

    #[test]
    fn workers_are_sorted_fastest_first_and_the_answer_lists_100() {
        let mut h = String::from("<hosts>");
        for i in 0..150u64 {
            h += &host(i + 1, 1, "10", &format!("{}", (i % 50) * 24 + 24), NOW, "");
        }
        h += "</hosts>";
        let w = workers(&users(), h.as_bytes(), TEAM, NOW).unwrap();
        assert!(w.windows(2).all(|p| p[0].credit_hour >= p[1].credit_hour));
        assert_eq!((w.len(), w[0].credit_hour), (150, 50.0));
        let s = ScienceStats::default();
        assert_eq!(s.answer(), json!({"ok": true, "team": 79, "ready": false}));
        assert_eq!(s.due(5), None, "off until watched");
        s.watch(("http".into(), "127.0.0.1".into(), 9));
        assert!(s.due(100).is_some() && s.due(101).is_none(), "one read at a time");
        s.done(102, None);
        assert_eq!(s.answer()["ready"], json!(false));
        assert!(s.due(100 + RETRY - 1).is_none() && s.due(100 + RETRY).is_some());
        s.done(1000, Some(w));
        let a = s.answer();
        assert_eq!(
            (a["ready"].clone(), a["updated"].clone(), a["count"].clone()),
            (json!(true), json!(1000), json!(150))
        );
        assert_eq!(a["workers"].as_array().unwrap().len(), 100);
        assert_eq!(a["workers"][0]["credit_hour"], json!(50.0));
        // a failed read keeps what the pool has
        assert!(s.due(1000 + KEEP).is_some());
        s.done(5000, None);
        assert_eq!(s.answer()["count"], json!(150));
    }

    #[test]
    fn card_names_are_cleaned() {
        let g = |m: &str| {
            gpu(&format!(
                "<misc><![CDATA[{{\"gpus\":[{{\"model\":\"{m}\"}}]}}]]></misc>"
            ))
        };
        assert_eq!(
            g("AMD Radeon RX 6800 (XT) 16/8").as_deref(),
            Some("AMD Radeon RX 6800 (XT) 16/8")
        );
        assert_eq!(g("Bad <b>name</b>"), None);
        assert_eq!(g("tab\\there"), None);
        assert_eq!(g(""), None);
        assert_eq!(g(&"x".repeat(80)).map(|s| s.len()), Some(48));
        assert_eq!(gpu("<misc><![CDATA[{\"gpus\":[]}]]></misc>"), None);
        assert_eq!(gpu("<misc><![CDATA[not json]]></misc>"), None);
        assert_eq!(gpu("<misc><![CDATA[{\"gpus\":[{\"model\":5}]}]]></misc>"), None);
        assert_eq!(gpu("<id>1</id>"), None);
    }

    #[test]
    fn damaged_input_gives_none() {
        let h = format!("<hosts>{}</hosts>", host(1, 1, "1", "1", NOW, ""));
        assert!(workers(&users(), h.as_bytes(), TEAM, NOW).is_some());
        assert_eq!(workers(b"", h.as_bytes(), TEAM, NOW), None);
        assert_eq!(workers(b"<html>no</html>", h.as_bytes(), TEAM, NOW), None);
        assert_eq!(workers(&users(), b"", TEAM, NOW), None);
        assert_eq!(
            workers(&users(), b"<hosts><host><id>x</id></host></hosts>", TEAM, NOW),
            None
        );
        assert_eq!(workers(&users(), &[0xff, 0xfe, b'<', b'h'], TEAM, NOW), None);
        // an entry that does not read is skipped; a team nobody is on is an empty list, not a failure
        let part = format!("<hosts><host><id>5</id></host>{}", host(2, 1, "1", "x", NOW, ""));
        assert_eq!(workers(&users(), part.as_bytes(), TEAM, NOW).unwrap().len(), 1);
        assert_eq!(workers(&users(), h.as_bytes(), 1234, NOW), Some(vec![]));
    }
}
