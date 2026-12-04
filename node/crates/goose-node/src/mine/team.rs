//! Where Kessler@Home team 79 (GOOSECOIN) stands among all teams, for `GET /pool/team` (a Rust node addition,
//! read-only). The pool reads the project's public statistics file `/stats/team.gz` itself, at most once an
//! hour and only when someone asks, keeps the answer and one sample a day (`team.json` in the pool's folder),
//! and serves that: wallets and web pages ask the pool and never contact the statistics site.
//!
//! Everything read from the file is taken as numbers only (no name or text of a team is kept or served), and
//! every size is bounded. Nothing here touches the chain, the pool's shares or its file `pool.sqlite3`.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};

pub const TEAM: u64 = 79;
pub const FILE: &str = "team.json";
/// A good read is kept this long; after a failed one the file is asked for again after `RETRY`.
pub const KEEP: u64 = 3600;
pub const RETRY: u64 = 600;
/// The most of the packed file read, and the most it may unpack to.
pub const MAX_PACKED: usize = 2 << 20;
pub const MAX_XML: usize = 16 << 20;
/// Daily samples kept, and how many of the newest the answer lists.
const DAYS_KEPT: usize = 800;
const DAYS_SHOWN: usize = 30;

// ---------------------------------------------------------------------------------- gzip (RFC 1952, 1951)

struct Bits<'a> {
    d: &'a [u8],
    pos: usize,
    bit: u32,
    n: u32,
}

impl Bits<'_> {
    /// The next `k` bits (0 to 16), lowest first.
    fn take(&mut self, k: u32) -> Option<u32> {
        while self.n < k {
            self.bit |= (*self.d.get(self.pos)? as u32) << self.n;
            self.pos += 1;
            self.n += 8;
        }
        let v = self.bit & ((1 << k) - 1);
        self.bit >>= k;
        self.n -= k;
        Some(v)
    }
}

/// A canonical Huffman code: how many codes of each length, and the symbols in code order.
struct Huff {
    count: [u16; 16],
    symbol: Vec<u16>,
}

fn huff(lengths: &[u8]) -> Option<Huff> {
    let mut count = [0u16; 16];
    for &l in lengths {
        count[l as usize & 15] += 1;
    }
    let mut left = 1i32;
    for c in &count[1..] {
        left = (left << 1) - *c as i32;
        if left < 0 {
            return None; // more codes than the lengths allow
        }
    }
    let mut at = [0u16; 16];
    for l in 1..15 {
        at[l + 1] = at[l] + count[l];
    }
    let mut symbol = vec![0u16; lengths.len()];
    for (s, &l) in lengths.iter().enumerate() {
        if l != 0 {
            symbol[at[l as usize & 15] as usize] = s as u16;
            at[l as usize & 15] += 1;
        }
    }
    Some(Huff { count, symbol })
}

fn symbol(b: &mut Bits, h: &Huff) -> Option<usize> {
    let (mut code, mut first, mut index) = (0i32, 0i32, 0i32);
    for len in 1..16 {
        code |= b.take(1)? as i32;
        let count = h.count[len] as i32;
        if code - count < first {
            return h.symbol.get((index + code - first) as usize).map(|s| *s as usize);
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    None
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
];
const LEN_MORE: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
    8193, 12289, 16385, 24577,
];
const DIST_MORE: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13,
];
const ORDER: [usize; 19] = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

/// The two codes a block of type 2 carries in front of its data.
fn sent_codes(b: &mut Bits) -> Option<(Huff, Huff)> {
    let (nlen, ndist, ncode) = (
        b.take(5)? as usize + 257,
        b.take(5)? as usize + 1,
        b.take(4)? as usize + 4,
    );
    if nlen > 286 || ndist > 30 {
        return None;
    }
    let mut cl = [0u8; 19];
    for &o in &ORDER[..ncode] {
        cl[o] = b.take(3)? as u8;
    }
    let h = huff(&cl)?;
    let mut lens = vec![0u8; nlen + ndist];
    let mut i = 0;
    while i < lens.len() {
        let (v, rep) = match symbol(b, &h)? {
            s @ 0..=15 => (s as u8, 1),
            16 => (*lens.get(i.checked_sub(1)?)?, 3 + b.take(2)? as usize),
            17 => (0, 3 + b.take(3)? as usize),
            _ => (0, 11 + b.take(7)? as usize),
        };
        lens.get_mut(i..i + rep)?.fill(v);
        i += rep;
    }
    if lens[256] == 0 {
        return None; // no way to end the block
    }
    Some((huff(&lens[..nlen])?, huff(&lens[nlen..])?))
}

/// Unpacks a deflate stream to at most `max` bytes. Returns the bytes and how much of `d` the stream took.
fn inflate(d: &[u8], max: usize) -> Option<(Vec<u8>, usize)> {
    let mut b = Bits {
        d,
        pos: 0,
        bit: 0,
        n: 0,
    };
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = b.take(1)?;
        let kind = b.take(2)?;
        if kind == 0 {
            // as it is: the bits left of this byte are dropped (fewer than 8 are ever held), then length and its complement
            (b.bit, b.n) = (0, 0);
            let h = d.get(b.pos..b.pos + 4)?;
            let len = u16::from_le_bytes([h[0], h[1]]);
            if len != !u16::from_le_bytes([h[2], h[3]]) || out.len() + len as usize > max {
                return None;
            }
            out.extend_from_slice(d.get(b.pos + 4..b.pos + 4 + len as usize)?);
            b.pos += 4 + len as usize;
        } else {
            let (lit, dist) = match kind {
                1 => {
                    let mut l = [8u8; 288];
                    l[144..256].fill(9);
                    l[256..280].fill(7);
                    (huff(&l)?, huff(&[5u8; 30])?)
                }
                2 => sent_codes(&mut b)?,
                _ => return None,
            };
            loop {
                let s = symbol(&mut b, &lit)?;
                if s < 256 {
                    if out.len() >= max {
                        return None;
                    }
                    out.push(s as u8);
                } else if s == 256 {
                    break;
                } else {
                    let s = s - 257;
                    let len = *LEN_BASE.get(s)? as usize + b.take(LEN_MORE[s] as u32)? as usize;
                    let ds = symbol(&mut b, &dist)?;
                    let back = *DIST_BASE.get(ds)? as usize + b.take(DIST_MORE[ds] as u32)? as usize;
                    if back > out.len() || out.len() + len > max {
                        return None;
                    }
                    for _ in 0..len {
                        out.push(out[out.len() - back]);
                    }
                }
            }
        }
        if last == 1 {
            return Some((out, b.pos));
        }
    }
}

pub fn crc32(d: &[u8]) -> u32 {
    let mut c = !0u32;
    for &x in d {
        c ^= x as u32;
        for _ in 0..8 {
            c = (c >> 1) ^ (0xEDB8_8320 & 0u32.wrapping_sub(c & 1));
        }
    }
    !c
}

/// Unpacks a gzip file (its first member) to at most `max` bytes; None for anything that is not one, is cut
/// short, is larger, or whose length or checksum does not match.
pub fn gunzip(d: &[u8], max: usize) -> Option<Vec<u8>> {
    if d.len() < 18 || d[..3] != [0x1f, 0x8b, 8] {
        return None;
    }
    let (flags, mut p) = (d[3], 10usize);
    if flags & 4 != 0 {
        p += 2 + u16::from_le_bytes([*d.get(p)?, *d.get(p + 1)?]) as usize; // an extra field
    }
    for text in [8, 16] {
        if flags & text != 0 {
            p += d.get(p..)?.iter().position(|c| *c == 0)? + 1; // the file's name, a comment
        }
    }
    if flags & 2 != 0 {
        p += 2;
    }
    let (out, used) = inflate(d.get(p..)?, max)?;
    let end = d.get(p + used..p + used + 8)?;
    let word = |i: usize| u32::from_le_bytes([end[i], end[i + 1], end[i + 2], end[i + 3]]);
    (word(4) == out.len() as u32 && word(0) == crc32(&out)).then_some(out)
}

// ---------------------------------------------------------------------------------- the team file

/// Where one team stands. Credit is whole credit (the file's fractions are dropped).
#[derive(Clone, Debug, PartialEq)]
pub struct Standing {
    pub rank: u64,        // by total credit: 1 is the most
    pub rank_recent: u64, // by recent average credit
    pub teams: u64,
    pub credit: u64,
    pub recent_credit: u64,
    pub members: Option<u64>,
    pub gap_ahead: Option<u64>, // credit the team one place up has more; None in first place
}

fn field<'a>(s: &'a str, name: &str) -> Option<&'a str> {
    let i = s.find(&format!("<{name}>"))? + name.len() + 2;
    Some(s[i..i + s[i..].find(&format!("</{name}>"))?].trim())
}

/// Reads BOINC's team export (`<team>` entries with `id`, `total_credit`, `expavg_credit`, `nusers`).
/// An entry without an id or a credit that reads as a number is skipped. None when `team` is not in it.
pub fn standing(xml: &[u8], team: u64) -> Option<Standing> {
    let text = String::from_utf8_lossy(xml);
    let credit = |part: &str, name: &str| {
        field(part, name)?
            .parse::<f64>()
            .ok()
            .filter(|c| c.is_finite() && *c >= 0.0)
    };
    let (mut all, mut ours) = (Vec::new(), None);
    for part in text.split("<team>").skip(1) {
        let part = part.split("</team>").next().unwrap_or("");
        let (Some(id), Some(total)) = (
            field(part, "id").and_then(|i| i.parse::<u64>().ok()),
            credit(part, "total_credit"),
        ) else {
            continue;
        };
        let recent = credit(part, "expavg_credit").unwrap_or(0.0);
        if id == team {
            ours = Some((total, recent, field(part, "nusers").and_then(|n| n.parse::<u64>().ok())));
        }
        all.push((total, recent));
    }
    let (total, recent, members) = ours?;
    let ahead = all.iter().map(|t| t.0).filter(|t| *t > total);
    Some(Standing {
        rank: 1 + ahead.clone().count() as u64,
        rank_recent: 1 + all.iter().filter(|t| t.1 > recent).count() as u64,
        teams: all.len() as u64,
        credit: total as u64,
        recent_credit: recent as u64,
        members,
        gap_ahead: ahead.min_by(f64::total_cmp).map(|t| (t - total).ceil() as u64),
    })
}

// ---------------------------------------------------------------------------------- what the pool keeps

/// Where the file is read from: (scheme, host, port).
pub type Source = (String, String, u16);

#[derive(Default)]
struct Inner {
    source: Option<Source>,
    file: Option<PathBuf>,
    days: Vec<Value>, // one sample a UTC day, oldest first: {day, time, rank, ...}
    tried: Option<u64>,
    good: bool, // the last read worked
    busy: bool,
}

/// The pool's knowledge of the team. Off (always "not ready", nothing fetched) until `watch` is called.
#[derive(Default)]
pub struct TeamStats {
    inner: Mutex<Inner>,
}

impl TeamStats {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Turns the reading on: the statistics site, and the pool's folder where the daily samples are kept.
    pub fn watch(&self, source: Source, dir: &Path) {
        let file = dir.join(FILE);
        let days = std::fs::read(&file)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .and_then(|v| v.get("days").and_then(Value::as_array).cloned())
            .unwrap_or_default();
        let mut g = self.lock();
        (g.source, g.file, g.days) = (Some(source), Some(file), days);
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

    /// The end of a read: a standing becomes today's sample (the day's last one stays) and is written down.
    pub fn done(&self, now: u64, got: Option<Standing>) {
        let mut g = self.lock();
        (g.busy, g.good) = (false, got.is_some());
        let Some(s) = got else { return };
        let day = now / 86_400;
        g.days.retain(|d| d["day"].as_u64().is_some_and(|x| x < day));
        g.days.push(
            json!({"day": day, "time": now, "rank": s.rank, "rank_recent": s.rank_recent, "teams": s.teams,
            "credit": s.credit, "recent_credit": s.recent_credit, "members": s.members, "gap_ahead": s.gap_ahead}),
        );
        let extra = g.days.len().saturating_sub(DAYS_KEPT);
        g.days.drain(1..1 + extra); // the first sample stays: it is where the team started
        if let Some(f) = &g.file {
            let tmp = f.with_extension("tmp");
            let text = json!({"team": TEAM, "days": g.days}).to_string();
            if std::fs::write(&tmp, text)
                .and_then(|_| std::fs::rename(&tmp, f))
                .is_err()
            {
                crate::net::guard::log::warn("the pool could not write its team samples");
            }
        }
    }

    /// The answer of `GET /pool/team`.
    pub fn answer(&self, now: u64) -> Value {
        let g = self.lock();
        let Some(last) = g.days.last() else {
            return json!({"ok": true, "team": TEAM, "ready": false, "time": now});
        };
        let brief = |d: &Value| json!({"day": d["day"], "rank": d["rank"], "teams": d["teams"], "credit": d["credit"]});
        let mut v = last.clone();
        let updated = v["time"].take();
        v["updated"] = updated;
        v["time"] = json!(now);
        v["ok"] = json!(true);
        v["team"] = json!(TEAM);
        v["ready"] = json!(true);
        v["first"] = brief(&g.days[0]);
        v["history"] = g.days[g.days.len().saturating_sub(DAYS_SHOWN)..]
            .iter()
            .map(brief)
            .collect();
        v
    }
}

/// One read of the statistics file: fetch, unpack, find the team. None for any failure (logged in words).
pub fn read(source: &Source, lim: &crate::net::limits::NetLimits) -> Option<Standing> {
    let (scheme, host, port) = source;
    let got = crate::net::client::fetch_bytes(scheme, host, *port, "/stats/team.gz", MAX_PACKED, lim);
    let s = match got {
        Ok((200, body, _)) => gunzip(&body, MAX_XML).and_then(|xml| standing(&xml, TEAM)),
        _ => None,
    };
    if s.is_none() {
        crate::net::guard::log::warn("the team statistics could not be read; the pool keeps what it has");
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    const XML: &str = include_str!("../../tests/data/team.xml");

    #[test]
    fn gzip_files_of_every_block_kind_unpack_and_damaged_ones_do_not() {
        for (name, hex) in [
            ("sent codes", include_str!("../../tests/data/team.dynamic.hex")),
            ("fixed codes", include_str!("../../tests/data/team.fixed.hex")),
            ("as it is", include_str!("../../tests/data/team.stored.hex")),
        ] {
            let gz = unhex(hex.trim());
            assert_eq!(gunzip(&gz, MAX_XML).as_deref(), Some(XML.as_bytes()), "{name}");
            assert_eq!(gunzip(&gz, XML.len() - 1), None, "{name}: larger than allowed");
            assert_eq!(gunzip(&gz[..gz.len() - 9], MAX_XML), None, "{name}: cut short");
            let mut bad = gz.clone();
            let at = bad.len() - 6;
            bad[at] ^= 1;
            assert_eq!(gunzip(&bad, MAX_XML), None, "{name}: wrong checksum");
            // no input panics or runs away, whatever byte is damaged
            for i in 0..gz.len() {
                let mut bad = gz.clone();
                bad[i] ^= 0x55;
                let _ = gunzip(&bad, 1 << 16);
            }
        }
        assert_eq!(gunzip(b"<html>not a gzip file at all</html>", MAX_XML), None);
    }

    #[test]
    fn the_team_stands_where_its_credit_puts_it() {
        let s = standing(XML.as_bytes(), TEAM).unwrap();
        assert_eq!(
            s,
            Standing {
                rank: 2,
                rank_recent: 1,
                teams: 4,
                credit: 11_572_720,
                recent_credit: 905_425,
                members: Some(24),
                gap_ahead: Some(427_281)
            }
        );
        // first place has nobody ahead; a team that is not in the file has no standing; an entry that does not read is skipped
        assert_eq!(
            standing(XML.as_bytes(), 3).map(|s| (s.rank, s.gap_ahead)),
            Some((1, None))
        );
        assert_eq!(standing(XML.as_bytes(), 80), None);
        assert_eq!(
            standing(
                b"<teams><team><id>79</id><total_credit>nan</total_credit></team></teams>",
                TEAM
            ),
            None
        );
    }

    #[test]
    fn one_sample_a_day_is_kept_and_read_back() {
        let dir = std::env::temp_dir().join(format!("goose-team-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(dir.join(FILE));
        let src: Source = ("http".into(), "127.0.0.1".into(), 9);
        let t = TeamStats::default();
        assert_eq!(t.due(1000), None, "off until watched");
        assert_eq!(t.answer(1000)["ready"], json!(false));
        t.watch(src.clone(), &dir);
        let s = |rank| Standing {
            rank,
            rank_recent: 1,
            teams: 80,
            credit: 100 * (90 - rank),
            recent_credit: 5,
            members: None,
            gap_ahead: Some(7),
        };
        let day = 86_400;
        assert!(t.due(day).is_some() && t.due(day + 1).is_none(), "one read at a time");
        t.done(day + 2, None);
        assert!(
            t.due(day + RETRY - 1).is_none() && t.due(day + RETRY).is_some(),
            "a failed read is tried again later"
        );
        t.done(day + RETRY + 5, Some(s(31)));
        assert!(t.due(day + RETRY + KEEP - 1).is_none() && t.due(day + RETRY + KEEP).is_some());
        t.done(day + RETRY + KEEP, Some(s(30))); // the same day: its sample is replaced
        assert!(t.due(3 * day).is_some());
        t.done(3 * day, Some(s(9)));
        let again = TeamStats::default();
        again.watch(src, &dir);
        for t in [&t, &again] {
            let v = t.answer(3 * day + 60);
            assert_eq!(
                (
                    v["ready"].clone(),
                    v["rank"].clone(),
                    v["teams"].clone(),
                    v["updated"].clone()
                ),
                (json!(true), json!(9), json!(80), json!(3 * day))
            );
            assert_eq!(v["first"], json!({"day": 1, "rank": 30, "teams": 80, "credit": 6000}));
            assert_eq!(v["history"].as_array().unwrap().len(), 2, "{v}");
            assert_eq!(
                (v["time"].clone(), v["members"].clone(), v["gap_ahead"].clone()),
                (json!(3 * day + 60), Value::Null, json!(7))
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
