//! goose-update: how the wallet decides to update itself (g's release key hardening, card 08:46 UTC
//! 12-02). Three rules:
//!
//! 1. **Every release is in a public release log** ([`Log`]): one line per entry, each signed by the
//!    release key and chained to the line before it by its SHA-256. The wallet remembers how much of
//!    the log it has seen ([`Seen`]) and refuses to update at all if the log ever stops extending
//!    what it saw (a line changed, removed or reordered): a rewritten log is the alarm.
//! 2. **An automatic install waits one day** ([`DELAY_SECONDS`]) from the moment this wallet first
//!    saw the release in the log, by its own clock, so nobody can backdate it. The person can click
//!    "Update now" to skip the wait; every check below still applies. A release withdrawn in the log
//!    during the wait is never installed.
//! 3. **What is installed is exactly what was signed**: the release's `manifest.json` must hash to the
//!    log entry's `manifest_sha256` and carry the release key's signature, its download address must be
//!    the project's own release page, and the downloaded program must match the manifest's size and
//!    SHA-256 ([`check_manifest`], [`check_package`]). Never an older version.
//!
//! The crate has no network or clock of its own, and touches files only to put them in place ([`install`],
//! [`save`]): the app brings the rest, so all of it runs in tests. Format and reasons: node/docs/RELEASES.md.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use ring::signature::{UnparsedPublicKey, ED25519};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

/// Every log line's signature covers these bytes first, then the entry's JSON. The same key also signs
/// `manifest.json` and `SHA256SUMS.txt` (JSON and text that never start like this), so a signature on
/// one can never pass as the other.
pub const DOMAIN: &[u8] = b"goosecoin release log v1\n";
/// How long an automatic install waits after this wallet first saw a release in the log.
pub const DELAY_SECONDS: u64 = 86_400;
/// After the release key moves (a `key` line), releases signed by the new key wait this long from when
/// this wallet first saw the move, even with "Update now": a week for people to notice a move nobody
/// announced.
pub const KEY_DELAY_SECONDS: u64 = 7 * 86_400;
/// Bounds on what the wallet reads.
pub const MAX_LOG_BYTES: usize = 4 << 20;
pub const MAX_LINE_BYTES: usize = 2048;
pub const MAX_MANIFEST_BYTES: usize = 64 << 10;
pub const MAX_PACKAGE_BYTES: u64 = 64 << 20;

/// The project's own settings. A fork changes these (and nothing else) to its own.
pub mod official {
    /// The release key the first log line must be signed by (docs/VERIFY.md on main). A `key` entry in
    /// the log moves to a new key (the hardware key).
    pub const ROOT_KEY_HEX: &str = "94568413ce1bc71a8b8aea1915bbc121fc2cb896ce01145a915b13cbf2a6b7ec";
    /// The recovery key: the only key that may sign a `key` line, kept offline and used for nothing else,
    /// so a stolen release key cannot move the log to its thief's key. Empty until g makes one
    /// (node/docs/RELEASE-KEY.md); until then the release key in force signs its own move.
    pub const RECOVERY_KEY_HEX: &str = "";
    /// The log's name, inside every entry, so an entry of another log signed by the same key never fits.
    pub const LOG_NAME: &str = "goosecoin-wallet";
    /// Where the log is read: the `release-log` branch, written only by the release-log workflow.
    pub const LOG_URL: &str = "https://raw.githubusercontent.com/4gary/goosecoin/release-log/goosecoin-wallet.log";
    /// Every download must come from the project's release page: `<this><tag>/<file>`.
    pub const RELEASES_URL: &str = "https://github.com/4gary/goosecoin/releases/download/";
    /// The release's manifest file name. Not `manifest.json`: goosecoin-2's wallets read that one from the
    /// latest release, and must never be handed this wallet's.
    pub const MANIFEST: &str = "goosecoin-wallet-manifest.json";

    /// The release log as it stood when this version was made: `<lines> <SHA-256 of the last line>`, as
    /// `release_log.py verify` prints them. Empty: none (no release yet). Each release's version PR sets it
    /// (node/docs/RELEASES.md): a key move in those lines is already trusted by this build, so a fresh install
    /// does not wait a week for an old move, and a log shorter than this, or with other lines, is refused.
    pub const CHECKPOINT: &str = "";

    pub fn recovery_key() -> Option<super::Hash> {
        super::unhex(RECOVERY_KEY_HEX)
    }

    pub fn checkpoint() -> Option<super::Checkpoint> {
        super::Checkpoint::parse(CHECKPOINT)
    }
}

/// The log as a build knew it ([`official::CHECKPOINT`]): its first `len` lines, the last hashing to `head`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub len: u64,
    pub head: Hash,
}

impl Checkpoint {
    /// `<lines> <head hex>`, lines at least 1. Anything else is None.
    pub fn parse(s: &str) -> Option<Checkpoint> {
        let (n, h) = s.split_once(' ')?;
        if n.is_empty() || n.len() > 9 || !n.bytes().all(|c| c.is_ascii_digit()) || n.starts_with('0') {
            return None;
        }
        Some(Checkpoint {
            len: n.parse().ok()?,
            head: unhex(h)?,
        })
    }

    /// The log must hold the lines this build was made after, unchanged.
    pub fn check(&self, log: &Log) -> Result<(), String> {
        if self.len == 0 {
            return Ok(());
        }
        let fits = (log.entries.len() as u64) >= self.len && log.entries[self.len as usize - 1].line_hash == self.head;
        if !fits {
            return Err(format!(
                "the release log does not hold the {} lines this version was made after: it was rewritten or is an old copy, so updates stop",
                self.len
            ));
        }
        Ok(())
    }
}

/// The package (the bare program) this build updates itself from, by platform. None: no automatic
/// updates on this platform (the person downloads by hand).
pub fn platform_package() -> Option<&'static str> {
    if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Some("goosecoin-wallet-linux-x86_64")
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Some("goosecoin-wallet-windows-x86_64")
    } else {
        None
    }
}

pub type Hash = [u8; 32];

pub fn sha256(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Lower-case hex only (one spelling per value, so a line has one meaning).
pub fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// A version "MAJOR.MINOR.PATCH", digits only, compared as numbers.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u32, pub u32, pub u32);

impl Version {
    pub fn parse(s: &str) -> Option<Version> {
        let p: Vec<&str> = s.split('.').collect();
        if p.len() != 3 {
            return None;
        }
        let n = |t: &str| -> Option<u32> {
            if t.is_empty()
                || t.len() > 6
                || !t.bytes().all(|c| c.is_ascii_digit())
                || (t.len() > 1 && t.starts_with('0'))
            {
                return None;
            }
            t.parse().ok()
        };
        Some(Version(n(p[0])?, n(p[1])?, n(p[2])?))
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A new release: its tag and the SHA-256 of its signed manifest.json and SHA256SUMS.txt.
    Release {
        version: Version,
        tag: String,
        manifest_sha256: Hash,
        sums_sha256: Hash,
    },
    /// A release pulled back (found bad during the wait): wallets never install it.
    Withdraw { version: Version, why: String },
    /// The release key moves to `new_key` (signed by the key it replaces). Later lines use the new key.
    Key { new_key: Hash, why: String },
    /// A kind this wallet does not know: its signature and place in the chain are checked, nothing else.
    Other(String),
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub n: u64,
    pub time: u64,
    pub kind: Kind,
    /// The key that signed this line.
    pub key: Hash,
    /// SHA-256 of the whole line (the next line's `prev`).
    pub line_hash: Hash,
}

#[derive(Clone, Debug)]
pub struct Log {
    pub entries: Vec<Entry>,
    /// The key in force after the last line.
    pub key: Hash,
}

fn ok_text(s: &str, max: usize, extra: &[u8]) -> bool {
    !s.is_empty() && s.len() <= max && s.bytes().all(|c| c.is_ascii_alphanumeric() || extra.contains(&c))
}

fn ok_words(s: &str) -> bool {
    s.len() <= 300 && !s.chars().any(char::is_control)
}

fn s<'a>(o: &'a Map<String, Value>, k: &str) -> Result<&'a str, String> {
    o.get(k).and_then(Value::as_str).ok_or_else(|| format!("no text {k}"))
}

fn h(o: &Map<String, Value>, k: &str) -> Result<Hash, String> {
    unhex::<32>(s(o, k)?).ok_or_else(|| format!("{k} is not 64 lower-case hex digits"))
}

fn ver(o: &Map<String, Value>) -> Result<Version, String> {
    Version::parse(s(o, "version")?).ok_or_else(|| "version is not like 1.2.3".to_string())
}

fn only(o: &Map<String, Value>, keys: &[&str]) -> Result<(), String> {
    match o.keys().find(|k| !keys.contains(&k.as_str())) {
        Some(k) => Err(format!("unknown field {k}")),
        None => Ok(()),
    }
}

fn verify_sig(key: &Hash, msg: &[u8], sig: &[u8; 64]) -> bool {
    UnparsedPublicKey::new(&ED25519, key).verify(msg, sig).is_ok()
}

/// What a signer signs for one log line: [`DOMAIN`] then the entry's JSON, byte for byte as in the line.
pub fn signed_bytes(entry_json: &str) -> Vec<u8> {
    [DOMAIN, entry_json.as_bytes()].concat()
}

impl Log {
    /// Reads and checks the whole log: every line `<signature hex> <entry JSON>`, numbered from 0, each
    /// naming the SHA-256 of the line before (64 zeros for the first), signed by the key in force, the
    /// first by `root`. A `key` line is signed by `recovery` when there is one. Release versions only go
    /// up. Any fault refuses the whole log.
    pub fn parse(text: &[u8], root: &Hash, recovery: Option<&Hash>, log_name: &str) -> Result<Log, String> {
        if text.len() > MAX_LOG_BYTES {
            return Err("the release log is larger than its bound".into());
        }
        let text = std::str::from_utf8(text).map_err(|_| "the release log is not UTF-8 text".to_string())?;
        let body = match text.strip_suffix('\n') {
            Some(b) => b,
            None if text.is_empty() => "",
            None => return Err("the release log does not end with a new line".into()),
        };
        let mut log = Log {
            entries: Vec::new(),
            key: *root,
        };
        if body.is_empty() {
            return Ok(log);
        }
        let mut prev = [0u8; 32];
        let mut top: Option<Version> = None;
        for (i, line) in body.split('\n').enumerate() {
            let e = Self::line(line, i as u64, &prev, &log.key, recovery, log_name)
                .map_err(|e| format!("release log line {}: {e}", i + 1))?;
            match &e.kind {
                Kind::Release { version, .. } => {
                    if top.is_some_and(|t| *version <= t) {
                        return Err(format!(
                            "release log line {}: version {version} is not above the last release",
                            i + 1
                        ));
                    }
                    top = Some(*version);
                }
                Kind::Key { new_key, .. } => {
                    if *new_key == log.key {
                        return Err(format!("release log line {}: the new key is the same key", i + 1));
                    }
                    log.key = *new_key;
                }
                _ => {}
            }
            prev = e.line_hash;
            log.entries.push(e);
        }
        Ok(log)
    }

    fn line(
        line: &str,
        n: u64,
        prev: &Hash,
        key: &Hash,
        recovery: Option<&Hash>,
        log_name: &str,
    ) -> Result<Entry, String> {
        if line.len() > MAX_LINE_BYTES {
            return Err("longer than its bound".into());
        }
        if line.len() < 130 || line.as_bytes()[128] != b' ' {
            return Err("not <signature> <entry>".into());
        }
        let sig = unhex::<64>(&line[..128]).ok_or("the signature is not 128 lower-case hex digits")?;
        let json_text = &line[129..];
        let v: Value = serde_json::from_str(json_text).map_err(|_| "the entry is not JSON".to_string())?;
        let o = v.as_object().ok_or("the entry is not a JSON object")?;
        // a key move is signed by the recovery key when there is one; everything else by the key in force
        let signer = match (o.get("kind").and_then(Value::as_str), recovery) {
            (Some("key"), Some(r)) => r,
            _ => key,
        };
        if !verify_sig(signer, &signed_bytes(json_text), &sig) {
            return Err(if signer == key {
                "the signature is not the release key's".into()
            } else {
                "a key move must be signed by the recovery key".into()
            });
        }
        if s(o, "log")? != log_name {
            return Err(format!("an entry of another log ({:?})", s(o, "log")?));
        }
        let got_n = o.get("n").and_then(Value::as_u64).ok_or("no number n")?;
        if got_n != n {
            return Err(format!("numbered {got_n}, expected {n}"));
        }
        if h(o, "prev")? != *prev {
            return Err("prev is not the SHA-256 of the line before".into());
        }
        let time = o
            .get("time")
            .and_then(Value::as_u64)
            .filter(|t| *t < 1 << 40)
            .ok_or("no time")?;
        let common = ["log", "n", "prev", "time", "kind"];
        let kind = match s(o, "kind")? {
            "release" => {
                only(
                    o,
                    &[&common[..], &["version", "tag", "manifest_sha256", "sums_sha256"]].concat(),
                )?;
                let tag = s(o, "tag")?;
                if !ok_text(tag, 64, b"._-") {
                    return Err("the tag has other characters".into());
                }
                Kind::Release {
                    version: ver(o)?,
                    tag: tag.to_string(),
                    manifest_sha256: h(o, "manifest_sha256")?,
                    sums_sha256: h(o, "sums_sha256")?,
                }
            }
            "withdraw" => {
                only(o, &[&common[..], &["version", "why"]].concat())?;
                let why = s(o, "why")?;
                if !ok_words(why) {
                    return Err("why is too long or has control characters".into());
                }
                Kind::Withdraw {
                    version: ver(o)?,
                    why: why.to_string(),
                }
            }
            "key" => {
                only(o, &[&common[..], &["new_key", "why"]].concat())?;
                let why = s(o, "why")?;
                if !ok_words(why) {
                    return Err("why is too long or has control characters".into());
                }
                Kind::Key {
                    new_key: h(o, "new_key")?,
                    why: why.to_string(),
                }
            }
            k if ok_text(k, 32, b"_") => Kind::Other(k.to_string()),
            _ => return Err("the kind has other characters".into()),
        };
        Ok(Entry {
            n,
            time,
            kind,
            key: *key,
            line_hash: sha256(line.as_bytes()),
        })
    }

    pub fn head(&self) -> Hash {
        self.entries.last().map(|e| e.line_hash).unwrap_or([0; 32])
    }

    pub fn withdrawn(&self, v: Version) -> Option<&str> {
        self.entries.iter().find_map(|e| match &e.kind {
            Kind::Withdraw { version, why } if *version == v => Some(why.as_str()),
            _ => None,
        })
    }

    /// The newest release above `current` that is not withdrawn.
    pub fn newest_above(&self, current: Version) -> Option<&Entry> {
        self.entries
            .iter()
            .filter(|e| matches!(&e.kind, Kind::Release { version, .. } if *version > current && self.withdrawn(*version).is_none()))
            .max_by_key(|e| match &e.kind {
                Kind::Release { version, .. } => *version,
                _ => unreachable!(),
            })
    }
}

/// What this wallet remembers of the log (`update.json` in its data folder; nothing secret).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen {
    /// Lines seen so far, and the SHA-256 of the last of them.
    pub len: u64,
    pub head: Hash,
    /// When this wallet first saw each release in the log (its own clock, never before the line's time).
    pub first_seen: BTreeMap<String, u64>,
    /// When this wallet first saw each key move, by the SHA-256 of the move's line (hex), so a move back
    /// to a key used before waits its own week. 0: trusted by this build's [`Checkpoint`].
    pub key_seen: BTreeMap<String, u64>,
    /// The version this wallet last put in place, until a start of that program shows it holds that version.
    pub installed: Option<Installed>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Installed {
    pub version: Version,
    /// The program file it was written to, and the SHA-256 of what was written.
    pub program: String,
    pub sha256: Hash,
    /// When, in milliseconds since 1970 (this computer's clock).
    pub at_ms: u64,
}

impl Installed {
    fn from_json(i: &Value) -> Option<Installed> {
        Some(Installed {
            version: Version::parse(i.get("version")?.as_str()?)?,
            program: i.get("program")?.as_str()?.to_string(),
            sha256: unhex(i.get("sha256")?.as_str()?)?,
            at_ms: i.get("at_ms")?.as_u64()?,
        })
    }
}

impl Seen {
    /// Every entry is kept (the file's bound, [`MAX_LOG_BYTES`], bounds them), so no release is ever "first
    /// seen" again after a round trip.
    pub fn from_json(v: &Value) -> Seen {
        let len = v.get("log_len").and_then(Value::as_u64).unwrap_or(0);
        let head = v.get("log_head").and_then(Value::as_str).and_then(unhex::<32>);
        let mut first_seen = BTreeMap::new();
        if let Some(m) = v.get("first_seen").and_then(Value::as_object) {
            for (k, t) in m {
                if let (Some(_), Some(t)) = (Version::parse(k), t.as_u64()) {
                    first_seen.insert(k.clone(), t);
                }
            }
        }
        let mut key_seen = BTreeMap::new();
        if let Some(m) = v.get("key_seen").and_then(Value::as_object) {
            for (k, t) in m {
                if let (Some(_), Some(t)) = (unhex::<32>(k), t.as_u64()) {
                    key_seen.insert(k.clone(), t);
                }
            }
        }
        let installed = v.get("installed").and_then(Installed::from_json);
        match head {
            Some(head) if len > 0 => Seen {
                len,
                head,
                first_seen,
                key_seen,
                installed,
            },
            _ => Seen {
                first_seen,
                key_seen,
                installed,
                ..Seen::default()
            },
        }
    }

    /// update.json as the app reads it: a file that is there but cannot be read is an error, never a
    /// fresh start (a fresh start would forget the log this wallet saw).
    pub fn from_bytes(b: &[u8]) -> Result<Seen, String> {
        // every entry comes from a line of the log, which is longer than the entry: the log's bound holds
        if b.len() > MAX_LOG_BYTES {
            return Err("update.json is larger than its bound".into());
        }
        let v: Value = serde_json::from_slice(b).map_err(|_| "update.json is not JSON".to_string())?;
        // only what this wallet writes: an object, its fields of the right kind (a length that is text or a
        // fraction is damage, never a fresh start)
        let o = v.as_object().ok_or("update.json is damaged: not a JSON object")?;
        let kind_ok = |k: &str, ok: fn(&Value) -> bool| o.get(k).is_none_or(ok);
        if !kind_ok("log_len", |x| x.as_u64().is_some())
            || !kind_ok("log_head", Value::is_string)
            || !kind_ok("first_seen", Value::is_object)
            || !kind_ok("key_seen", Value::is_object)
            || !kind_ok("installed", |i| Installed::from_json(i).is_some())
        {
            return Err("update.json is damaged".into());
        }
        let s = Seen::from_json(&v);
        if v.get("log_len").and_then(Value::as_u64).unwrap_or(0) != s.len {
            return Err("update.json is damaged".into());
        }
        Ok(s)
    }

    pub fn to_json(&self) -> Value {
        let mut v = json!({"log_len": self.len, "log_head": hex(&self.head), "first_seen": self.first_seen, "key_seen": self.key_seen});
        if let Some(i) = &self.installed {
            v["installed"] = json!({"version": i.version.to_string(), "program": i.program,
                                    "sha256": hex(&i.sha256), "at_ms": i.at_ms});
        }
        v
    }

    /// The log must extend what this wallet saw before: same lines, maybe more at the end.
    pub fn check_extends(&self, log: &Log) -> Result<(), String> {
        if self.len == 0 {
            return Ok(());
        }
        if (log.entries.len() as u64) < self.len {
            return Err(format!(
                "the release log is shorter than before ({} lines, this wallet saw {}): it was rewritten, so updates stop",
                log.entries.len(),
                self.len
            ));
        }
        if log.entries[self.len as usize - 1].line_hash != self.head {
            return Err(
                "a line this wallet saw in the release log has changed: it was rewritten, so updates stop".into(),
            );
        }
        Ok(())
    }

    /// Takes in a checked log: remembers its length and head, and when each release was first seen.
    pub fn record(&mut self, log: &Log, now: u64) {
        self.len = log.entries.len() as u64;
        self.head = log.head();
        for e in &log.entries {
            // a clock behind the line's own time is wrong: count from the line's time instead
            let t = now.max(e.time);
            match &e.kind {
                Kind::Release { version, .. } => {
                    self.first_seen.entry(version.to_string()).or_insert(t);
                }
                Kind::Key { .. } => {
                    self.key_seen.entry(hex(&e.line_hash)).or_insert(t);
                }
                _ => {}
            }
        }
    }

    /// One look at a checked log, all the rules in order: it must extend what this wallet saw and what
    /// this build was made after (`checkpoint`); then it is recorded, and key moves inside the checkpoint
    /// are trusted (no week's wait: the build itself came after them). Nothing is pruned: two copies of the
    /// wallet at different versions may share one data folder, and the log's own bound bounds the file.
    pub fn take_in(&mut self, log: &Log, now: u64, checkpoint: Option<&Checkpoint>) -> Result<(), String> {
        self.check_extends(log)?;
        if let Some(cp) = checkpoint {
            cp.check(log)?;
        }
        self.record(log, now);
        if let Some(cp) = checkpoint {
            for e in &log.entries[..cp.len as usize] {
                if let Kind::Key { .. } = &e.kind {
                    self.key_seen.insert(hex(&e.line_hash), 0);
                }
            }
        }
        Ok(())
    }

    /// At a look after an install: the version this wallet put in `program` last time, when the program now
    /// running from there is older than it, so the release named a version its program is not. That holds
    /// only when this run started after the install (`started_ms`; a run that was already going still runs
    /// the old program) and the file there is still exactly what was written (`file_sha256`, read only when
    /// needed; a program put back by hand is not the release's fault). None when all is well; the record is
    /// cleared once the program shows that version or a newer one, or the file was replaced.
    pub fn installed_mismatch(
        &mut self,
        current: Version,
        program: &str,
        started_ms: u64,
        file_sha256: impl FnOnce() -> Option<Hash>,
    ) -> Option<Version> {
        let i = self.installed.as_ref()?;
        if i.program != program {
            return None;
        }
        if current >= i.version {
            self.installed = None;
            return None;
        }
        if started_ms <= i.at_ms {
            return None;
        }
        if file_sha256() != Some(i.sha256) {
            self.installed = None;
            return None;
        }
        Some(i.version)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    pub tag: String,
    pub manifest_sha256: Hash,
    pub sums_sha256: Hash,
    /// The key that signed its log line (and must have signed its manifest).
    pub key: Hash,
    pub first_seen: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decision {
    UpToDate,
    /// A newer release, waiting out the day before installing by itself. `hand_ok`: "Update now" may
    /// install it sooner (false while a key move is younger than [`KEY_DELAY_SECONDS`]).
    Waiting {
        release: Release,
        ready_at: u64,
        hand_ok: bool,
    },
    /// Install it now: the day has passed, or the person clicked "Update now".
    Install {
        release: Release,
        by_hand: bool,
    },
}

/// The update rule. `seen` must already have [`Seen::record`]ed `log`.
pub fn decide(log: &Log, seen: &Seen, current: Version, now: u64, by_hand: bool) -> Decision {
    let Some(e) = log.newest_above(current) else {
        return Decision::UpToDate;
    };
    let Kind::Release {
        version,
        tag,
        manifest_sha256,
        sums_sha256,
    } = &e.kind
    else {
        unreachable!()
    };
    let first_seen = seen.first_seen.get(&version.to_string()).copied().unwrap_or(now);
    let release = Release {
        version: *version,
        tag: tag.clone(),
        manifest_sha256: *manifest_sha256,
        sums_sha256: *sums_sha256,
        key: e.key,
        first_seen,
    };
    let mut ready_at = first_seen.saturating_add(DELAY_SECONDS);
    // a release signed by a moved key also waits out the week after this wallet first saw the move that put
    // that key in force (the last move before it; none: the root key)
    let moved = log.entries[..e.n as usize]
        .iter()
        .rev()
        .find(|m| matches!(m.kind, Kind::Key { .. }));
    let key_ready = match moved {
        Some(m) => seen
            .key_seen
            .get(&hex(&m.line_hash))
            .copied()
            .unwrap_or(now)
            .saturating_add(KEY_DELAY_SECONDS),
        None => 0,
    };
    ready_at = ready_at.max(key_ready);
    let hand_ok = now >= key_ready;
    if now >= ready_at || (by_hand && hand_ok) {
        Decision::Install { release, by_hand }
    } else {
        Decision::Waiting {
            release,
            ready_at,
            hand_ok,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Package {
    pub file: String,
    pub size: u64,
    pub sha256: Hash,
    pub url: String,
}

/// The release's manifest.json (as release_sign.py writes it): it must hash to the log entry, carry the
/// key's signature (`sig_text`, hex as in manifest.json.sig), name the same version and tag, and give
/// this platform's package at `<releases_url><tag>/<file>`.
pub fn check_manifest(
    bytes: &[u8],
    sig_text: &[u8],
    r: &Release,
    package: &str,
    releases_url: &str,
) -> Result<Package, String> {
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err("manifest.json is larger than its bound".into());
    }
    if sha256(bytes) != r.manifest_sha256 {
        return Err("manifest.json is not the one in the release log".into());
    }
    let sig = std::str::from_utf8(sig_text)
        .ok()
        .and_then(|t| unhex::<64>(t.trim()))
        .ok_or("manifest.json.sig is not a signature")?;
    if !verify_sig(&r.key, bytes, &sig) {
        return Err("manifest.json is not signed by the release key".into());
    }
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "manifest.json is not JSON".to_string())?;
    let o = v.as_object().ok_or("manifest.json is not a JSON object")?;
    if Version::parse(s(o, "version")?) != Some(r.version) || s(o, "tag")? != r.tag {
        return Err("manifest.json names another version or tag than the release log".into());
    }
    let p = o
        .get("packages")
        .and_then(|p| p.get(package))
        .and_then(Value::as_object)
        .ok_or_else(|| format!("this release has no {package}"))?;
    let file = s(p, "file")?;
    if !ok_text(file, 100, b"._-") || file.starts_with('.') {
        return Err("the package's file name has other characters".into());
    }
    let size = p.get("size").and_then(Value::as_u64).ok_or("the package has no size")?;
    if size == 0 || size > MAX_PACKAGE_BYTES {
        return Err("the package's size is outside its bound".into());
    }
    let url = s(p, "url")?;
    if url != format!("{releases_url}{}/{file}", r.tag) {
        return Err("the package is not on the project's release page".into());
    }
    Ok(Package {
        file: file.to_string(),
        size,
        sha256: h(p, "sha256")?,
        url: url.to_string(),
    })
}

/// The downloaded program must be exactly the one in the manifest.
pub fn check_package(bytes: &[u8], p: &Package) -> Result<(), String> {
    if bytes.len() as u64 != p.size || sha256(bytes) != p.sha256 {
        return Err("the download is not the signed file".into());
    }
    Ok(())
}

/// A new file beside `path`, under a name no other program is using (`<name>.<kind>-<16 random hex>`):
/// created only where nothing is (never through a link someone left), for this user only.
fn create_beside(path: &Path, kind: &str) -> std::io::Result<(PathBuf, File)> {
    use ring::rand::SecureRandom;
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "no file name"))?
        .to_string_lossy()
        .to_string();
    let mut r = [0u8; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut r)
        .map_err(|_| std::io::Error::other("no random numbers"))?;
    let p = path.with_file_name(format!("{name}.{kind}-{}", hex(&r)));
    let mut o = std::fs::OpenOptions::new();
    o.read(true).write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let f = o.open(&p)?;
    Ok((p, f))
}

/// Writes `bytes`, syncs them to disk, and reads them back through the same file (from the system's cache:
/// it catches a short write or a file-system error, not a disk that lies).
fn write_checked(f: &mut File, bytes: &[u8]) -> std::io::Result<()> {
    f.write_all(bytes)?;
    f.sync_all()?;
    f.rewind()?;
    let mut back = Vec::with_capacity(bytes.len());
    f.take(bytes.len() as u64 + 1).read_to_end(&mut back)?;
    if back.len() != bytes.len() || sha256(&back) != sha256(bytes) {
        return Err(std::io::Error::other("what was written is not what was read back"));
    }
    Ok(())
}

/// Syncs the folder that holds `path`, so a rename into it is on disk too (Unix; Windows has no such call).
fn sync_folder(path: &Path) {
    #[cfg(unix)]
    {
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if let Ok(d) = File::open(dir) {
            let _ = d.sync_all();
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

/// Writes a small file whole (update.json, the wallet's settings): a new file beside it, synced and read
/// back, renamed over it, the folder synced (Unix). A power cut leaves the old file or the new one, not an
/// empty or cut one. The file is this user's only (0600 on Unix).
pub fn save(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| format!("cannot write {}: {e}", path.display());
    let (tmp, mut f) = create_beside(path, "tmp").map_err(err)?;
    let r = write_checked(&mut f, bytes).and_then(|_| {
        drop(f);
        std::fs::rename(&tmp, path)
    });
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(err(e));
    }
    sync_folder(path);
    Ok(())
}

/// Puts the new program in place of `exe`: written beside it first under a name of its own (see
/// [`create_beside`]: two wallets run from one program file never meet), synced and read back, then renamed
/// over it. On Linux the rename is one step, so a cut at any moment leaves one whole program. On Windows the
/// running file must be renamed to `<name>.old` first (Windows allows that, not a write): a cut between the
/// two renames leaves the program as `<name>.old` (rename it back by hand); [`clean_old`] removes it at the
/// next start. The running program keeps running; the new one starts next time.
pub fn install(exe: &Path, bytes: &[u8]) -> Result<(), String> {
    let err = |what: &str, e: std::io::Error| format!("cannot {what}: {e}");
    let (new, mut f) = create_beside(exe, "new").map_err(|e| err("write the update", e))?;
    let r = write_checked(&mut f, bytes)
        .map_err(|e| err("write the update", e))
        .and_then(|_| mark_runnable(exe, &f).map_err(|e| err("mark the update runnable", e)));
    drop(f); // closed before any rename (Windows)
    let r = r.and_then(|_| swap_in(exe, &new).map_err(|(what, e)| err(what, e)));
    if r.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    r
}

/// The program's own permissions, and runnable by its owner (Unix).
fn mark_runnable(exe: &Path, f: &File) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(exe)
            .map(|m| m.permissions().mode() & 0o777)
            .unwrap_or(0o755)
            | 0o100;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
    }
    #[cfg(not(unix))]
    let _ = (exe, f);
    Ok(())
}

fn swap_in(exe: &Path, new: &Path) -> Result<(), (&'static str, std::io::Error)> {
    if cfg!(windows) {
        let name = exe.file_name().unwrap_or_default().to_string_lossy();
        let old = exe.with_file_name(format!("{name}.old"));
        let _ = std::fs::remove_file(&old);
        std::fs::rename(exe, &old).map_err(|e| ("move the running program aside", e))?;
        if let Err(e) = std::fs::rename(new, exe) {
            let _ = std::fs::rename(&old, exe);
            return Err(("put the update in place", e));
        }
    } else {
        std::fs::rename(new, exe).map_err(|e| ("put the update in place", e))?;
    }
    sync_folder(exe);
    Ok(())
}

/// Whether [`install`] can write beside `exe`, found out before anything is downloaded (a file of its own,
/// made and removed: never one another wallet is writing).
pub fn can_install(exe: &Path) -> Result<(), String> {
    let (probe, f) = create_beside(exe, "new").map_err(|e| format!("cannot write beside the program ({e})"))?;
    drop(f);
    let _ = std::fs::remove_file(&probe);
    Ok(())
}

/// Removes `<name>.<kind>-<16 hex>` files beside `path` that are more than an hour old: what a cut left
/// (a younger one may be another wallet's, still being written).
pub fn clean_beside(path: &Path, kind: &str) {
    let (Some(name), Some(dir)) = (path.file_name(), path.parent()) else {
        return;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    let prefix = format!("{}.{kind}-", name.to_string_lossy());
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let n = e.file_name().to_string_lossy().to_string();
        let ours = n
            .strip_prefix(&prefix)
            .is_some_and(|r| r.len() == 16 && unhex::<8>(r).is_some());
        // symlink_metadata: a link is judged (and removed) as itself, never followed
        let old = std::fs::symlink_metadata(e.path())
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age.as_secs() > 3600);
        if ours && old {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// At start: removes what an earlier update left beside the program.
pub fn clean_old(exe: &Path) {
    if let Some(name) = exe.file_name() {
        let name = name.to_string_lossy();
        let _ = std::fs::remove_file(exe.with_file_name(format!("{name}.old")));
        // the one name earlier versions used
        let _ = std::fs::remove_file(exe.with_file_name(format!("{name}.new")));
        clean_beside(exe, "new");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions() {
        assert!(Version::parse("1.0.10").unwrap() > Version::parse("1.0.9").unwrap());
        for bad in ["1.0", "1.0.0.0", "01.0.0", "1.a.0", "", "1..0", "-1.0.0", "1.0.0 "] {
            assert!(Version::parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn the_built_in_checkpoint_is_empty_or_well_formed() {
        assert!(official::CHECKPOINT.is_empty() || official::checkpoint().is_some());
        let h = hex(&[7; 32]);
        assert_eq!(
            Checkpoint::parse(&format!("12 {h}")),
            Some(Checkpoint { len: 12, head: [7; 32] })
        );
        for bad in [
            String::new(),
            format!("0 {h}"),
            format!("012 {h}"),
            format!("12  {h}"),
            "12 00".into(),
            format!("x {h}"),
        ] {
            assert!(Checkpoint::parse(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn hex_is_lower_case_only() {
        assert_eq!(unhex::<2>("0aff"), Some([0x0a, 0xff]));
        assert!(unhex::<2>("0AFF").is_none());
        assert!(unhex::<2>("0af").is_none());
    }
}
