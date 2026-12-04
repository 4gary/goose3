//! Signing in to Kessler@Home on the wallet's own BOINC client, signing out, and joining team 79: the jobs
//! behind `science.sign_in`, `science.sign_out` and `science.join_team` (UI-CONTRACT.md). One job at a
//! time, each on its own thread, so that the screens never wait on the project or on BOINC.
//!
//! The password is handled by `kessler::passwd_hash` and dropped at once; the account key lives in this
//! file's `Zeroizing` strings for the length of a job and is never stored, logged or shown. See `kessler.rs`.
//!
//! Linking by itself (08 §9, §10.4): after a sign-in, or once for a wallet already signed in, the wallet asks
//! Kessler@Home for the account's user ID and name, puts its `[goose:...]` code in the name, and the backend
//! starts the link request. Once the chain shows the link, the code is taken out again. The record of what
//! was done ([`Marker`], `kessler-name.json` in the data folder: a user ID, the code and a state, nothing
//! secret) is written BEFORE the name changes, so that a crash at any step never loses the link and the
//! code still comes out after the next start.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use crate::kessler::{self, Web};
use crate::science::{Boinc, Watch};

/// The most the bundled client gets to start and answer.
const CLIENT_WAIT: Duration = Duration::from_secs(150);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// What the screens are told (`science.status`: `account`, `team_state`, `setup_note`).
#[derive(Clone, Default)]
pub struct State {
    /// "", "working" or "failed"
    pub phase: &'static str,
    /// Words for what the job is doing, or why it failed.
    pub note: String,
    /// Did the last team join succeed (None: not tried this run)?
    pub team_joined: Option<bool>,
    /// Why the team join did not work (words), while it has not.
    pub team_note: String,
    /// What linking by itself last said (words), or "".
    pub link_note: String,
}

/// The file that says what the wallet did to the Kessler name ([`Marker`]).
pub const MARKER_FILE: &str = "kessler-name.json";

/// What the wallet did to a Kessler name, kept until the code is out again.
#[derive(Clone, Debug, PartialEq)]
pub struct Marker {
    pub user_id: u32,
    /// This wallet's code, brackets included.
    pub code: String,
    /// "adding": about to put the code in (a crash may have left it in or out); "added": the wallet put it
    /// there and takes it out once the chain shows the link; "had": the name held it already (left as it is).
    pub state: String,
    /// The backend has turned the user ID into the link request (it does that once; the person's own
    /// choice in the link card wins after that).
    pub adopted: bool,
}

impl Marker {
    pub fn load(dir: &Path) -> Option<Marker> {
        let t = std::fs::read(dir.join(MARKER_FILE)).ok().filter(|t| t.len() < 4096)?;
        let v: serde_json::Value = serde_json::from_slice(&t).ok()?;
        let m = Marker {
            user_id: v["user_id"].as_u64().and_then(|u| u32::try_from(u).ok()).filter(|&u| u >= 1)?,
            code: v["code"].as_str()?.to_string(),
            state: v["state"].as_str().filter(|s| ["adding", "added", "had"].contains(s))?.to_string(),
            adopted: v["adopted"].as_bool().unwrap_or(false),
        };
        m.code.starts_with("[goose:").then_some(m)
    }

    /// Whole or not at all, synced (goose_update::save).
    pub fn save(&self, dir: &Path) -> Result<(), String> {
        let v = serde_json::json!({"user_id": self.user_id, "code": self.code, "state": self.state,
                                   "adopted": self.adopted});
        goose_update::save(&dir.join(MARKER_FILE), (v.to_string() + "\n").as_bytes())
    }

    pub fn clear(dir: &Path) {
        let _ = std::fs::remove_file(dir.join(MARKER_FILE));
    }

    /// The code is in the name because of this wallet (or may be): it comes out once the link shows.
    pub fn owes_restore(&self) -> bool {
        self.state != "had"
    }
}

/// Puts this wallet's code in the account's Kessler name (or finds it there) and writes the [`Marker`] first.
/// Ok: the user ID to link.
pub fn auto_link(web: &dyn Web, key: &str, code: &str, dir: &Path) -> Result<u32, String> {
    let info = kessler::account_info(web, key)?;
    let before = Marker::load(dir).filter(|m| m.user_id == info.id && m.code == code);
    let mut m = Marker {
        user_id: info.id,
        code: code.to_string(),
        state: "adding".into(),
        adopted: before.as_ref().is_some_and(|b| b.adopted),
    };
    match kessler::naming(&info.name, code) {
        kessler::Naming::Has => {
            // a crash after the change leaves "adding": the code is the wallet's to take out, not the person's
            m.state = if before.as_ref().is_some_and(Marker::owes_restore) { "added" } else { "had" }.into();
            m.save(dir)?;
        }
        kessler::Naming::Leave(words) => return Err(words),
        kessler::Naming::Add(new) => {
            m.save(dir)?;
            if let Err(e) = kessler::set_name(web, key, &new) {
                // only when the site surely did not keep it: otherwise the record stays, and the code comes out later
                if kessler::account_info(web, key).is_ok_and(|i| !i.name.contains(code)) {
                    Marker::clear(dir);
                }
                return Err(e);
            }
            m.state = "added".into();
            m.save(dir)?;
        }
    }
    Ok(info.id)
}

/// Takes this wallet's code out of the name again (the chain shows the link) and drops the [`Marker`].
pub fn restore_name(web: &dyn Web, key: &str, dir: &Path) -> Result<(), String> {
    let Some(m) = Marker::load(dir) else { return Ok(()) };
    let info = kessler::account_info(web, key)?;
    if info.id == m.user_id && m.owes_restore() {
        if let Some(old) = kessler::without_code(&info.name, &m.code) {
            kessler::set_name(web, key, &old)?;
        }
    }
    Marker::clear(dir);
    Ok(())
}

pub enum Job {
    /// `link`: this wallet's code and data folder, for linking by itself after the sign-in.
    SignIn { email: String, password: Zeroizing<String>, link: Option<(String, PathBuf)> },
    SignOut,
    JoinTeam,
}

/// Jobs that need only the Kessler web site, not the science client (it is never started for them).
pub enum LinkJob {
    /// Link by itself with the account already signed in on this client: (code, data folder).
    AutoLink(String, PathBuf),
    /// The chain shows the link: take the code out of the name (data folder).
    Restore(PathBuf),
}

pub struct Account {
    pub state: Mutex<State>,
    /// The wallet is closing: a job ends at its next step.
    pub cancel: AtomicBool,
    web: Mutex<Arc<dyn Web>>,
    /// A [`LinkJob`] is running.
    linking: AtomicBool,
    /// The user ID that the last linking found, for the backend to take ([`Account::take_found`]).
    found: Mutex<Option<u32>>,
}

impl Account {
    pub fn new() -> Arc<Account> {
        Arc::new(Account {
            state: Mutex::new(State::default()),
            cancel: AtomicBool::new(false),
            web: Mutex::new(Arc::new(kessler::Site)),
            linking: AtomicBool::new(false),
            found: Mutex::new(None),
        })
    }

    /// Another site than kesslerathome.org (tests).
    pub fn set_web(&self, w: Arc<dyn Web>) {
        *lock(&self.web) = w;
    }

    pub fn snapshot(&self) -> State {
        lock(&self.state).clone()
    }

    /// The user ID a linking found since the last call (the backend turns it into the link request).
    pub fn take_found(&self) -> Option<u32> {
        lock(&self.found).take()
    }

    pub fn busy(&self) -> bool {
        self.linking.load(Ordering::SeqCst) || lock(&self.state).phase == "working"
    }

    /// Starts a [`LinkJob`] unless a job is running. It reads the account key from the client's own account
    /// file, talks only to Kessler@Home, and never starts or holds the science client.
    pub fn begin_link(self: &Arc<Self>, watch: Arc<Mutex<Watch>>, job: LinkJob) -> bool {
        if lock(&self.state).phase == "working" || self.linking.swap(true, Ordering::SeqCst) {
            return false;
        }
        let me = self.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<(), String> {
                let key = me.key_of_this_client(&watch)?;
                let web = lock(&me.web).clone();
                match job {
                    LinkJob::AutoLink(code, dir) => {
                        let id = auto_link(&*web, &key, &code, &dir)?;
                        *lock(&me.found) = Some(id);
                    }
                    LinkJob::Restore(dir) => restore_name(&*web, &key, &dir)?,
                }
                Ok(())
            }));
            lock(&me.state).link_note = match r {
                Ok(Ok(())) => String::new(),
                Ok(Err(e)) => e,
                Err(_) => "the wallet hit a bug while linking; your Kessler name is put right at the next start".into(),
            };
            me.linking.store(false, Ordering::SeqCst);
        });
        true
    }

    fn say(&self, note: &str) {
        let mut s = lock(&self.state);
        s.phase = "working";
        s.note = note.into();
    }

    fn fail(&self, note: &str) {
        let mut s = lock(&self.state);
        s.phase = "failed";
        s.note = note.into();
    }

    /// Starts a job. Errs at once (words) when one is running.
    pub fn begin(self: &Arc<Self>, watch: Arc<Mutex<Watch>>, job: Job) -> Result<(), String> {
        {
            let mut s = lock(&self.state);
            if s.phase == "working" || self.linking.load(Ordering::SeqCst) {
                return Err("a sign-in or sign-out is running: wait for it to end".into());
            }
            s.phase = "working";
            s.note = "Starting the science client...".into();
        }
        // from now on the client is not asked to leave (not even by a science switch turned off at the same moment)
        lock(&watch).hold_client();
        let me = self.clone();
        std::thread::spawn(move || {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| me.run(&watch, job)));
            // the hold ends before the phase does: a job that starts right after must not lose its hold to this one
            lock(&watch).release_client();
            match r {
                Ok(Ok(())) => {
                    let mut s = lock(&me.state);
                    s.phase = "";
                    s.note.clear();
                }
                Ok(Err(e)) => me.fail(&e),
                Err(_) => me.fail("the wallet hit a bug while talking to BOINC; nothing was kept"),
            }
        });
        Ok(())
    }

    fn run(&self, watch: &Arc<Mutex<Watch>>, job: Job) -> Result<(), String> {
        match job {
            Job::SignIn { email, password, link } => {
                // the password becomes BOINC's hash and is gone before anything is asked of the network
                let hash = Zeroizing::new(kessler::passwd_hash(&password, &email));
                drop(password);
                self.say("Asking Kessler@Home...");
                let web = lock(&self.web).clone();
                let key = Zeroizing::new(kessler::lookup(&*web, &email, &hash)?);
                drop(hash);
                drop(email);
                self.say("Starting the science client...");
                let rpc = self.client(watch)?;
                if !lock(watch).owns_client() {
                    return Err("the science client's port is used by another program: close it and try again".into());
                }
                self.say("Handing the account to BOINC...");
                self.detach_all(&rpc)?;
                rpc.attach(kessler::URL, &key)
                    .map_err(|_| "BOINC did not take the account".to_string())?;
                self.wait_for(
                    || {
                        rpc.projects().ok().is_some_and(|p| {
                            p.iter()
                                .any(|p| p.url.contains(kessler::HOST) && !p.user_name.is_empty())
                        })
                    },
                    60,
                )
                .then_some(())
                .ok_or("BOINC took the account but Kessler@Home has not answered yet: wait a minute and look again")?;
                self.say("Joining team 79...");
                self.join(&*web, &key, &rpc);
                if let Some((code, dir)) = link {
                    self.say("Linking your Kessler@Home account to this wallet...");
                    let r = auto_link(&*web, &key, &code, &dir);
                    let mut s = lock(&self.state);
                    match r {
                        Ok(id) => {
                            *lock(&self.found) = Some(id);
                            s.link_note.clear();
                        }
                        // a failure here does not undo the sign-in: the link card says why, and typing the ID still works
                        Err(e) => s.link_note = e,
                    }
                }
                Ok(())
            }
            Job::JoinTeam => {
                self.say("Joining team 79...");
                let rpc = self.client(watch)?;
                let web = lock(&self.web).clone();
                let key = self.key_of_this_client(watch)?;
                self.join(&*web, &key, &rpc);
                Ok(())
            }
            Job::SignOut => {
                self.say("Starting the science client...");
                let rpc = self.client(watch)?;
                self.say("Signing out of Kessler@Home...");
                self.detach_all(&rpc)?;
                lock(watch).kessler = None;
                let mut s = lock(&self.state);
                s.team_joined = None;
                s.team_note.clear();
                Ok(())
            }
        }
    }

    /// The team join, and what it says. A failure here does not undo the sign-in.
    fn join(&self, web: &dyn Web, key: &str, rpc: &Boinc) {
        match kessler::join_team(web, key) {
            Ok(()) => {
                let _ = rpc.project_op(kessler::URL, "update"); // the client learns its team at the next contact
                let mut s = lock(&self.state);
                s.team_joined = Some(true);
                s.team_note.clear();
            }
            Err(e) => {
                let mut s = lock(&self.state);
                s.team_joined = Some(false);
                s.team_note = e;
            }
        }
    }

    /// The account key of the Kessler account on this client, read for one team join (from the client's own
    /// account file in the wallet's own science folder: the wallet keeps no copy).
    fn key_of_this_client(&self, watch: &Arc<Mutex<Watch>>) -> Result<Zeroizing<String>, String> {
        let data = lock(watch)
            .bundle
            .as_ref()
            .map(|b| b.data.clone())
            .ok_or("this wallet has no BOINC of its own on this PC")?;
        let text = Zeroizing::new(
            std::fs::read_to_string(data.join(format!("account_{}.xml", kessler::HOST)))
                .map_err(|_| "this wallet is not signed in to Kessler@Home".to_string())?,
        );
        let i = text
            .find("<authenticator>")
            .ok_or("this wallet is not signed in to Kessler@Home")?
            + "<authenticator>".len();
        let j = text[i..]
            .find("</authenticator>")
            .ok_or("the account file is not one the wallet understands")?
            + i;
        let key = text[i..j].trim().to_string();
        if kessler::is_key(&key) {
            Ok(Zeroizing::new(key))
        } else {
            Err("the account file is not one the wallet understands".into())
        }
    }

    /// The bundled client, up and answering (started if needed).
    fn client(&self, watch: &Arc<Mutex<Watch>>) -> Result<Boinc, String> {
        let end = Instant::now() + CLIENT_WAIT;
        loop {
            if self.cancel.load(Ordering::SeqCst) {
                return Err("the wallet is closing".into());
            }
            match lock(watch).ensure_client()? {
                Some(rpc) => return Ok(rpc),
                None if Instant::now() >= end => return Err("the science client did not start in time".into()),
                None => std::thread::sleep(Duration::from_millis(500)),
            }
        }
    }

    /// Detaches every Kessler@Home account on this client and waits until it has let go.
    fn detach_all(&self, rpc: &Boinc) -> Result<(), String> {
        let unsure = "the science client stopped answering: look again in a minute";
        let has = |rpc: &Boinc| rpc.projects().map(|p| p.iter().any(|p| p.url.contains(kessler::HOST)));
        // an answer is needed: a client that cannot be asked is not a client without the account
        if has(rpc).map_err(|_| unsure.to_string())? {
            rpc.project_op(kessler::URL, "detach")
                .map_err(|_| "BOINC would not let go of the Kessler@Home account".to_string())?;
            if !self.wait_for(|| has(rpc) == Ok(false), 40) {
                return Err("BOINC has not let go of the Kessler@Home account yet: look again in a minute".into());
            }
        }
        Ok(())
    }

    fn wait_for(&self, mut done: impl FnMut() -> bool, secs: u64) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            if done() {
                return true;
            }
            if Instant::now() >= end || self.cancel.load(Ordering::SeqCst) {
                return false;
            }
            std::thread::sleep(Duration::from_millis(500));
        }
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;
    use crate::kessler::{Page, Web};

    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const CODE: &str = "[goose:abcdefghijklmnop]";

    /// Kessler@Home as far as linking goes: am_get_info, and the edit form that sets the name (or does not).
    struct Kessler {
        id: u32,
        name: Mutex<String>,
        takes: bool,
        posts: Mutex<u32>,
    }

    fn site(name: &str, takes: bool) -> Kessler {
        Kessler { id: 570, name: Mutex::new(name.into()), takes, posts: Mutex::new(0) }
    }

    impl Web for Kessler {
        fn get(&self, target: &str, _cookie: Option<&str>) -> Result<Page, String> {
            let n = lock(&self.name).clone();
            let body = if target.starts_with("/am_get_info.php") {
                format!("<am_get_info_reply><success/><id>{}</id><name>{}</name></am_get_info_reply>", self.id, kessler::urlencode(&n))
            } else {
                format!("<form action=\"edit_user_info_action.php\"><input name=\"user_name\" value=\"{n}\"></form>")
            };
            Ok(Page { status: 200, body, location: None })
        }
        fn post(&self, _target: &str, _cookie: &str, form: &str) -> Result<Page, String> {
            *lock(&self.posts) += 1;
            if self.takes {
                let v = form.strip_prefix("user_name=").unwrap();
                let mut out = Vec::new();
                let b = v.as_bytes();
                let mut i = 0;
                while i < b.len() {
                    if b[i] == b'%' {
                        out.push(u8::from_str_radix(&v[i + 1..i + 3], 16).unwrap());
                        i += 3;
                    } else {
                        out.push(b[i]);
                        i += 1;
                    }
                }
                *lock(&self.name) = String::from_utf8(out).unwrap();
            }
            Ok(Page { status: 302, body: String::new(), location: None })
        }
    }

    fn dir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("goose-autolink-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn the_code_goes_in_and_comes_out_after_the_link() {
        let (k, d) = (site("goosey", true), dir("round"));
        assert_eq!(auto_link(&k, KEY, CODE, &d).unwrap(), 570);
        assert_eq!(*lock(&k.name), format!("goosey {CODE}"));
        let m = Marker::load(&d).unwrap();
        assert_eq!((m.user_id, m.state.as_str(), m.adopted), (570, "added", false));
        // again (a second start): nothing is changed, the wallet still owes the way back
        assert_eq!(auto_link(&k, KEY, CODE, &d).unwrap(), 570);
        assert_eq!((*lock(&k.posts), Marker::load(&d).unwrap().state.as_str()), (1, "added"));
        restore_name(&k, KEY, &d).unwrap();
        assert_eq!(*lock(&k.name), "goosey");
        assert!(Marker::load(&d).is_none());
    }

    #[test]
    fn a_code_the_person_put_there_stays() {
        let (k, d) = (site(&format!("me {CODE}"), true), dir("had"));
        assert_eq!(auto_link(&k, KEY, CODE, &d).unwrap(), 570);
        assert_eq!(Marker::load(&d).unwrap().state, "had");
        restore_name(&k, KEY, &d).unwrap();
        assert_eq!(*lock(&k.name), format!("me {CODE}"));
        assert_eq!(*lock(&k.posts), 0);
    }

    #[test]
    fn a_crash_mid_change_is_put_right() {
        // the record says "adding" and the site kept the new name: the code is still the wallet's to take out
        let (k, d) = (site(&format!("goosey {CODE}"), true), dir("crash"));
        Marker { user_id: 570, code: CODE.into(), state: "adding".into(), adopted: true }.save(&d).unwrap();
        auto_link(&k, KEY, CODE, &d).unwrap();
        let m = Marker::load(&d).unwrap();
        assert_eq!((m.state.as_str(), m.adopted), ("added", true));
        restore_name(&k, KEY, &d).unwrap();
        assert_eq!(*lock(&k.name), "goosey");
    }

    #[test]
    fn a_name_the_site_refused_leaves_no_record_and_another_wallets_code_is_left_alone() {
        let (k, d) = (site("goosey", false), dir("refused"));
        assert!(auto_link(&k, KEY, CODE, &d).is_err());
        assert!(Marker::load(&d).is_none(), "the site kept the old name: nothing to put back");
        let (k, d) = (site("goosey [goose:zzzzzzzzzzzzzzzz]", true), dir("other"));
        assert!(auto_link(&k, KEY, CODE, &d).unwrap_err().contains("another wallet"));
        assert_eq!((*lock(&k.posts), Marker::load(&d)), (0, None));
    }

    #[test]
    fn another_account_is_never_renamed_back() {
        let (k, d) = (site(&format!("other {CODE}"), true), dir("another"));
        Marker { user_id: 9, code: CODE.into(), state: "added".into(), adopted: true }.save(&d).unwrap();
        restore_name(&k, KEY, &d).unwrap();
        assert_eq!((*lock(&k.posts), Marker::load(&d)), (0, None));
    }

    #[test]
    fn a_broken_record_is_not_read() {
        let d = dir("broken");
        for bad in [
            "{}",
            "{\"user_id\":0,\"code\":\"[goose:a]\",\"state\":\"added\"}",
            "{\"user_id\":5,\"code\":\"x\",\"state\":\"added\"}",
            "{\"user_id\":5,\"code\":\"[goose:a]\",\"state\":\"gone\"}",
            "not json",
        ] {
            std::fs::write(d.join(MARKER_FILE), bad).unwrap();
            assert!(Marker::load(&d).is_none(), "{bad}");
        }
    }
}
