//! Signing in to Kessler@Home on the wallet's own BOINC client, signing out, and joining team 79: the jobs
//! behind `science.sign_in`, `science.sign_out` and `science.join_team` (UI-CONTRACT.md). One job at a
//! time, each on its own thread, so that the screens never wait on the project or on BOINC.
//!
//! The password is handled by `kessler::passwd_hash` and dropped at once; the account key lives in this
//! file's `Zeroizing` strings for the length of a job and is never stored, logged or shown. See `kessler.rs`.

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
}

pub enum Job {
    SignIn { email: String, password: Zeroizing<String> },
    SignOut,
    JoinTeam,
}

pub struct Account {
    pub state: Mutex<State>,
    /// The wallet is closing: a job ends at its next step.
    pub cancel: AtomicBool,
    web: Mutex<Arc<dyn Web>>,
}

impl Account {
    pub fn new() -> Arc<Account> {
        Arc::new(Account {
            state: Mutex::new(State::default()),
            cancel: AtomicBool::new(false),
            web: Mutex::new(Arc::new(kessler::Site)),
        })
    }

    /// Another site than kesslerathome.org (tests).
    pub fn set_web(&self, w: Arc<dyn Web>) {
        *lock(&self.web) = w;
    }

    pub fn snapshot(&self) -> State {
        lock(&self.state).clone()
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
            if s.phase == "working" {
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
            Job::SignIn { email, password } => {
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
