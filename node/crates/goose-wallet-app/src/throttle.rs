//! The GPU work dial (30 to 100 percent): how much of the time Kessler's science program runs.
//!
//! BOINC has no limit for the GPU alone. Its CPU-time limit does not slow a GPU task, and switching its GPU
//! mode on and off restarts the task from nothing (a task needs about a minute to save its first checkpoint).
//! So the wallet freezes and thaws the science program itself, once a second: below 100 percent it runs for
//! `pct` of every second and rests for the rest. The program stays in memory, nothing is lost, and no admin
//! rights are needed. Windows only for now (elsewhere the dial is kept but changes nothing: `LIVE`).
//!
//! Safety, in order of importance:
//! - It only ever slows science down. It never starts it, never gives BOINC's GPU back, and never ends a pause:
//!   the science look sets the target to 100 (everything thawed) whenever science is not running or held.
//! - Everything is thawed at 100 percent, on every look that finds science off, paused or held, at quit, and when
//!   the wallet starts (a wallet killed in a rest leaves a frozen program behind). A program frozen with the
//!   wallet's own client dies with the wallet (its job object).
//! - It touches only programs that BOINC itself started (children of boinc.exe), never BOINC itself.

use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Does the dial change anything on this PC?
pub const LIVE: bool = cfg!(windows);
/// One slice: the program runs `pct` percent of this and rests for the rest.
pub const PERIOD: Duration = Duration::from_millis(1000);

/// Who can freeze and thaw the science programs (the PC's processes; a stand-in in tests).
pub trait Freezer: Send + 'static {
    /// The science programs now: everything below boinc.exe, never boinc.exe or its tools.
    fn programs(&mut self) -> Vec<u32>;
    fn freeze(&mut self, pid: u32) -> bool;
    fn thaw(&mut self, pid: u32);
}

/// (run, rest) for a percentage; 100 or more never rests.
pub fn slice(pct: u64, period: Duration) -> (Duration, Duration) {
    let p = pct.clamp(30, 100) as u32;
    let run = period * p / 100;
    (run, period - run)
}

struct Shared {
    pct: u64, // 100: nothing frozen
    stop: bool,
}

pub struct Throttle {
    shared: Arc<(Mutex<Shared>, Condvar)>,
    worker: Option<JoinHandle<()>>,
}

impl Throttle {
    /// The real one for this PC. It thaws anything a killed wallet left frozen before it does anything else.
    pub fn new() -> Throttle {
        Throttle::with(sys::Programs, PERIOD)
    }

    pub fn with<F: Freezer>(mut f: F, period: Duration) -> Throttle {
        for pid in f.programs() {
            f.thaw(pid); // a wallet that was killed in a rest leaves a program frozen
        }
        let shared = Arc::new((Mutex::new(Shared { pct: 100, stop: false }), Condvar::new()));
        let s = shared.clone();
        let worker = std::thread::Builder::new()
            .name("gpu-work".into())
            .spawn(move || run(f, s, period))
            .ok();
        Throttle { shared, worker }
    }

    /// 100 thaws everything at once; below that the slices start (or change) at the next one.
    pub fn set(&self, pct: u64) {
        let (m, c) = &*self.shared;
        let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
        let pct = pct.clamp(30, 100);
        if g.pct != pct {
            g.pct = pct;
            c.notify_all();
        }
    }

    /// Thaws everything and ends the worker (quitting).
    pub fn release(&mut self) {
        {
            let (m, c) = &*self.shared;
            let mut g = m.lock().unwrap_or_else(|e| e.into_inner());
            g.stop = true;
            c.notify_all();
        }
        if let Some(w) = self.worker.take() {
            let _ = w.join();
        }
    }
}

impl Default for Throttle {
    fn default() -> Self {
        Throttle::new()
    }
}

impl Drop for Throttle {
    fn drop(&mut self) {
        self.release();
    }
}

/// Waits for `d`, or less when something changed. True: stop, or the target changed.
fn wait(shared: &(Mutex<Shared>, Condvar), d: Duration, pct: u64) -> bool {
    let (m, c) = shared;
    let g = m.lock().unwrap_or_else(|e| e.into_inner());
    let (g, _) = c
        .wait_timeout_while(g, d, |s| !s.stop && s.pct == pct)
        .unwrap_or_else(|e| e.into_inner());
    g.stop || g.pct != pct
}

fn run<F: Freezer>(mut f: F, shared: Arc<(Mutex<Shared>, Condvar)>, period: Duration) {
    let mut frozen: Vec<u32> = Vec::new();
    loop {
        let (pct, stop) = {
            let g = shared.0.lock().unwrap_or_else(|e| e.into_inner());
            (g.pct, g.stop)
        };
        for pid in frozen.drain(..) {
            f.thaw(pid);
        }
        if stop {
            return;
        }
        if pct >= 100 {
            wait(&shared, period * 10, 100);
            continue;
        }
        let (run, rest) = slice(pct, period);
        if wait(&shared, run, pct) {
            continue;
        }
        for pid in f.programs() {
            if f.freeze(pid) {
                frozen.push(pid);
            }
        }
        wait(&shared, rest, pct);
    }
}

#[cfg(windows)]
mod sys {
    use super::Freezer;
    use std::ffi::c_void;

    type Handle = *mut c_void;

    #[repr(C)]
    struct Entry {
        size: u32,
        usage: u32,
        pid: u32,
        heap: usize,
        module: u32,
        threads: u32,
        parent: u32,
        base: i32,
        flags: u32,
        exe: [u16; 260],
    }

    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, pid: u32) -> Handle;
        fn Process32FirstW(snap: Handle, e: *mut Entry) -> i32;
        fn Process32NextW(snap: Handle, e: *mut Entry) -> i32;
        fn OpenProcess(access: u32, inherit: i32, pid: u32) -> Handle;
        fn CloseHandle(h: Handle) -> i32;
    }
    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(h: Handle) -> i32;
        fn NtResumeProcess(h: Handle) -> i32;
    }

    const SNAP_PROCESS: u32 = 0x2;
    const SUSPEND_RESUME: u32 = 0x0800;

    /// (pid, parent, lower-case exe name) of every process.
    fn all() -> Vec<(u32, u32, String)> {
        let mut out = Vec::new();
        // SAFETY: a snapshot handle made and closed here; `Entry` is the layout of PROCESSENTRY32W
        unsafe {
            let s = CreateToolhelp32Snapshot(SNAP_PROCESS, 0);
            if s.is_null() || s as isize == -1 {
                return out;
            }
            let mut e: Entry = std::mem::zeroed();
            e.size = std::mem::size_of::<Entry>() as u32;
            let mut ok = Process32FirstW(s, &mut e);
            while ok != 0 {
                let n = e.exe.iter().position(|&c| c == 0).unwrap_or(e.exe.len());
                out.push((
                    e.pid,
                    e.parent,
                    String::from_utf16_lossy(&e.exe[..n]).to_ascii_lowercase(),
                ));
                ok = Process32NextW(s, &mut e);
            }
            CloseHandle(s);
        }
        out
    }

    #[derive(Default)]
    pub struct Programs;

    impl Freezer for Programs {
        fn programs(&mut self) -> Vec<u32> {
            let all = all();
            let mut found: Vec<u32> = all.iter().filter(|p| p.2 == "boinc.exe").map(|p| p.0).collect();
            let mut out = Vec::new();
            let mut i = 0;
            while i < found.len() {
                let parent = found[i];
                for p in all.iter().filter(|p| p.1 == parent && p.0 != parent) {
                    if !found.contains(&p.0) && !p.2.starts_with("boinc") {
                        found.push(p.0);
                        out.push(p.0);
                    }
                }
                i += 1;
            }
            out
        }
        fn freeze(&mut self, pid: u32) -> bool {
            // SAFETY: a handle opened for suspend and resume only, closed here
            unsafe {
                let h = OpenProcess(SUSPEND_RESUME, 0, pid);
                if h.is_null() {
                    return false;
                }
                let ok = NtSuspendProcess(h) >= 0;
                CloseHandle(h);
                ok
            }
        }
        fn thaw(&mut self, pid: u32) {
            // SAFETY: as above
            unsafe {
                let h = OpenProcess(SUSPEND_RESUME, 0, pid);
                if !h.is_null() {
                    NtResumeProcess(h);
                    CloseHandle(h);
                }
            }
        }
    }
}

#[cfg(not(windows))]
mod sys {
    use super::Freezer;

    #[derive(Default)]
    pub struct Programs;

    impl Freezer for Programs {
        fn programs(&mut self) -> Vec<u32> {
            Vec::new()
        }
        fn freeze(&mut self, _: u32) -> bool {
            false
        }
        fn thaw(&mut self, _: u32) {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

    #[derive(Clone, Default)]
    struct Fake {
        frozen: Arc<AtomicBool>,
        freezes: Arc<AtomicU64>,
        thaws: Arc<AtomicU64>,
    }
    impl Freezer for Fake {
        fn programs(&mut self) -> Vec<u32> {
            vec![7]
        }
        fn freeze(&mut self, _: u32) -> bool {
            self.freezes.fetch_add(1, Ordering::SeqCst);
            self.frozen.store(true, Ordering::SeqCst);
            true
        }
        fn thaw(&mut self, _: u32) {
            self.thaws.fetch_add(1, Ordering::SeqCst);
            self.frozen.store(false, Ordering::SeqCst);
        }
    }

    #[test]
    fn a_slice_runs_the_asked_share_of_every_second() {
        let s = Duration::from_millis(1000);
        assert_eq!(slice(100, s), (s, Duration::ZERO));
        assert_eq!(slice(60, s), (Duration::from_millis(600), Duration::from_millis(400)));
        assert_eq!(slice(30, s).0, Duration::from_millis(300));
        assert_eq!(slice(5, s).0, Duration::from_millis(300)); // never below the dial's lowest
        assert_eq!(slice(500, s).1, Duration::ZERO);
    }

    #[test]
    fn nothing_is_frozen_at_100_and_everything_is_thawed_at_quit() {
        let f = Fake::default();
        let mut t = Throttle::with(f.clone(), Duration::from_millis(40));
        std::thread::sleep(Duration::from_millis(150));
        assert_eq!(f.freezes.load(Ordering::SeqCst), 0, "100 percent never freezes");
        t.set(30);
        std::thread::sleep(Duration::from_millis(250));
        assert!(f.freezes.load(Ordering::SeqCst) >= 3, "30 percent freezes in slices");
        // back to 100 at any moment: thawed at once
        t.set(100);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!f.frozen.load(Ordering::SeqCst));
        t.set(30);
        std::thread::sleep(Duration::from_millis(100));
        t.release(); // quit, whatever moment it falls in
        assert!(!f.frozen.load(Ordering::SeqCst));
        let n = f.freezes.load(Ordering::SeqCst);
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(f.freezes.load(Ordering::SeqCst), n, "nothing freezes after quit");
    }

    #[test]
    fn a_wallet_that_starts_thaws_what_a_killed_one_left_frozen() {
        let f = Fake::default();
        f.frozen.store(true, Ordering::SeqCst);
        let t = Throttle::with(f.clone(), Duration::from_millis(40));
        assert!(!f.frozen.load(Ordering::SeqCst));
        drop(t);
    }
}
