//! The BOINC client that comes with the wallet (Windows): where its files are, what they must be, how it is
//! started and how it ends. See UI-CONTRACT.md ("Science") and node/docs/BOINC.md.
//!
//! - `boinc.exe` (the client) and `boinccmd.exe` (its own command-line tool) sit in the `boinc` folder beside
//!   the wallet. The wallet runs them only if both are exactly the pinned official BOINC files (SHA-256,
//!   `node/tools/boinc-pins.json`), checked again just before every start.
//! - The client has its own data folder and its own control port. It never touches a BOINC the person
//!   installed (`C:\Program Files\BOINC`, `C:\ProgramData\BOINC`).
//! - It is started hidden, with the PC's name and address kept from the project's server, and no contact
//!   with BOINC's reference site. Its settings are written by the wallet into its own folder: the CPU is
//!   never used (the wallet sets the CPU mode to "never"), GPU science follows the wallet's switch only.
//! - It ends with the wallet, even when the wallet is killed: on Windows the client belongs to a job object
//!   that ends it when the wallet's last handle to the job closes.
//!
//! - The wallet talks to it over its control port (BOINC's GUI RPC on 127.0.0.1:31428) with a password the
//!   wallet makes itself, fresh before every start, and writes into the client's own folder for the client to
//!   load. The wallet never reads a BOINC password file (its own or any other BOINC's): it already holds the
//!   one it wrote, in memory only. So a BOINC installed on the PC, or one left over in `C:\ProgramData\BOINC`
//!   with its own password, cannot get in the way.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

/// The bundled client's control port (the goosecoin-2 wallet's bundled BOINC uses 31418; BOINC's own is 31416).
pub const PORT: u16 = 31428;

/// SHA-256 of the pinned official BOINC 8.2.11 files; the same numbers as `node/tools/boinc-pins.json`
/// (a test compares them).
pub const BOINC_EXE_SHA256: &str = "a128537e55b82df661d09d982e74691eba59c306a4e3212a0ffa2eab7aad978d";
pub const BOINCCMD_EXE_SHA256: &str = "fd04449c587817c4fc7240cd88117fe3680ff226f2f928fa86987d24b986b413";

/// The client's global settings, as the wallet wants them (written before every start). Science runs on the
/// GPU only: BOINC may use one CPU core at most (1% rounds down to BOINC's floor of one), which feeds the GPU,
/// and the wallet ends any task that would compute on the CPU (`science.rs`, `Watch::cpu_guard`). The wallet's
/// own switch is the only authority over the GPU, so BOINC's own holds for "computer in use", "on battery" and
/// "CPU busy" (the wallet's own mining keeps the CPU busy) are off; science keeps to 15 GB of disk.
const GLOBAL_PREFS_OVERRIDE: &str = "<global_preferences>\n  <run_if_user_active>1</run_if_user_active>\n  \
    <run_gpu_if_user_active>1</run_gpu_if_user_active>\n  <run_on_batteries>1</run_on_batteries>\n  \
    <max_ncpus_pct>1</max_ncpus_pct>\n  <niu_max_ncpus_pct>1</niu_max_ncpus_pct>\n  \
    <suspend_cpu_usage>0</suspend_cpu_usage>\n  <niu_suspend_cpu_usage>0</niu_suspend_cpu_usage>\n  \
    <work_buf_min_days>0.1</work_buf_min_days>\n  \
    <work_buf_additional_days>0.25</work_buf_additional_days>\n  <disk_max_used_gb>15</disk_max_used_gb>\n  \
    <disk_min_free_gb>5</disk_min_free_gb>\n</global_preferences>\n";

/// The file the client loads its control password from at its start. The wallet only ever WRITES it (its own
/// password, into its own client's folder); nothing in the wallet reads it.
const AUTH_FILE: &str = "gui_rpc_auth.cfg";

/// A fresh control password for one start of the client: 32 hex characters (128 random bits), like BOINC's own.
fn new_password() -> Result<Zeroizing<String>, String> {
    let r = Zeroizing::new(goose_wallet::keys::random32().map_err(|e| format!("cannot make the science client's password: {e}"))?);
    Ok(Zeroizing::new(goose_update::hex(&r[..16])))
}

/// Writes the client's control password into its folder (replacing any earlier one), readable by this
/// account only.
fn write_password(dir: &Path, pw: &str) -> Result<(), String> {
    write_password_with(dir, pw, |p| std::fs::remove_file(p))
}

/// `write_password`, with the remove of the old file given (a test makes it fail the way Windows can).
///
/// A new file is made where it can be, so an old one's permissions are not kept. On Windows the old one cannot
/// always be removed: a program that has it open (a virus scan, the search indexer, a client that is still ending)
/// stops a remove but not a write. A new file then meets the old one ("The file exists", os error 80), so the old
/// file is written over in place instead: a plain file only (never through a link), its read-only mark taken off
/// and, on Unix, made this account's only. When that fails too, the words say why, not just that a file exists.
fn write_password_with(dir: &Path, pw: &str, remove: impl Fn(&Path) -> std::io::Result<()>) -> Result<(), String> {
    use std::io::{ErrorKind, Write};
    let path = dir.join(AUTH_FILE);
    let words = |e: &dyn std::fmt::Display| format!("cannot write the science client's password: {e}");
    let gone = match remove(&path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Some(e),
        _ => None,
    };
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    let mut f = match o.open(&path) {
        Ok(f) => f,
        // Windows: a file whose remove is still waiting on a program that has it open answers "access denied"
        Err(e) if e.kind() == ErrorKind::AlreadyExists || (gone.is_some() && e.kind() == ErrorKind::PermissionDenied) => over_old(&path).map_err(|e2| {
            let why = gone.as_ref().map(|g| format!(" ({g})")).unwrap_or_default();
            words(&format!("the old one could not be removed{why} or written over ({e2})"))
        })?,
        Err(e) => return Err(words(&e)),
    };
    f.write_all(pw.as_bytes()).map_err(|e| words(&e))?;
    f.set_len(pw.len() as u64).map_err(|e| words(&e))
}

/// The old password file, opened to be written over (emptied first): only a plain file, never a link or a folder.
fn over_old(path: &Path) -> std::io::Result<std::fs::File> {
    let m = std::fs::symlink_metadata(path)?;
    if !m.file_type().is_file() {
        return Err(std::io::Error::other("it is not a plain file"));
    }
    let mut perm = m.permissions();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        perm.set_mode(0o600);
    }
    #[cfg(not(unix))]
    #[allow(clippy::permissions_set_readonly_false)]
    perm.set_readonly(false);
    std::fs::set_permissions(path, perm)?;
    std::fs::OpenOptions::new().write(true).truncate(true).open(path)
}

const CC_CONFIG: &str = "<cc_config>\n  <options>\n    <dont_contact_ref_site>1</dont_contact_ref_site>\n  \
    </options>\n</cc_config>\n";

/// The bundled client: its two programs and its data folder.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub boinc: PathBuf,
    /// BOINC's command-line tool, shipped and checked with the client; the wallet itself talks to the port.
    pub boinccmd: PathBuf,
    /// The client's data folder.
    pub data: PathBuf,
    /// Whether the two programs are checked against the pinned hashes (always, except in tests).
    check: bool,
}

fn sha_hex(path: &Path) -> Option<String> {
    let bytes = std::fs::read(path).ok()?;
    Some(goose_update::hex(&goose_update::sha256(&bytes)))
}

impl Bundle {
    /// The wallet's own BOINC, if this build comes with one: Windows, with the `boinc` folder beside the
    /// program holding exactly the pinned files. Anything else is "no bundle" (the installed BOINC is used).
    pub fn find() -> Option<Bundle> {
        if !cfg!(windows) {
            return None;
        }
        let dir = std::env::current_exe().ok()?.parent()?.join("boinc");
        let b = Bundle { boinc: dir.join("boinc.exe"), boinccmd: dir.join("boinccmd.exe"), data: data_dir()?, check: true };
        // a folder that is there but wrong is still the bundle (its start refuses it with words): the wallet must
        // never fall back to driving a BOINC the person installed
        dir.is_dir().then_some(b)
    }

    /// Stand-ins for the real programs (tests): not checked against the pinned hashes.
    pub fn at(boinc: PathBuf, boinccmd: PathBuf, data: PathBuf) -> Bundle {
        Bundle { boinc, boinccmd, data, check: false }
    }

    /// A bundle of these programs that IS checked against the pinned hashes (a test of the check itself).
    pub fn find_checked_for_test(boinc: PathBuf, boinccmd: PathBuf, data: PathBuf) -> Bundle {
        Bundle { boinc, boinccmd, data, check: true }
    }

    /// Both programs are the pinned ones (always true for a test bundle).
    pub fn verify(&self) -> Result<(), String> {
        if !self.check {
            return Ok(());
        }
        for (p, want) in [(&self.boinc, BOINC_EXE_SHA256), (&self.boinccmd, BOINCCMD_EXE_SHA256)] {
            match sha_hex(p) {
                Some(h) if h == want => {}
                Some(_) => return Err(format!("{} is not the BOINC file this wallet was made for", p.display())),
                None => return Err(format!("{} cannot be read", p.display())),
            }
        }
        Ok(())
    }

    /// Writes the wallet's settings for the client into its folder (never anything of the person's: this folder
    /// is the wallet's own), with `pw` as the control password the client loads when it starts.
    fn prepare(&self, pw: &str) -> Result<(), String> {
        std::fs::create_dir_all(&self.data).map_err(|e| format!("cannot make the science folder: {e}"))?;
        for (name, text) in [("global_prefs_override.xml", GLOBAL_PREFS_OVERRIDE), ("cc_config.xml", CC_CONFIG)] {
            std::fs::write(self.data.join(name), text).map_err(|e| format!("cannot write {name}: {e}"))?;
        }
        write_password(&self.data, pw)
    }

    /// Starts the client, hidden, with its own folder, port and a new control password. It does not wait for it.
    pub fn start(&self) -> Result<Proc, String> {
        self.verify()?;
        let password = Arc::new(new_password()?);
        self.prepare(&password)?;
        let mut cmd = Command::new(&self.boinc);
        cmd.arg("--dir")
            .arg(&self.data)
            .arg("--gui_rpc_port")
            .arg(PORT.to_string())
            // another BOINC on this PC (its own service) must not stop this one from starting
            .arg("--allow_multiple_clients")
            // this PC's name and local address stay off the project's server; no project list or version fetch
            .arg("--suppress_net_info")
            .arg("--no_info_fetch")
            .arg("--redirectio")
            .current_dir(&self.data)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(0x0800_0000 | 0x0000_0200); // no window, own process group
        }
        let child = cmd.spawn().map_err(|e| format!("BOINC would not start: {e}"))?;
        let tied = job::tie(&child);
        Ok(Proc { child, started: Instant::now(), tied, quit_asked: None, password })
    }
}

/// The client's data folder: `%LOCALAPPDATA%\GOOSECOIN-3\science` (not in the roaming folder: it holds gigabytes
/// that must not follow a person around a domain).
fn data_dir() -> Option<PathBuf> {
    std::env::var_os("LOCALAPPDATA").map(|a| PathBuf::from(a).join("GOOSECOIN-3").join("science"))
}

/// A client this wallet started.
pub struct Proc {
    child: Child,
    pub started: Instant,
    /// Whether the client belongs to the wallet's job object (it then ends with the wallet whatever happens).
    pub tied: bool,
    /// When the client was last asked to exit.
    pub quit_asked: Option<Instant>,
    /// The control password this start of the client was given (held in memory only, wiped when dropped).
    password: Arc<Zeroizing<String>>,
}

impl Proc {
    /// The control password this client was started with.
    pub fn password(&self) -> Arc<Zeroizing<String>> {
        self.password.clone()
    }

    pub fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    /// The client's process number while it runs (the GPU work dial looks only below it).
    pub fn pid(&mut self) -> Option<u32> {
        self.running().then(|| self.child.id())
    }

    pub fn kill(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Waits up to `t` for the client to end; true if it has.
    pub fn wait_for(&mut self, t: Duration) -> bool {
        let end = Instant::now() + t;
        while self.running() {
            if Instant::now() >= end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        true
    }
}

impl Drop for Proc {
    /// A wallet that lets go of the client (a bug, a panic) does not leave it running.
    fn drop(&mut self) {
        if self.running() {
            self.kill();
        }
    }
}

#[cfg(windows)]
mod job {
    //! One job object for the wallet: a client in it ends when the wallet's process ends, however it ends.
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::sync::OnceLock;

    type Handle = *mut std::ffi::c_void;

    #[repr(C)]
    struct BasicLimits {
        per_process_user_time: i64,
        per_job_user_time: i64,
        limit_flags: u32,
        min_working_set: usize,
        max_working_set: usize,
        active_process_limit: u32,
        affinity: usize,
        priority_class: u32,
        scheduling_class: u32,
    }

    #[repr(C)]
    struct IoCounters([u64; 6]);

    #[repr(C)]
    struct ExtendedLimits {
        basic: BasicLimits,
        io: IoCounters,
        process_memory_limit: usize,
        job_memory_limit: usize,
        peak_process_memory: usize,
        peak_job_memory: usize,
    }

    #[cfg(target_pointer_width = "64")]
    const _: () = assert!(std::mem::size_of::<ExtendedLimits>() == 144);

    extern "system" {
        fn CreateJobObjectW(attributes: *mut std::ffi::c_void, name: *const u16) -> Handle;
        fn SetInformationJobObject(job: Handle, class: i32, info: *mut std::ffi::c_void, len: u32) -> i32;
        fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    }

    struct Job(Handle);
    // SAFETY: a kernel handle, used only through the calls below
    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    static JOB: OnceLock<Option<Job>> = OnceLock::new();

    fn job() -> Option<&'static Job> {
        JOB.get_or_init(|| {
            // SAFETY: plain system calls on a handle made here; the handle is never closed, so the job lives
            // as long as the wallet and ends its processes (KILL_ON_JOB_CLOSE) when the wallet ends
            unsafe {
                let h = CreateJobObjectW(std::ptr::null_mut(), std::ptr::null());
                if h.is_null() {
                    return None;
                }
                let mut info: ExtendedLimits = std::mem::zeroed();
                info.basic.limit_flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
                let ok = SetInformationJobObject(
                    h,
                    9, // JobObjectExtendedLimitInformation
                    &mut info as *mut ExtendedLimits as *mut std::ffi::c_void,
                    std::mem::size_of::<ExtendedLimits>() as u32,
                );
                if ok == 0 {
                    return None;
                }
                Some(Job(h))
            }
        })
        .as_ref()
    }

    /// Puts the client into the wallet's job; false if that did not work (the wallet then stops it itself).
    pub fn tie(child: &Child) -> bool {
        let Some(j) = job() else { return false };
        // SAFETY: both handles are valid; the process handle belongs to `child`
        unsafe { AssignProcessToJobObject(j.0, child.as_raw_handle() as Handle) != 0 }
    }
}

#[cfg(not(windows))]
mod job {
    pub fn tie(_: &std::process::Child) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The hashes in the code are the pinned ones in the tools' file.
    #[test]
    fn the_pinned_hashes_are_the_tools_pins() {
        let pins = include_str!("../../../tools/boinc-pins.json");
        for (name, sha) in [("boinc.exe", BOINC_EXE_SHA256), ("boinccmd.exe", BOINCCMD_EXE_SHA256)] {
            let at = pins.find(&format!("\"{name}\"")).expect(name);
            assert!(pins[at..].find(sha).is_some_and(|i| i < 200), "{name}: {sha} is not its pin");
        }
    }

    #[test]
    fn only_the_pinned_files_are_run() {
        let dir = std::env::temp_dir().join(format!("goose-bundle-check-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("boinc.exe"), b"not boinc").unwrap();
        std::fs::write(dir.join("boinccmd.exe"), b"not boinccmd").unwrap();
        let b = Bundle { boinc: dir.join("boinc.exe"), boinccmd: dir.join("boinccmd.exe"), data: dir.join("data"), check: true };
        assert!(b.verify().unwrap_err().contains("not the BOINC file"));
        assert!(b.start().is_err());
        assert!(!dir.join("data").exists(), "nothing is written for a client that will not run");
        let missing = Bundle { boinc: dir.join("none.exe"), ..b.clone() };
        assert!(missing.verify().unwrap_err().contains("cannot be read"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_wallets_settings_for_the_client_are_written_into_its_own_folder_only() {
        let dir = std::env::temp_dir().join(format!("goose-bundle-prep-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let b = Bundle::at(dir.join("a"), dir.join("b"), dir.join("data"));
        std::fs::create_dir_all(dir.join("data")).unwrap();
        std::fs::write(dir.join("data").join(AUTH_FILE), "AN-OLD-PASSWORD").unwrap();
        let pw = new_password().unwrap();
        assert!(pw.len() == 32 && pw.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(*pw, *new_password().unwrap());
        b.prepare(&pw).unwrap();
        // test side only: the stand-in for the client is what loads this file
        assert_eq!(std::fs::read_to_string(dir.join("data").join(AUTH_FILE)).unwrap(), *pw, "the old password is replaced");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("data").join(AUTH_FILE)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "the password file is this account's only");
        }
        let prefs = std::fs::read_to_string(dir.join("data/global_prefs_override.xml")).unwrap();
        assert!(prefs.contains("<disk_max_used_gb>15</disk_max_used_gb>") && prefs.contains("<run_gpu_if_user_active>1<"));
        assert!(prefs.contains("<max_ncpus_pct>1<") && prefs.contains("<niu_max_ncpus_pct>1<") && prefs.contains("<niu_suspend_cpu_usage>0<"));
        assert!(std::fs::read_to_string(dir.join("data/cc_config.xml")).unwrap().contains("<dont_contact_ref_site>1<"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The bug of wallet 1.4.0 on Windows: the old password file could not be removed (a program had it open), so
    /// a new one met it and the client never started ("The file exists", os error 80). It is written over instead.
    #[test]
    fn an_old_password_file_that_cannot_be_removed_is_written_over() {
        let dir = std::env::temp_dir().join(format!("goose-bundle-pw-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(AUTH_FILE);
        // longer than a password, and read-only: what is left of it must not show past the new one
        std::fs::write(&path, "AN-OLD-PASSWORD-THAT-IS-LONGER-THAN-THE-NEW-ONE-0123456789").unwrap();
        let mut ro = std::fs::metadata(&path).unwrap().permissions();
        ro.set_readonly(true);
        std::fs::set_permissions(&path, ro).unwrap();
        let in_use = |_: &Path| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "in use"));
        let pw = new_password().unwrap();
        write_password_with(&dir, &pw, in_use).unwrap();
        // test side only: no real password is ever here
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *pw);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        // the next start, the same again: never an error for a file that is already there
        let pw2 = new_password().unwrap();
        write_password_with(&dir, &pw2, in_use).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *pw2);
        // and the ordinary way still makes a new file
        let pw3 = new_password().unwrap();
        write_password(&dir, &pw3).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *pw3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Something in the way that is not a plain file is never written through, and the words say why.
    #[test]
    fn a_password_path_that_is_not_a_plain_file_is_refused_in_words() {
        let dir = std::env::temp_dir().join(format!("goose-bundle-pw-odd-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(AUTH_FILE).join("inside")).unwrap();
        let e = write_password(&dir, "0123").unwrap_err();
        assert!(e.contains("could not be removed") && e.contains("not a plain file"), "{e}");
        #[cfg(unix)]
        {
            let d2 = dir.join("linked");
            std::fs::create_dir_all(&d2).unwrap();
            std::fs::write(dir.join("target"), "NOT-THE-WALLETS").unwrap();
            std::os::unix::fs::symlink(dir.join("target"), d2.join(AUTH_FILE)).unwrap();
            let in_use = |_: &Path| Err(std::io::Error::new(std::io::ErrorKind::PermissionDenied, "in use"));
            let e = write_password_with(&d2, "0123", in_use).unwrap_err();
            assert!(e.contains("not a plain file"), "{e}");
            assert_eq!(std::fs::read_to_string(dir.join("target")).unwrap(), "NOT-THE-WALLETS", "never written through a link");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Windows, for real: another program holds the old file open the way C's fopen does (others may read and
    /// write, not delete), so it cannot be removed and a new one meets it (os error 80). It is written over.
    #[cfg(windows)]
    #[test]
    fn on_windows_a_password_file_held_open_by_another_program_is_written_over() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = std::env::temp_dir().join(format!("goose-bundle-pw-held-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(AUTH_FILE);
        std::fs::write(&path, "AN-OLD-PASSWORD-THAT-IS-LONGER-THAN-THE-NEW-ONE-0123456789").unwrap();
        // FILE_SHARE_READ | FILE_SHARE_WRITE, no FILE_SHARE_DELETE
        let held = std::fs::OpenOptions::new().read(true).share_mode(0x1 | 0x2).open(&path).unwrap();
        assert!(std::fs::remove_file(&path).is_err(), "the held file cannot be removed (the bug's start)");
        let pw = new_password().unwrap();
        write_password(&dir, &pw).unwrap();
        drop(held);
        // test side only: no real password is ever here
        assert_eq!(std::fs::read_to_string(&path).unwrap(), *pw);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
