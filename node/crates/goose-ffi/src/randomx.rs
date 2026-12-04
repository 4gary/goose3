//! RandomX v1.2.1, light mode (256 MiB cache, no 2 GiB dataset), as `chain/randomx.py` uses it for
//! block verification.
//!
//! Thread-safety, as RandomX documents it:
//! * a [`Cache`] is read-only once built, so it can be shared between threads (`Send + Sync`);
//! * a [`Vm`] holds a mutable scratchpad and must be used by one thread at a time: it is `Send`
//!   (it can be moved to another thread) but not `Sync`. Make one `Vm` per thread.

use std::ffi::c_void;
use std::marker::PhantomData;
use std::os::raw::c_int;
use std::sync::Arc;

mod sys {
    use super::*;
    extern "C" {
        pub fn randomx_get_flags() -> c_int;
        pub fn randomx_alloc_cache(flags: c_int) -> *mut c_void;
        pub fn randomx_init_cache(cache: *mut c_void, key: *const c_void, key_size: usize);
        pub fn randomx_release_cache(cache: *mut c_void);
        pub fn randomx_create_vm(flags: c_int, cache: *mut c_void, dataset: *mut c_void) -> *mut c_void;
        pub fn randomx_destroy_vm(vm: *mut c_void);
        pub fn randomx_calculate_hash(vm: *mut c_void, input: *const c_void, len: usize, out: *mut c_void);
    }
}

/// RandomX flag bits (`randomx_flags` in `randomx.h`).
pub mod flag {
    pub const LARGE_PAGES: u32 = 1;
    pub const HARD_AES: u32 = 2;
    pub const FULL_MEM: u32 = 4;
    pub const JIT: u32 = 8;
}

/// Flags the CPU supports (JIT, hardware AES, Argon2 SIMD) minus large pages: the same as
/// `BASE_FLAGS` in `chain/randomx.py`. Probed at run time, so one binary suits any x86-64 CPU.
pub fn recommended_flags() -> u32 {
    // SAFETY: takes no arguments, only reads CPU feature bits.
    let f = unsafe { sys::randomx_get_flags() } as u32;
    f & !flag::LARGE_PAGES
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// `randomx_alloc_cache` returned null (no memory, or an unsupported flag such as JIT).
    Cache,
    /// `randomx_create_vm` returned null.
    Vm,
    /// Full-memory mode is not part of this crate yet.
    FullMemUnsupported,
}

struct RawCache(*mut c_void);
// SAFETY: after `randomx_init_cache` the cache is never written again; RandomX VMs only read it.
unsafe impl Send for RawCache {}
unsafe impl Sync for RawCache {}
impl Drop for RawCache {
    fn drop(&mut self) {
        // SAFETY: the pointer came from `randomx_alloc_cache`, is non-null and is released once.
        unsafe { sys::randomx_release_cache(self.0) }
    }
}

/// A light-mode cache for one key. Cheap to clone (shared); freed when the last clone and
/// the last [`Vm`] made from it are gone.
#[derive(Clone)]
pub struct Cache {
    raw: Arc<RawCache>,
    flags: u32,
}

impl Cache {
    /// Build the cache for `key` (about 0.2 to 2 s, 256 MiB). `flags` should come from
    /// [`recommended_flags`]; `FULL_MEM` and `LARGE_PAGES` are refused/ignored here.
    pub fn new(flags: u32, key: &[u8]) -> Result<Cache, Error> {
        if flags & flag::FULL_MEM != 0 {
            return Err(Error::FullMemUnsupported);
        }
        let flags = flags & !flag::LARGE_PAGES;
        // SAFETY: plain allocation; null is checked below.
        let p = unsafe { sys::randomx_alloc_cache(flags as c_int) };
        if p.is_null() {
            return Err(Error::Cache);
        }
        let raw = RawCache(p); // from here on Drop releases it
                               // SAFETY: `p` is a live cache, `key` is a valid slice of `key.len()` bytes.
        unsafe { sys::randomx_init_cache(p, key.as_ptr().cast(), key.len()) };
        Ok(Cache {
            raw: Arc::new(raw),
            flags,
        })
    }
}

/// A RandomX virtual machine bound to one [`Cache`]. `Send`, not `Sync`.
pub struct Vm {
    raw: *mut c_void,
    _cache: Cache, // keeps the cache alive for as long as the VM points at it
    _not_sync: PhantomData<std::cell::Cell<()>>,
}

// SAFETY: a VM owns its scratchpad and only reads the (Sync) cache, so moving it to another
// thread is fine. It is not Sync: `hash` needs `&mut self` and `Cell` in `_not_sync` makes
// the compiler enforce that.
unsafe impl Send for Vm {}

impl Vm {
    /// `flags` is usually the same value the cache was built with.
    pub fn new(cache: &Cache, flags: u32) -> Result<Vm, Error> {
        let flags = (flags & !flag::LARGE_PAGES) & !flag::FULL_MEM;
        // SAFETY: the cache pointer is live (we hold an Arc); no dataset in light mode.
        let vm = unsafe { sys::randomx_create_vm(flags as c_int, cache.raw.0, std::ptr::null_mut()) };
        if vm.is_null() {
            return Err(Error::Vm);
        }
        Ok(Vm {
            raw: vm,
            _cache: cache.clone(),
            _not_sync: PhantomData,
        })
    }

    /// Same flags the cache was made with.
    pub fn from_cache(cache: &Cache) -> Result<Vm, Error> {
        Vm::new(cache, cache.flags)
    }

    pub fn hash(&mut self, input: &[u8]) -> [u8; 32] {
        let mut out = [0u8; 32];
        // SAFETY: `self.raw` is a live VM (exclusive access via &mut), `input` is a valid slice,
        // `out` has the 32 bytes RandomX writes.
        unsafe { sys::randomx_calculate_hash(self.raw, input.as_ptr().cast(), input.len(), out.as_mut_ptr().cast()) };
        out
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        // SAFETY: non-null, from `randomx_create_vm`, destroyed once. The cache outlives it
        // because `_cache` is dropped after this runs.
        unsafe { sys::randomx_destroy_vm(self.raw) }
    }
}
