//! Process-level hardening called once early in `main` before any sensitive
//! data is loaded into the address space.
//!
//! Defenses installed (best-effort; per-call failures are silent and do
//! not abort the program — the user-facing disclaimer already frames the
//! corresponding host-OS risks):
//!
//! - **Disable core dumps** (`RLIMIT_CORE = 0`). A crash will not write a
//!   file containing the entire heap (which would include live private
//!   keys / passwords).
//! - **Disable ptrace by non-privileged peers** (`PR_SET_DUMPABLE = 0` on
//!   Linux; `PT_DENY_ATTACH` on macOS). Stops a coresident process running
//!   as the same user from attaching to read this process's memory via
//!   `/proc/<pid>/mem` or `task_for_pid`.
//! - **`mlockall(MCL_CURRENT | MCL_FUTURE)`** as a best-effort full-process
//!   memory lock. If `RLIMIT_MEMLOCK` is too small, this fails silently
//!   and the per-buffer `LockedPages` guards used at encrypt/decrypt
//!   sites still pin the small secret regions selectively.
//!
//! What this does **not** do:
//! - It does not stop a privileged attacker (root / kernel exploit).
//! - It does not encrypt swap or paged-out memory.
//! - It does not protect against a keylogger watching the user's keystrokes.
//!
//! The companion measure (terminal restoration on panic) lives in
//! `src/app.rs::install_panic_hook` so it is colocated with the
//! ratatui/crossterm setup.

/// Install all available hardening on this OS. Best-effort: per-call
/// failures are silent (no stderr, no in-app warning) — the disclaimer
/// already covers the user-facing risk framing for the cases this
/// guards against.
pub fn install() {
    disable_core_dumps();
    deny_debugger_attach();
    lock_memory_best_effort();
}

fn disable_core_dumps() {
    // setrlimit(RLIMIT_CORE, {0, 0}) — applies on Linux, macOS, BSDs.
    #[cfg(unix)]
    unsafe {
        let lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        let _ = libc::setrlimit(libc::RLIMIT_CORE, &lim);
    }
}

fn deny_debugger_attach() {
    #[cfg(target_os = "linux")]
    unsafe {
        // PR_SET_DUMPABLE = 0 → the process is not dumpable; ptrace by a
        // non-privileged process running as the same user is refused, and
        // the kernel will not produce a core dump on signal.
        const PR_SET_DUMPABLE: libc::c_int = 4;
        let _ = libc::prctl(PR_SET_DUMPABLE, 0u64, 0u64, 0u64, 0u64);
    }

    #[cfg(target_os = "macos")]
    unsafe {
        // ptrace(PT_DENY_ATTACH, 0, 0, 0) — refuses any future ptrace
        // attach to this process.
        const PT_DENY_ATTACH: libc::c_int = 31;
        let _ = libc::ptrace(PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0);
    }

    // Other OSes: no portable equivalent. This is fine; the rest of the
    // hardening (RLIMIT_CORE, panic hook, zeroize) still applies.
}

/// Best-effort `mlockall(MCL_CURRENT | MCL_FUTURE)` to prevent the
/// kernel from paging the process's address space out to swap. Pages
/// holding live private keys / passwords therefore can't be persisted
/// to disk via swap or hibernation.
///
/// Failure mode: on a typical Linux distribution the per-process
/// `RLIMIT_MEMLOCK` is far too small to cover the full process
/// (the Argon2id KDF alone needs ~256 MB), so this call returns
/// `EAGAIN`. We silently fall back to the per-buffer `LockedPages`
/// guards used at encrypt/decrypt sites, which lock only the few KB
/// containing the secret and succeed under the default limit. Users
/// who want full-process swap immunity can run with `ulimit -l
/// unlimited`, raise the limit in `/etc/security/limits.conf`, or
/// grant the binary the capability via `setcap cap_ipc_lock+ep`.
fn lock_memory_best_effort() {
    #[cfg(unix)]
    unsafe {
        let flags = libc::MCL_CURRENT | libc::MCL_FUTURE;
        let _ = libc::mlockall(flags);
    }
}

/// RAII guard that calls `mlock()` on the pages backing `slice` when
/// constructed and `munlock()` on drop. Failures are silent; the goal is
/// best-effort defense in depth, not gating the operation.
///
/// Use this for individual secret buffers — passwords, derived AEAD keys,
/// decrypted plaintext. Unlike `mlockall(MCL_CURRENT | MCL_FUTURE)`, which
/// has to lock the whole address space and therefore fails under default
/// `RLIMIT_MEMLOCK` (Argon2's 256 MiB working set alone exceeds the
/// 64 KiB default), `LockedPages` locks only the pages covering the
/// passed slice, which is typically a few KB and well within the default
/// limit.
///
/// The guard does not retain a borrow on the slice — it captures only
/// the slice's address and length at construction time, so the caller
/// remains free to mutate (and zeroize) the underlying buffer while the
/// guard is alive. If the buffer is freed before the guard is dropped,
/// the kernel auto-unlocks the freed pages and our `munlock` becomes a
/// silent no-op (returns `ENOMEM`, which we ignore). Reallocations of a
/// `Vec` to a different address have the same harmless outcome.
pub struct LockedPages {
    addr: *const libc::c_void,
    len: usize,
    locked: bool,
}

impl LockedPages {
    pub fn lock(slice: &[u8]) -> Self {
        if slice.is_empty() {
            return Self {
                addr: std::ptr::null(),
                len: 0,
                locked: false,
            };
        }
        #[cfg(unix)]
        {
            let addr = slice.as_ptr() as *const libc::c_void;
            let rc = unsafe { libc::mlock(addr, slice.len()) };
            return Self {
                addr,
                len: slice.len(),
                locked: rc == 0,
            };
        }
        #[cfg(not(unix))]
        Self {
            addr: std::ptr::null(),
            len: 0,
            locked: false,
        }
    }
}

impl Drop for LockedPages {
    fn drop(&mut self) {
        #[cfg(unix)]
        if self.locked {
            unsafe {
                libc::munlock(self.addr, self.len);
            }
        }
    }
}

