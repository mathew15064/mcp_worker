//! Native Linux shutdown signal capture for the daemon lifecycle.
//! Install once, before starting owner or transport threads. No signal mask
//! changes: spawned workload executables retain normal SIGINT/SIGTERM behavior.
use crate::{lifecycle::Phase, private_state::NativeLifecycle};
use std::{
    io,
    mem::MaybeUninit,
    sync::atomic::{AtomicBool, Ordering},
};

static INSTALL_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn request_shutdown(_: libc::c_int) {
    // AtomicBool is lock-free on the supported Linux target. Do not allocate,
    // log, take locks, or perform cleanup in the signal handler.
    SHUTDOWN_REQUESTED.store(true, Ordering::Release);
}

/// Process-lifetime shutdown capture. A failed installation is terminal for
/// startup; never replace an existing custom signal handler or retry in place.
pub struct NativeShutdown(());

impl NativeShutdown {
    pub fn install() -> io::Result<Self> {
        if INSTALL_ATTEMPTED.swap(true, Ordering::AcqRel) {
            return Err(io::Error::other("WORKER_SHUTDOWN_ALREADY_INITIALIZED"));
        }
        // SAFETY: query the current thread's signal mask without changing it.
        let mut mask = MaybeUninit::<libc::sigset_t>::uninit();
        let status = unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, std::ptr::null(), mask.as_mut_ptr())
        };
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        // SAFETY: successful pthread_sigmask initialized the mask.
        let mask = unsafe { mask.assume_init() };
        for signal in [libc::SIGINT, libc::SIGTERM] {
            // SAFETY: initialized sigset_t and valid signal numbers.
            if unsafe { libc::sigismember(&mask, signal) } != 0 {
                return Err(io::Error::other("WORKER_SHUTDOWN_SIGNAL_BLOCKED"));
            }
        }
        let previous_interrupt = existing_action(libc::SIGINT)?;
        existing_action(libc::SIGTERM)?;
        // SAFETY: sigaction's zeroed fields are valid once the mask and
        // handler are initialized; no SA_SIGINFO or alternate stack is used.
        let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
        action.sa_sigaction = request_shutdown as *const () as usize;
        if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: both signal numbers and the action are valid.
        if unsafe { libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut()) } != 0 {
            let error = io::Error::last_os_error();
            // Startup must fail even if rollback itself fails.
            if unsafe { libc::sigaction(libc::SIGINT, &previous_interrupt, std::ptr::null_mut()) }
                != 0
            {
                return Err(io::Error::other("WORKER_SHUTDOWN_ROLLBACK_FAILED"));
            }
            return Err(error);
        }
        Ok(Self(()))
    }

    pub fn requested(&self) -> bool {
        SHUTDOWN_REQUESTED.load(Ordering::Acquire)
    }

    /// Drive the existing native owner cleanup on the controller thread.
    /// Never interpret a signal or a direct-handle join as kernel scope drain.
    pub fn poll(&self, lifecycle: &mut NativeLifecycle) -> io::Result<Phase> {
        match lifecycle.phase() {
            Phase::Stopped | Phase::Quarantined => return Ok(lifecycle.phase()),
            _ => {}
        }
        if self.requested() {
            lifecycle.begin_cleanup()?;
        }
        if matches!(lifecycle.phase(), Phase::Cleanup(_)) {
            return lifecycle.poll_cleanup();
        }
        Ok(lifecycle.phase())
    }
}

fn existing_action(signal: libc::c_int) -> io::Result<libc::sigaction> {
    let mut previous = MaybeUninit::<libc::sigaction>::uninit();
    // SAFETY: query disposition into a valid output pointer, without mutation.
    if unsafe { libc::sigaction(signal, std::ptr::null(), previous.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: successful sigaction initialized the output.
    let previous = unsafe { previous.assume_init() };
    if previous.sa_sigaction != libc::SIG_DFL && previous.sa_sigaction != libc::SIG_IGN {
        return Err(io::Error::other("WORKER_SHUTDOWN_HANDLER_ALREADY_SET"));
    }
    Ok(previous)
}
