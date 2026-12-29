//! Register before startup and consume pending Unix signals in a supervised role.
use super::{RuntimeFailure, ThreadRole, ThreadSupervisor};
use signal_hook::consts::signal::{SIGHUP, SIGINT, SIGTERM};
use signal_hook::iterator::{Handle, Signals};
use std::io;
use std::sync::Arc;

#[must_use = "transfer the registration to the supervisor before serving"]
pub(crate) struct ShutdownSignals(Signals);

impl ShutdownSignals {
    pub(crate) fn register() -> io::Result<Self> {
        Signals::new([SIGINT, SIGTERM, SIGHUP]).map(Self)
    }
}

/// The supervisor wakes the blocked iterator before joining, even on startup
/// failure. Unwinding also closes the wait without choosing an exit status.
pub(super) struct SignalWait(Handle);

impl Drop for SignalWait {
    fn drop(&mut self) {
        self.0.close();
    }
}

impl ThreadSupervisor {
    pub(crate) fn spawn_signal_listener(&mut self, mut signals: ShutdownSignals) -> io::Result<()> {
        if self.signal_wait.is_some() {
            return Err(io::Error::other("shutdown signal listener already started"));
        }
        let wait = SignalWait(signals.0.handle());
        let shutdown = Arc::clone(&self.shutdown);
        self.spawn(
            ThreadRole::SignalListener,
            "shutdown-signals".to_owned(),
            move || {
                // The first observed signal competes in the existing graceful
                // publication transaction. Fatal publication can still supersede it.
                match signals.0.forever().next() {
                    Some(SIGINT) => shutdown.request_graceful(130),
                    Some(SIGTERM) => shutdown.request_graceful(143),
                    Some(SIGHUP) => shutdown.request_graceful(129),
                    None if shutdown.is_requested() => {}
                    _ => {
                        return Err(RuntimeFailure::fatal(format_args!(
                            "unexpected signal listener termination"
                        )));
                    }
                }
                Ok(())
            },
        )?;
        self.signal_wait = Some(wait);
        Ok(())
    }
}
