//! Preserve OS signal identity until the ordinary shutdown transaction consumes it.
//! Unix signal-context work belongs to signal-hook; runtime publication executes
//! on a supervised thread with the same terminal and deadline rules as other roles.
#[cfg(unix)]
use super::ShutdownControllerV1;
#[cfg(unix)]
use crate::authority::clone_shared_owner;
pub(crate) use crate::shutdown_publication::signal_observation::ObservedShutdownSignalV1;
#[cfg(windows)]
pub(crate) use crate::shutdown_publication::signal_observation::install_console_handler;
#[cfg(unix)]
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};
#[cfg(unix)]
use std::{io, mem::ManuallyDrop, sync::Arc};

#[cfg(unix)]
#[must_use = "the prepared signal consumer must be started or explicitly cancelled"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ShutdownSignalTaskV1 {
    signals: ManuallyDrop<Signals>,
    shutdown: ManuallyDrop<Arc<ShutdownControllerV1>>,
}

#[cfg(unix)]
impl ShutdownSignalTaskV1 {
    pub(crate) fn prepare(shutdown: &Arc<ShutdownControllerV1>) -> io::Result<Self> {
        let signals = Signals::new([SIGINT, SIGTERM, SIGHUP])?;
        shutdown
            .signal_handle
            .set(signals.handle())
            .map_err(|_| io::Error::other("shutdown signals registered twice"))?;
        if shutdown.is_requested() {
            signals.handle().close();
        }
        Ok(Self {
            signals: ManuallyDrop::new(signals),
            shutdown: ManuallyDrop::new(clone_shared_owner(shutdown)),
        })
    }

    pub(crate) fn cancel_before_start(self) {
        drop(ManuallyDrop::into_inner(self.signals));
        drop(ManuallyDrop::into_inner(self.shutdown));
    }

    pub(crate) fn execute(mut self) {
        // The first consumed observation wins normal shutdown. Fatal runtime
        // evidence may still supersede it through the existing publication core.
        if let Some(observation) = ObservedShutdownSignalV1::wait(&mut self.signals) {
            self.shutdown.request_signal(observation);
        }
        drop(ManuallyDrop::into_inner(self.signals));
        drop(ManuallyDrop::into_inner(self.shutdown));
    }
}

#[cfg(all(test, unix, not(loom), not(miri)))]
mod tests {
    use super::{ShutdownControllerV1, ShutdownSignalTaskV1};

    #[test]
    fn normal_shutdown_closes_signal_wait_before_or_after_registration() {
        for requested_before_registration in [false, true] {
            let shutdown = ShutdownControllerV1::new(1).unwrap();
            if requested_before_registration {
                shutdown.request_graceful();
            }
            let task = ShutdownSignalTaskV1::prepare(&shutdown).unwrap();
            shutdown.request_graceful();
            assert!(task.signals.handle().is_closed());
            task.execute();
            assert_eq!(shutdown.exit_status(), Some(0));
        }
    }
}
