//! Signal delivery and shutdown publication share the evidence seal. No caller
//! can extract an exit status and recombine it into another terminal decision.
use super::{
    OutcomeStore, SHUTDOWN_GRACEFUL, SHUTDOWN_RUNNING, SHUTDOWN_VALUE_SHIFT, ShutdownPublicationV1,
};
use crate::atomic_core::{AtomicU64Authority, AtomicU64Value};
#[cfg(windows)]
use crate::authority::clone_shared_owner;
#[cfg(any(windows, all(test, unix, not(loom), not(miri))))]
use crate::runtime_support::ShutdownControllerV1;
use pkthere_runtime_profile::GRACEFUL_INTERRUPT_EXIT_CODE_V1;
#[cfg(unix)]
use pkthere_runtime_profile::{GRACEFUL_HANGUP_EXIT_CODE_V1, GRACEFUL_TERMINATION_EXIT_CODE_V1};
#[cfg(unix)]
use signal_hook::{
    consts::signal::{SIGHUP, SIGINT, SIGTERM},
    iterator::Signals,
};
#[cfg(windows)]
use std::{io, sync::Arc};

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ObservedShutdownSignalV1 {
    status: i32,
}

impl ObservedShutdownSignalV1 {
    #[cfg(unix)]
    fn from_received(signal: i32) -> Option<Self> {
        let status = match signal {
            SIGINT => GRACEFUL_INTERRUPT_EXIT_CODE_V1,
            SIGTERM => GRACEFUL_TERMINATION_EXIT_CODE_V1,
            SIGHUP => GRACEFUL_HANGUP_EXIT_CODE_V1,
            _ => return None,
        };
        Some(Self { status })
    }

    #[cfg(unix)]
    pub(crate) fn wait(signals: &mut Signals) -> Option<Self> {
        signals.forever().find_map(Self::from_received)
    }

    #[cfg(all(test, loom, unix))]
    pub(crate) fn observed_for_model(signal: i32) -> Self {
        Self::from_received(signal).expect("modeled delivered shutdown signal")
    }
}

impl<State, Store, Outcome> ShutdownPublicationV1<State, Store, Outcome>
where
    State: AtomicU64Authority + AtomicU64Value,
    Store: OutcomeStore<Outcome>,
    Outcome: Copy,
{
    /// Only this terminal sink can access the observation's private status.
    /// Competing normal requests preserve the first cause; fatal wins over both.
    pub(crate) fn request_signal(&self, observation: ObservedShutdownSignalV1) -> bool {
        let encoded = ((u64::from_ne_bytes(i64::from(observation.status).to_ne_bytes()))
            << SHUTDOWN_VALUE_SHIFT)
            | SHUTDOWN_GRACEFUL;
        self.state.compare_acqrel(SHUTDOWN_RUNNING, encoded).is_ok()
    }
}

#[cfg(windows)]
pub(crate) fn install_console_handler(shutdown: &Arc<ShutdownControllerV1>) -> io::Result<()> {
    let shutdown = clone_shared_owner(shutdown);
    ctrlc::set_handler(move || {
        shutdown.request_signal(ObservedShutdownSignalV1 {
            status: GRACEFUL_INTERRUPT_EXIT_CODE_V1,
        })
    })
    .map_err(|error| io::Error::other(format!("console handler registration failed: {error}")))
}

#[cfg(all(test, unix, not(loom), not(miri)))]
mod tests {
    use super::{ObservedShutdownSignalV1, SIGHUP, SIGINT, SIGTERM, ShutdownControllerV1};

    #[test]
    fn signal_status_keeps_first_normal_cause_and_never_masks_fatal_failure() {
        for first in [SIGINT, SIGTERM, SIGHUP] {
            for next in [SIGINT, SIGTERM, SIGHUP] {
                let shutdown = ShutdownControllerV1::new(1).unwrap();
                shutdown.request_signal(ObservedShutdownSignalV1::from_received(first).unwrap());
                shutdown.request_signal(ObservedShutdownSignalV1::from_received(next).unwrap());
                shutdown.request_graceful();
                assert_eq!(shutdown.exit_status(), Some(128 + first));
                shutdown
                    .runtime_fatal_publisher()
                    .publish_failure_static("failure during shutdown");
                assert_eq!(shutdown.exit_status(), Some(1));
                shutdown.request_signal(ObservedShutdownSignalV1::from_received(next).unwrap());
                assert_eq!(shutdown.exit_status(), Some(1));
            }
            let shutdown = ShutdownControllerV1::new(1).unwrap();
            shutdown.request_graceful();
            shutdown.request_signal(ObservedShutdownSignalV1::from_received(first).unwrap());
            assert_eq!(shutdown.exit_status(), Some(0));
        }
        assert!(ObservedShutdownSignalV1::from_received(libc::SIGUSR1).is_none());
    }
}
