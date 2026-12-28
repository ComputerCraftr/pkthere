use crate::authority::AuditedOperationScope;
use crate::authority::OperationId::FatalPublication;
use crate::authority::emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::runtime_fatal_emergency_failure_code;
#[cfg(test)]
use crate::authority::upgrade_shared_owner;
pub(super) fn begin_fatal_publication_scope() -> Option<AuditedOperationScope> {
    let scope = AuditedOperationScope::enter(FatalPublication);
    if scope.is_err() {
        #[cfg(not(test))]
        latch_emergency_failure_code(runtime_fatal_emergency_failure_code(1));
    }
    scope.ok()
}

pub(super) const fn decode_exit_status(state: u64) -> Option<i32> {
    match state & super::SHUTDOWN_KIND_MASK {
        super::SHUTDOWN_RUNNING => None,
        super::SHUTDOWN_GRACEFUL => {
            Some(i32::try_from(super::decode_shutdown_value(state)).unwrap_or(1))
        }
        super::SHUTDOWN_FATAL_PUBLISHING | super::SHUTDOWN_FATAL_PUBLISHED => Some(1),
        _ => Some(1),
    }
}

pub(crate) fn register_shutdown_controller(
    shutdown: &std::sync::Arc<super::ShutdownControllerV1>,
) -> std::io::Result<()> {
    super::ACTIVE_SHUTDOWN
        .set(std::sync::Arc::downgrade(shutdown))
        .map_err(|_| std::io::Error::other("runtime shutdown controller was registered twice"))
}

#[inline]
pub(crate) fn process_shutdown_requested() -> bool {
    if emergency_failure_code() != 0 {
        return true;
    }
    #[cfg(not(test))]
    return super::PROCESS_SHUTDOWN_REQUESTED.is_requested();
    #[cfg(test)]
    return super::ACTIVE_SHUTDOWN
        .get()
        .and_then(upgrade_shared_owner)
        .is_some_and(|shutdown| shutdown.is_requested());
}

#[cfg(not(test))]
#[track_caller]
pub(crate) fn fatal_invariant_or_shutdown(arguments: std::fmt::Arguments<'_>) -> ! {
    super::publish_process_fatal(arguments);
    stop_failing_thread()
}

#[cfg(not(test))]
#[track_caller]
pub(crate) fn fatal_invariant_or_shutdown_static(message: &'static str) -> ! {
    super::publish_process_fatal_static(message);
    stop_failing_thread()
}

#[cfg(test)]
#[track_caller]
pub(crate) fn fatal_invariant_or_shutdown(arguments: std::fmt::Arguments<'_>) -> ! {
    super::publish_process_fatal(arguments);
    panic!("{arguments}")
}

#[cfg(test)]
#[track_caller]
pub(crate) fn fatal_invariant_or_shutdown_static(message: &'static str) -> ! {
    super::publish_process_fatal_static(message);
    panic!("{message}")
}

#[cfg(test)]
pub(super) fn stop_poisoned_thread(error: super::InvariantError) -> ! {
    panic!("{error}");
}

#[cfg(not(test))]
pub(super) fn stop_poisoned_thread(error: super::InvariantError) -> ! {
    super::acknowledge_unavailable_target_input(error);
    stop_failing_thread()
}

#[cfg(not(test))]
fn stop_failing_thread() -> ! {
    if super::ACTIVE_SHUTDOWN.get().is_none() {
        immediate_exit(super::INVARIANT_EXIT_STATUS);
    }
    loop {
        // The supervisor owns the two-second terminal deadline. Parking
        // avoids CPU consumption and guarantees no poisoned mutation.
        std::thread::park();
    }
}

/// Irreversible process finality cannot depend on the fallible runtime audit
/// stack: this boundary is reached precisely when that stack may be poisoned.
#[must_use = "the fixed process-exit boundary must terminate the process"]
struct FixedProcessExitV1 {
    status: i32,
}

impl FixedProcessExitV1 {
    const fn bind(status: i32) -> Self {
        Self { status }
    }

    #[inline(never)]
    fn terminate(self) -> ! {
        #[cfg(unix)]
        {
            // SAFETY: the bounded supervisor deadline has expired. `_exit` is the
            // reviewed process-fatal path that deliberately skips destructors and
            // potentially blocking stdio cleanup.
            unsafe { ::libc::_exit(self.status) }
        }
        #[cfg(windows)]
        {
            // SAFETY: this is the Windows process-fatal equivalent of `_exit`.
            unsafe { ::windows_sys::Win32::System::Threading::ExitProcess(self.status as u32) }
        }
    }
}

pub(crate) fn immediate_exit(status: i32) -> ! {
    // Resolve the test probe before binding the irreversible exit owner.
    #[cfg(test)]
    let status = if crate::allocation_test_support::take_allocation_exit_probe_for_test() {
        match crate::allocation_test_support::active_allocation_count_at_exit_for_test() {
            Some(count) if count < 80 => 160 + count as i32,
            Some(_) | None => 240,
        }
    } else {
        status
    };
    FixedProcessExitV1::bind(status).terminate()
}
