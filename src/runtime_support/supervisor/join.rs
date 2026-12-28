//! Absolute-deadline supervision and observational diagnostic retirement.
#[cfg(any(test, feature = "authority-audit"))]
use super::audit_aggregation_failure_record;
use super::{ThreadRole, ThreadSupervisorV1, authority, deferred_observability};
use crate::authority::{clone_shared_owner, emergency_failure_code};
use crate::runtime_support::{BoundedFailureMessage, INVARIANT_EXIT_STATUS, immediate_exit};
use std::time::Instant;

impl ThreadSupervisorV1 {
    /// Failed partial startup cannot hand borrowed runtime owners to the normal
    /// consuming retirement transaction. Supervise started roles under the
    /// original watchdog, retain the incomplete runtime, and terminate fatally.
    pub(crate) fn finish_failed_startup(self) -> ! {
        let shutdown = clone_shared_owner(&self.shutdown);
        let Some(supervision) = shutdown.begin_supervision() else {
            immediate_exit(INVARIANT_EXIT_STATUS);
        };
        let _joined = supervision.finish_or_force_exit(self);
        // No process-completion publication: the borrowed runtime has not
        // performed normal resource retirement. Fixed exit retains it safely.
        immediate_exit(INVARIANT_EXIT_STATUS)
    }

    pub(in crate::runtime_support) fn finish_until(mut self, deadline: Instant) -> bool {
        let mut runtime_evidence_finalized = false;
        let mut diagnostic_deadline = None;
        #[cfg(any(test, feature = "authority-audit"))]
        let mut audit_aggregation_failed = false;
        #[cfg(not(any(test, feature = "authority-audit")))]
        let audit_aggregation_failed = false;
        while Instant::now() < deadline {
            self.wake.begin_drain();
            let emergency_code = emergency_failure_code();
            if emergency_code != 0 {
                self.fatal_publisher.publish_emergency(emergency_code);
            }
            let mut all_completed = true;
            let mut all_runtime_threads_completed = true;
            for index in 0..self.threads.len() {
                if self.threads[index].handle.is_none() {
                    continue;
                }
                let slot = self.threads[index].slot;
                if self.shutdown.terminal_outcome(slot).is_none() {
                    all_completed = false;
                    if self.threads[index].role != ThreadRole::DiagnosticPrinter {
                        all_runtime_threads_completed = false;
                    }
                    continue;
                }
                let role = self.threads[index].role;
                // Diagnostic completion is observational, not physical thread
                // finality. Even is_finished cannot authorize a join across
                // platform TLS teardown. This role returns no runtime owners;
                // leave its handle present until retirement so a detached
                // printer retains both launch anchors even after publication.
                if role == ThreadRole::DiagnosticPrinter {
                    continue;
                }
                let Some(handle) = self.threads[index].handle.take() else {
                    self.fatal_publisher.publish_failure_message(format_args!(
                        "{role:?} finished without an owned join handle"
                    ));
                    all_completed = false;
                    all_runtime_threads_completed = false;
                    continue;
                };
                let operation = authority::audited_operation(authority::OperationId::ThreadJoin);
                match handle.join() {
                    Ok(resources) => resources.retire_on_supervisor(),
                    Err(payload) => {
                        self.fatal_publisher
                            .publish_panic(BoundedFailureMessage::from_static(
                                "thread panicked after terminal publication",
                            ));
                        drop(payload);
                    }
                }
                operation.terminal_release();
            }
            if all_runtime_threads_completed && !runtime_evidence_finalized {
                #[cfg(any(test, feature = "authority-audit"))]
                {
                    let mut records = std::mem::take(&mut *self.audit_records);
                    match self
                        .shutdown
                        .audit_worker_records_into(&self.expected_audit_workers, &mut records)
                    {
                        Ok(()) => self.publish_worker_audit_records(&records),
                        Err(error) => {
                            audit_aggregation_failed = true;
                            let record = audit_aggregation_failure_record(&error);
                            self.publish_diagnostic(record);
                            self.fatal_publisher.publish_failure_message(format_args!(
                                "worker audit aggregation failed: {error}"
                            ));
                        }
                    }
                }
                #[cfg(feature = "authority-audit")]
                self.publish_runtime_wait_graph();
                if let Some(deferred_observability) = self.deferred_observability.take() {
                    deferred_observability.finish();
                }
                runtime_evidence_finalized = true;
                // Optional sink grace cannot consume the process-finality
                // budget needed to retire the runtime after these joins.
                diagnostic_deadline =
                    Some(Instant::now() + deadline.saturating_duration_since(Instant::now()) / 2);
            }
            if all_completed {
                self.retire_supervisor_resources();
                return !audit_aggregation_failed;
            }
            if let Some(sink_deadline) = diagnostic_deadline {
                if Instant::now() >= sink_deadline {
                    self.retire_supervisor_resources();
                    return !audit_aggregation_failed;
                }
                self.wake.wait_until(sink_deadline);
            } else {
                self.wake.wait_until(deadline);
            }
        }
        let mut runtime_thread_pending = false;
        for index in 0..self.threads.len() {
            let pending_role = self
                .threads
                .get(index)
                .filter(|thread| thread.handle.is_some())
                .map(|thread| thread.role);
            if let Some(role) = pending_role
                && role != ThreadRole::DiagnosticPrinter
            {
                runtime_thread_pending = true;
                let mut record = deferred_observability::DiagnosticRecordV1::worker(
                    deferred_observability::DiagnosticLevelV1::Error,
                    deferred_observability::DiagnosticCodeV1::ShutdownDeadline,
                    usize::MAX,
                    deferred_observability::DiagnosticDirectionV1::None,
                );
                record.values[0] = role as u64;
                self.publish_diagnostic(record);
            }
        }
        if let Some(deferred_observability) = self.deferred_observability.take() {
            deferred_observability.finish();
        }
        // The printer is the sole owner of potentially blocking sinks. A
        // wedged sink is deliberately detached at the absolute deadline and
        // cannot turn an otherwise complete runtime shutdown into failure.
        // Every correctness-bearing runtime thread remains deadline-fatal.
        if !runtime_thread_pending {
            self.retire_supervisor_resources();
        }
        !runtime_thread_pending && !audit_aggregation_failed
    }

    fn retire_supervisor_resources(mut self) {
        // A detached printer can still address its launch
        // pointers. Keep both anchors alive if any handle is outstanding.
        let joined = self.threads.iter().all(|thread| thread.handle.is_none());
        // SAFETY: this terminal consumes the initialized supervisor exactly
        // once. No correctness-bearing role remains. Only physically joined
        // handles are absent. Detachment never releases launch anchors.
        // Drop each field in place and never move the supervisor after
        // destroying its boxed storage. Its own Drop touches no fields.
        unsafe {
            if joined {
                std::mem::ManuallyDrop::drop(&mut self.startup_transfers);
                std::mem::ManuallyDrop::drop(&mut self.shutdown);
            }
            std::mem::ManuallyDrop::drop(&mut self.process_deadline);
            std::mem::ManuallyDrop::drop(&mut self.fatal_publisher);
            std::mem::ManuallyDrop::drop(&mut self.wake);
            std::mem::ManuallyDrop::drop(&mut self.threads);
            std::mem::ManuallyDrop::drop(&mut self.never_started_cancellations);
            std::mem::ManuallyDrop::drop(&mut self.expected_audit_workers);
            #[cfg(any(test, feature = "authority-audit"))]
            std::mem::ManuallyDrop::drop(&mut self.audit_records);
            std::mem::ManuallyDrop::drop(&mut self.deferred_observability);
        }
    }
}
