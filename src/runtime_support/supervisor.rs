use super::{
    RUNTIME_WAIT_FALLBACK, RuntimeFailure, ShutdownController, SupervisedThread, SupervisorEvent,
    ThreadOutcome, ThreadRole, ThreadSupervisor, panic_report,
};
use crate::shutdown_publication::EmergencyFailureSource;
use crossbeam_channel::RecvTimeoutError;
use std::io;
#[cfg(any(test, feature = "authority-audit"))]
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

impl ShutdownController {
    pub(crate) fn wait_for_change(&self, deadline: Instant) {
        // A fallback timeout or an unrelated terminal notification is only
        // a prompt to recheck shutdown. Neither advances a periodic deadline.
        while !self.is_requested() && Instant::now() < deadline {
            let guard = self.wait_authority.coordination_guard();
            if self.is_requested() {
                return;
            }
            self.wait_authority
                .wait_guard_until(guard, deadline, RUNTIME_WAIT_FALLBACK);
        }
    }

    pub(super) fn observe_emergency(&self, source: &impl EmergencyFailureSource) {
        let code = source.load_acquire();
        if code != 0 && self.publication.fatal_owner_value().is_none() {
            // This is an observation of one latched failure, not a new
            // request per observer. Only the control-slot installer may
            // record it as secondary if a worker won the primary race.
            let outcome = ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!(
                "{}",
                crate::authority::emergency_failure_report(code)
            )));
            let publication = self.publish_fatal(outcome);
            if publication.cause_installed && !publication.primary_won {
                self.record_secondary_failure(0, outcome);
            }
        }
    }
}

impl ThreadSupervisor {
    pub(crate) fn new(
        shutdown: Arc<ShutdownController>,
        events: super::SupervisorEventReceiver,
    ) -> Self {
        Self {
            shutdown,
            events: events.0.transfer(),
            threads: Vec::new(),
            // Slot zero belongs to the main/supervisor control path.
            next_slot: 1,
            #[cfg(unix)]
            signal_wait: None,
        }
    }

    pub(crate) fn spawn(
        &mut self,
        role: ThreadRole,
        name: String,
        run: impl FnOnce() -> Result<(), RuntimeFailure> + Send + 'static,
    ) -> io::Result<()> {
        self.spawn_with_cleanup(role, name, None, (), move |()| run(), |()| {})
    }

    /// Keep potentially blocking output on an existing supervised thread.
    /// The join owner must stay free to enforce the shutdown deadline even
    /// when another writer holds a stream lock or its reader stops draining.
    pub(crate) fn spawn_watchdog(
        &mut self,
        started: Instant,
        run: impl FnOnce(&ShutdownController) + Send + 'static,
    ) -> io::Result<()> {
        let shutdown = Arc::clone(&self.shutdown);
        // Cleanup runs after the worker publishes its cause, including when
        // the watchdog itself panics, and before its terminal becomes ready.
        self.spawn_with_cleanup(
            ThreadRole::Watchdog,
            "watchdog".to_owned(),
            None,
            shutdown,
            move |controller| {
                run(controller);
                Ok(())
            },
            move |controller| {
                if let Some(outcome) = controller.primary_fatal_outcome() {
                    log_error!("Fatal shutdown cause: {outcome:?}");
                }
                log_info!("Exiting, uptime {} seconds", started.elapsed().as_secs());
            },
        )
    }

    pub(crate) fn spawn_forwarder_with_stats(
        &mut self,
        role: ThreadRole,
        name: String,
        audit_identity: crate::authority::WorkerAuditIdentity,
        recorder: crate::stats::StatsRecorder,
        run: impl FnOnce(&mut crate::stats::StatsRecorder) -> Result<(), RuntimeFailure>
        + Send
        + 'static,
    ) -> io::Result<()> {
        let valid_role = matches!(
            (role, audit_identity.direction),
            (
                ThreadRole::ClientWorker,
                crate::authority::AuditDirection::ClientToUpstream
            ) | (
                ThreadRole::UpstreamWorker,
                crate::authority::AuditDirection::UpstreamToClient
            )
        );
        if !valid_role {
            return Err(io::Error::other(
                "forwarding worker role and audit direction disagree",
            ));
        }
        self.spawn_with_cleanup(
            role,
            name,
            Some(audit_identity),
            Some(recorder),
            move |recorder| {
                let recorder = recorder.as_mut().ok_or_else(|| {
                    RuntimeFailure::fatal(format_args!(
                        "{role:?} stats recorder was consumed before execution"
                    ))
                })?;
                run(recorder)
            },
            |recorder| {
                if let Some(recorder) = recorder.take() {
                    let generation = recorder.begin_final_flush();
                    match recorder.seal_until(
                        generation,
                        Instant::now() + crate::stats::STATS_FINAL_FLUSH_DEADLINE,
                    ) {
                        crate::stats::ProducerSealResult::Sealed => {}
                        crate::stats::ProducerSealResult::DeadlineExceeded
                        | crate::stats::ProducerSealResult::Failed => {}
                    }
                }
            },
        )
    }

    fn spawn_with_cleanup<Resource>(
        &mut self,
        role: ThreadRole,
        name: String,
        audit_identity: Option<crate::authority::WorkerAuditIdentity>,
        mut resource: Resource,
        run: impl FnOnce(&mut Resource) -> Result<(), RuntimeFailure> + Send + 'static,
        cleanup: impl FnOnce(&mut Resource) + Send + 'static,
    ) -> io::Result<()>
    where
        Resource: Send + 'static,
    {
        let slot = self.next_slot;
        let Some(next_slot) = self.next_slot.checked_add(1) else {
            let error = io::Error::other("supervised thread slot exhausted");
            self.shutdown
                .request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "could not allocate {role:?} supervision slot: {error}"
                )));
            return Err(error);
        };
        self.next_slot = next_slot;
        if !self.shutdown.has_worker_slot(slot) {
            let error = io::Error::other("supervised thread capacity exhausted");
            self.shutdown
                .request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "could not allocate {role:?} supervision outcome: {error}"
                )));
            return Err(error);
        }
        if let Some(identity) = audit_identity
            && let Err(error) = self.shutdown.audit_workers.register(slot, identity)
        {
            let error = io::Error::other(error);
            self.shutdown
                .request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "could not register {role:?} worker audit slot: {error}"
                )));
            return Err(error);
        }
        let shutdown = Arc::clone(&self.shutdown);
        let thread_shutdown = Arc::clone(&shutdown);
        let handle = thread::Builder::new().name(name).spawn(move || {
            let begin_error = audit_identity
                .and_then(|identity| thread_shutdown.audit_workers.begin(slot, identity).err());
            // A user-defined panic payload may block or panic in Drop. Keep it
            // on the supervised thread until the slot and all wakes are visible.
            let mut run_panic = None;
            let mut outcome = if let Some(error) = begin_error {
                ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!(
                    "{role:?} worker audit startup failed: {error}"
                )))
            } else {
                match catch_unwind(AssertUnwindSafe(|| run(&mut resource))) {
                    Ok(Ok(())) => ThreadOutcome::Completed,
                    Ok(Err(error)) => ThreadOutcome::Failed(error),
                    Err(payload) => {
                        let report = panic_report(payload.as_ref());
                        run_panic = Some(payload);
                        ThreadOutcome::Panicked(report)
                    }
                }
            };
            if audit_identity.is_some()
                && begin_error.is_none()
                && let Err(error) = thread_shutdown.audit_workers.seal(slot)
            {
                let audit_failure = ThreadOutcome::Failed(RuntimeFailure::fatal(format_args!(
                    "{role:?} worker audit publication failed: {error}"
                )));
                if matches!(outcome, ThreadOutcome::Completed) {
                    outcome = audit_failure;
                } else {
                    thread_shutdown.record_secondary_failure(slot, audit_failure);
                }
            };
            let terminal = thread_shutdown.begin_worker_termination(slot, role, outcome);
            terminal.complete(&mut resource, cleanup);
            // Publish the cause and retire cleanup before touching a possibly
            // blocked sink. The supervisor still owns the deadline until join.
            #[cfg(any(test, feature = "authority-audit"))]
            if audit_identity.is_some()
                && begin_error.is_none()
                && let Err(error) = report_worker_audit(&thread_shutdown, slot)
            {
                thread_shutdown.request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "{role:?} worker audit output failed: {error}"
                )));
            }
            drop(run_panic);
        });
        match handle {
            Ok(handle) => {
                self.threads.push(SupervisedThread {
                    slot,
                    role,
                    handle: Some(handle),
                });
                Ok(())
            }
            Err(error) => {
                if audit_identity.is_some() {
                    shutdown.audit_workers.abandon(slot);
                }
                shutdown.request_fatal(RuntimeFailure::fatal(format_args!(
                    "could not spawn {role:?}: {error}"
                )));
                Err(error)
            }
        }
    }

    pub(crate) fn finish(self, deadline: Instant) -> bool {
        self.finish_with_emergency(deadline, &crate::authority::emergency_failure_source())
    }

    pub(super) fn finish_with_emergency(
        mut self,
        deadline: Instant,
        emergency: &impl EmergencyFailureSource,
    ) -> bool {
        // Graceful and partial-start failure paths both publish before joining.
        #[cfg(unix)]
        drop(self.signal_wait.take());
        while Instant::now() < deadline {
            self.shutdown.observe_emergency(emergency);
            let mut all_completed = true;
            for thread in &mut self.threads {
                if thread.handle.is_none() {
                    continue;
                }
                if self.shutdown.terminal_outcome(thread.slot).is_some()
                    && thread.handle.as_ref().is_some_and(JoinHandle::is_finished)
                {
                    if let Some(handle) = thread.handle.take() {
                        let _operation = crate::authority::audited_operation(
                            crate::authority::OperationId::ThreadJoin,
                        );
                        if let Err(payload) = handle.join() {
                            // The worker unwound after publishing its terminal. A
                            // second arbitrary destructor must never run on the
                            // supervisor. Retain at most one payload per failed
                            // join until the fatal process exit.
                            std::mem::forget(payload);
                            self.shutdown
                                .request_fatal(RuntimeFailure::fatal(format_args!(
                                    "{:?} panicked after publishing completion",
                                    thread.role
                                )));
                        }
                    }
                } else {
                    all_completed = false;
                }
            }
            if all_completed {
                #[cfg(any(test, feature = "authority-audit"))]
                match self.shutdown.audit_worker_records() {
                    Ok(records) => {
                        if let Some((identity, error)) = records.iter().find_map(|record| {
                            record
                                .validate()
                                .err()
                                .map(|error| (record.identity, error))
                        }) {
                            self.shutdown.request_current_fatal(RuntimeFailure::fatal(
                                format_args!(
                                    "worker audit aggregation failed for worker={} direction={:?}: {error}",
                                    identity.worker, identity.direction
                                ),
                            ));
                            return false;
                        }
                    }
                    Err(error) => {
                        self.shutdown
                            .request_current_fatal(RuntimeFailure::fatal(format_args!(
                                "worker audit aggregation failed: {error}"
                            )));
                        return false;
                    }
                }
                // A worker can latch a release failure after publishing its
                // terminal, including during thread teardown. The join above
                // orders that store before this final observation.
                self.shutdown.observe_emergency(emergency);
                return true;
            }
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .unwrap_or(Duration::ZERO)
                .min(RUNTIME_WAIT_FALLBACK);
            let event = self.events.recv_timeout(remaining);
            match event {
                Ok(SupervisorEvent::ShutdownChanged) => {
                    self.shutdown
                        .shutdown_event_pending
                        .store(false, Ordering::Release);
                }
                Ok(SupervisorEvent::ThreadTerminal(_)) | Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => {
                    // Atomic outcome slots remain authoritative.
                }
            }
        }
        // The graceful status was provisional. Publish failure before the
        // supervision transaction reloads it. Never write to a blocked sink here.
        if let Some(thread) = self.threads.iter().find(|thread| thread.handle.is_some()) {
            self.shutdown
                .request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "supervised {:?} thread did not stop before shutdown deadline",
                    thread.role
                )));
        } else {
            self.shutdown
                .request_current_fatal(RuntimeFailure::fatal(format_args!(
                    "shutdown deadline expired before supervision completed"
                )));
        }
        false
    }
}

#[cfg(any(test, feature = "authority-audit"))]
fn report_worker_audit(controller: &ShutdownController, slot: usize) -> Result<(), &'static str> {
    let record = controller.audit_workers.sealed_record(slot)?;
    #[cfg(all(test, unix, not(loom), not(miri)))]
    crate::logging::observe_stream_attempt("audit-stderr");
    writeln!(
        io::stderr().lock(),
        "authority-worker-evidence worker={} direction={:?} receive={} send={} completed={} allocations={} allocation_authority_mask=0x{:x} payload_copies={} endpoint_normalizations={} forbidden_authorities={} forbidden_rmws={} refcount_rmws={} violation={}",
        record.identity.worker,
        record.identity.direction,
        record.receive_stage_count(),
        record.send_stage_count(),
        record.completed_packet_count(),
        record.allocations,
        record.allocation_authority_mask(),
        record.payload_copies,
        record.endpoint_normalizations,
        record.forbidden_authority_acquisition_count(),
        record.forbidden_shared_rmw_count(),
        record.refcount_operation_count(),
        record.violation_code,
    ).map_err(|_| "could not write worker audit evidence")
}
