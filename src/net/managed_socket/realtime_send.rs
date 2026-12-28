use super::{
    AssociationStale, DEST_ADDR_REQUIRED, ManagedSendFailureV1, ManagedSendLeaseV1,
    ManagedSendPath, ManagedSendResult, PublishedAssociationMode, SocketIoLane,
};
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::socket_io_owner_emergency_failure_code;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use crate::worker_support::DueIcmpSlotV1;
use crate::worker_support::IcmpRealtimeScheduleV1;
use crate::worker_support::IcmpRealtimeTransmitDirectionV1;
use crate::worker_support::IcmpRealtimeTransmitDirectionV1::ClientToUpstream;
use crate::worker_support::IcmpSlotAuthorizationFailureV1::Invariant;
use crate::worker_support::IcmpSlotAuthorizationFailureV1::PreparationGuardClosed;
use crate::worker_support::IcmpSlotAuthorizationFailureV1::WindowExpired;
use crate::worker_support::IcmpSlotPollV1::Missed;
use socket2::SockAddr;
use std::io::{self, IoSlice};
use std::time::Instant;

/// Backend route selected while the preparation window is still open.  In
/// particular, the connected-send policy is copied here so error
/// classification after backend entry cannot reacquire policy authority.
#[derive(Clone, Copy)]
#[must_use]
enum PreparedManagedRealtimeRouteV1 {
    Connected {
        policy: Option<pkthere_socket_policy::v1::ResolvedSocketPolicy>,
    },
    Unconnected,
}

impl PreparedManagedRealtimeRouteV1 {
    const fn mode(self) -> PublishedAssociationMode {
        match self {
            Self::Connected { .. } => PublishedAssociationMode::Connected,
            Self::Unconnected => PublishedAssociationMode::Unconnected,
        }
    }
}

#[must_use = "realtime socket evidence must drive packet and slot finality together"]
pub(crate) struct ManagedRealtimeSendV1<'socket> {
    lease: std::mem::ManuallyDrop<Option<ManagedSendLeaseV1<'socket>>>,
    completion: std::mem::ManuallyDrop<Option<super::ManagedPacketBackendCompletionV1>>,
    submission: RealtimeSubmissionStateV1,
}

#[derive(Clone, Copy)]
enum RealtimeSubmissionStateV1 {
    Submitted,
    Deferred,
}

#[must_use = "realtime submission outcome must enter its sealed continuation"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) enum ManagedRealtimeSubmissionOutcomeV1 {
    Submitted(ManagedRealtimeSubmittedV1),
    Deferred(ManagedRealtimeDeferredV1),
}

#[must_use = "submitted realtime evidence must be consumed"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ManagedRealtimeSubmittedV1(());

#[must_use = "deferred realtime evidence must be consumed"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct ManagedRealtimeDeferredV1(());

impl ManagedRealtimeSubmittedV1 {
    pub(crate) const fn terminalize(self) {}
}

impl ManagedRealtimeDeferredV1 {
    pub(crate) const fn terminalize(self) {}
}

#[must_use = "realtime pre-stage outcome must bind its schedule or terminalize its rejection"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) enum ManagedRealtimePrestageOutcomeV1<'socket, 'buffers, 'wire> {
    Prepared {
        transaction: PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire>,
        _seal: RealtimePrestageOutcomeSealV1,
    },
    Rejected {
        transaction: RejectedManagedRealtimePrestageV1<'socket>,
        _seal: RealtimePrestageOutcomeSealV1,
    },
}

pub(crate) struct RealtimePrestageOutcomeSealV1(());

#[must_use = "rejected realtime preparation must terminalize its exact socket lease"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct RejectedManagedRealtimePrestageV1<'socket> {
    lease: std::mem::ManuallyDrop<Option<ManagedSendLeaseV1<'socket>>>,
    failure: RealtimePrestageFailureV1,
    attempted_at: Instant,
}

#[derive(Clone, Copy)]
#[must_use]
enum RealtimePrestageFailureV1 {
    InvalidInput,
    AssociationStale(u64),
}

impl RealtimePrestageFailureV1 {
    fn into_managed_failure(self) -> ManagedSendFailureV1 {
        match self {
            Self::InvalidInput => {
                ManagedSendFailureV1::Io(io::Error::from(io::ErrorKind::InvalidInput))
            }
            Self::AssociationStale(epoch) => {
                ManagedSendFailureV1::AssociationStale(AssociationStale::new(epoch))
            }
        }
    }
}

impl<'socket> RejectedManagedRealtimePrestageV1<'socket> {
    pub(crate) fn terminalize(mut self) -> ManagedRealtimeSendV1<'socket> {
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("rejected realtime pre-stage lost its socket lease")
        });
        ManagedRealtimeSendV1 {
            lease: std::mem::ManuallyDrop::new(Some(lease)),
            completion: std::mem::ManuallyDrop::new(Some(
                super::ManagedPacketBackendCompletionV1 {
                    result: Err(self.failure.into_managed_failure()),
                    attempted_at: self.attempted_at,
                    completed_at: Instant::now(),
                },
            )),
            submission: RealtimeSubmissionStateV1::Deferred,
        }
    }
}

impl Drop for RejectedManagedRealtimePrestageV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-realtime-send-rejectedmanagedrealtimeprestage-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(15));
        }
    }
}

/// Socket route and immutable buffers resolved before the exact schedule is
/// allowed to mint a due-slot authority. The schedule itself is deliberately
/// absent from this phase.
#[must_use = "a pre-staged realtime socket transaction must bind its exact due slot"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire> {
    lease: std::mem::ManuallyDrop<Option<ManagedSendLeaseV1<'socket>>>,
    buffers: &'buffers [IoSlice<'wire>],
    destination: &'buffers SockAddr,
    route: PreparedManagedRealtimeRouteV1,
    prepared_epoch: u64,
    expected_lane: SocketIoLane,
    expected_direction: IcmpRealtimeTransmitDirectionV1,
}

/// Sealed timestamp evidence sampled at the final userspace claim boundary.
/// Production can mint it only from the system clock; modeled construction is
/// confined to this module's test-support child.
#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct RealtimeClaimTimeV1(Instant);

#[must_use]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(super) struct RealtimeWindowClosedEvidenceV1(());

#[cfg(test)]
pub(super) const fn modeled_realtime_claim_time_v1(at: Instant) -> RealtimeClaimTimeV1 {
    RealtimeClaimTimeV1(at)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) const fn modeled_realtime_window_closed_v1() -> RealtimeWindowClosedEvidenceV1 {
    RealtimeWindowClosedEvidenceV1(())
}

/// Exact pre-staged socket transaction bound to the one schedule authority it
/// may claim. Callers cannot fabricate, select, or pair a separate Due value;
/// the zero-argument terminal transition mints it internally.
#[must_use = "a schedule-bound realtime socket transaction must submit exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ScheduledPrestagedManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
    prestaged:
        std::mem::ManuallyDrop<Option<PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire>>>,
    schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
}

/// Fully resolved physical send owner.  Constructing this typestate performs
/// every fallible lane/mode/descriptor decision before slot authorization;
/// `submit` can therefore do only the clock/slot transition and one selected
/// backend call.
#[must_use = "a ready realtime socket transaction must consume its exact slot"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReadyManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
    lease: std::mem::ManuallyDrop<Option<ManagedSendLeaseV1<'socket>>>,
    due: std::mem::ManuallyDrop<Option<DueIcmpSlotV1<'schedule>>>,
    rejected: std::mem::ManuallyDrop<Option<super::ManagedPacketBackendCompletionV1>>,
    buffers: &'buffers [IoSlice<'wire>],
    destination: &'buffers SockAddr,
    route: PreparedManagedRealtimeRouteV1,
    prepared_epoch: u64,
}

impl ManagedRealtimeSendV1<'_> {
    #[cfg(test)]
    pub(crate) const fn syscall_submitted(&self) -> bool {
        matches!(self.submission, RealtimeSubmissionStateV1::Submitted)
    }

    pub(crate) fn backend_result(&self) -> &Result<ManagedSendResult, ManagedSendFailureV1> {
        self.completion
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "realtime send finality lost its backend completion",
                )
            })
            .result()
    }

    #[cfg(test)]
    pub(crate) fn into_completion(self) -> super::ManagedPacketBackendCompletionV1 {
        self.into_completion_and_submission_evidence().0
    }

    pub(crate) fn into_completion_and_submission_evidence(
        mut self,
    ) -> (
        super::ManagedPacketBackendCompletionV1,
        ManagedRealtimeSubmissionOutcomeV1,
    ) {
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("realtime send finality lost its socket lease")
        });
        lease.release();
        let completion = self.completion.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("realtime send finality lost its backend completion")
        });
        let submission = match self.submission {
            RealtimeSubmissionStateV1::Submitted => {
                ManagedRealtimeSubmissionOutcomeV1::Submitted(ManagedRealtimeSubmittedV1(()))
            }
            RealtimeSubmissionStateV1::Deferred => {
                ManagedRealtimeSubmissionOutcomeV1::Deferred(ManagedRealtimeDeferredV1(()))
            }
        };
        (completion, submission)
    }
}

impl Drop for ManagedRealtimeSendV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-realtime-send-managedrealtimesend-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(16));
        }
    }
}

impl<'socket> ManagedSendLeaseV1<'socket> {
    pub(crate) fn prestage_realtime_send<'buffers, 'wire>(
        self,
        expected_worker_lane: usize,
        expected_direction: IcmpRealtimeTransmitDirectionV1,
        buffers: &'buffers [IoSlice<'wire>],
        destination: &'buffers SockAddr,
    ) -> ManagedRealtimePrestageOutcomeV1<'socket, 'buffers, 'wire> {
        let expected_lane = SocketIoLane::Worker(expected_worker_lane);
        if expected_direction != ClientToUpstream || expected_lane != self.authority.lane {
            let attempted_at = Instant::now();
            return ManagedRealtimePrestageOutcomeV1::Rejected {
                transaction: RejectedManagedRealtimePrestageV1 {
                    lease: std::mem::ManuallyDrop::new(Some(self)),
                    failure: RealtimePrestageFailureV1::InvalidInput,
                    attempted_at,
                },
                _seal: RealtimePrestageOutcomeSealV1(()),
            };
        }
        let mode = self.authority.published.mode();
        let route = match mode {
            PublishedAssociationMode::Connected => PreparedManagedRealtimeRouteV1::Connected {
                policy: self.authority.active_io().inner().resolved_policy,
            },
            PublishedAssociationMode::Unconnected => PreparedManagedRealtimeRouteV1::Unconnected,
            _ => {
                let epoch = self.authority.epoch();
                let attempted_at = Instant::now();
                return ManagedRealtimePrestageOutcomeV1::Rejected {
                    transaction: RejectedManagedRealtimePrestageV1 {
                        lease: std::mem::ManuallyDrop::new(Some(self)),
                        failure: RealtimePrestageFailureV1::AssociationStale(epoch),
                        attempted_at,
                    },
                    _seal: RealtimePrestageOutcomeSealV1(()),
                };
            }
        };
        let inner = self.authority.retained_inner();
        // Validate descriptor availability during pre-stage, but do not retain
        // a self-reference into the lease that owns the exact active-I/O
        // authorization. The final borrow is a bounded authority revalidation
        // immediately before the authorized syscall.
        inner
            .descriptor
            .borrow(self.authority.active_io())
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "pre-staged realtime send lost its admitted descriptor",
                )
            });
        let prepared_epoch = self.authority.epoch();
        ManagedRealtimePrestageOutcomeV1::Prepared {
            transaction: PrestagedManagedRealtimeSendV1 {
                lease: std::mem::ManuallyDrop::new(Some(self)),
                buffers,
                destination,
                route,
                prepared_epoch,
                expected_lane,
                expected_direction,
            },
            _seal: RealtimePrestageOutcomeSealV1(()),
        }
    }
}

impl<'socket, 'buffers, 'wire> PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire> {
    pub(crate) fn bind_schedule<'schedule>(
        self,
        schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
    ) -> ScheduledPrestagedManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
        ScheduledPrestagedManagedRealtimeSendV1 {
            prestaged: std::mem::ManuallyDrop::new(Some(self)),
            schedule,
        }
    }

    fn cancel_window_closed(mut self) -> ManagedRealtimeSendV1<'socket> {
        let attempted_at = Instant::now();
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "pre-staged realtime cancellation lost its socket lease",
            )
        });
        ManagedRealtimeSendV1 {
            lease: std::mem::ManuallyDrop::new(Some(lease)),
            completion: std::mem::ManuallyDrop::new(Some(
                super::ManagedPacketBackendCompletionV1 {
                    result: Err(ManagedSendFailureV1::RealtimeWindowClosed),
                    attempted_at,
                    completed_at: Instant::now(),
                },
            )),
            submission: RealtimeSubmissionStateV1::Deferred,
        }
    }

    fn bind_due<'schedule>(
        mut self,
        due: DueIcmpSlotV1<'schedule>,
    ) -> ReadyManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
        let buffers = self.buffers;
        let destination = self.destination;
        let route = self.route;
        let prepared_epoch = self.prepared_epoch;
        let expected_lane = self.expected_lane;
        let expected_direction = self.expected_direction;
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("pre-staged realtime bind lost its socket lease")
        });
        if due.assigned_socket_worker_lane().map(SocketIoLane::Worker) != Some(expected_lane)
            || due.assigned_direction() != Some(expected_direction)
        {
            let attempted_at = Instant::now();
            if due.complete_backend_preparation_rejected().is_err() {
                publish_process_fatal_static(
                    "pre-staged realtime socket rejected a foreign due slot",
                );
            }
            return ReadyManagedRealtimeSendV1 {
                lease: std::mem::ManuallyDrop::new(Some(lease)),
                due: std::mem::ManuallyDrop::new(None),
                rejected: std::mem::ManuallyDrop::new(Some(
                    super::ManagedPacketBackendCompletionV1 {
                        result: Err(ManagedSendFailureV1::Io(io::ErrorKind::InvalidInput.into())),
                        attempted_at,
                        completed_at: Instant::now(),
                    },
                )),
                buffers,
                destination,
                route,
                prepared_epoch,
            };
        }
        ReadyManagedRealtimeSendV1 {
            lease: std::mem::ManuallyDrop::new(Some(lease)),
            due: std::mem::ManuallyDrop::new(Some(due)),
            rejected: std::mem::ManuallyDrop::new(None),
            buffers,
            destination,
            route,
            prepared_epoch,
        }
    }

    #[cfg(test)]
    pub(super) fn bind_due_for_test<'schedule>(
        self,
        due: DueIcmpSlotV1<'schedule>,
    ) -> ReadyManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
        self.bind_due(due)
    }
}

impl<'socket> ScheduledPrestagedManagedRealtimeSendV1<'socket, '_, '_, '_> {
    pub(crate) fn submit(self) -> ManagedRealtimeSendV1<'socket> {
        self.submit_with_claim_time(RealtimeClaimTimeV1(Instant::now()))
    }

    pub(super) fn cancel_window_closed(
        mut self,
        evidence: RealtimeWindowClosedEvidenceV1,
    ) -> ManagedRealtimeSendV1<'socket> {
        let RealtimeWindowClosedEvidenceV1(()) = evidence;
        self.prestaged
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "scheduled cancellation lost its pre-staged socket owner",
                )
            })
            .cancel_window_closed()
    }

    pub(super) fn submit_with_claim_time(
        mut self,
        claim_time: RealtimeClaimTimeV1,
    ) -> ManagedRealtimeSendV1<'socket> {
        let now = claim_time.0;
        let poll = match self
            .schedule
            .as_mut()
            .map(|schedule| schedule.poll(now))
            .transpose()
        {
            Ok(poll) => poll,
            Err(_) => {
                return self.cancel_window_closed(RealtimeWindowClosedEvidenceV1(()));
            }
        };
        if let Some(Missed { slot }) = poll {
            if self
                .schedule
                .as_mut()
                .is_none_or(|schedule| schedule.acknowledge_missed_slot(slot, now).is_err())
            {
                fatal_invariant_or_shutdown_static(
                    "scheduled pre-stage could not terminalize its missed slot",
                );
            }
            return self.cancel_window_closed(RealtimeWindowClosedEvidenceV1(()));
        }
        let prestaged = self.prestaged.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("scheduled pre-stage lost its socket owner")
        });
        let schedule_owner = self.schedule.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "scheduled pre-stage lost its exact schedule at claim",
            )
        });
        let due = match schedule_owner.claim_due_owned_or_restore(now, self.schedule) {
            Ok(due) => due,
            Err(_) => return prestaged.cancel_window_closed(),
        };
        let terminal = prestaged.bind_due(due).submit();
        if self.schedule.is_none() {
            fatal_invariant_or_shutdown_static(
                "scheduled pre-stage did not return its terminal schedule",
            );
        }
        terminal
    }
}

#[cfg(test)]
pub(super) use self::realtime_send_test_support::with_modeled_realtime_claim_time;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(super) use self::realtime_send_test_support::with_modeled_realtime_window_gate;

impl Drop for ScheduledPrestagedManagedRealtimeSendV1<'_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-realtime-send-scheduledprestagedmanagedrealtimesend-drop|drop"]
    fn drop(&mut self) {
        if self.prestaged.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(14));
        }
    }
}

impl Drop for PrestagedManagedRealtimeSendV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-realtime-send-prestagedmanagedrealtimesend-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(13));
        }
    }
}

impl<'socket> ReadyManagedRealtimeSendV1<'socket, '_, '_, '_> {
    /// The certified timestamp is the final userspace permission boundary,
    /// sampled after descriptor/mode resolution and immediately before entering
    /// the platform backend. Native evidence, not this boundary alone, certifies
    /// scheduling and kernel behavior for an execution domain.
    pub(crate) fn submit(mut self) -> ManagedRealtimeSendV1<'socket> {
        let lease = self.lease.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready realtime send lost its socket lease")
        });
        if let Some(completion) = self.rejected.take() {
            return ManagedRealtimeSendV1 {
                lease: std::mem::ManuallyDrop::new(Some(lease)),
                completion: std::mem::ManuallyDrop::new(Some(completion)),
                submission: RealtimeSubmissionStateV1::Deferred,
            };
        }
        let due = self.due.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("ready realtime send lost its exact due slot")
        });
        let buffers = self.buffers;
        let destination = self.destination;
        let route = self.route;
        let prepared_epoch = self.prepared_epoch;
        let authorization = match due.authorize_syscall() {
            Ok(authorization) => authorization,
            Err(PreparationGuardClosed { attempted_at, .. }) => {
                return ManagedRealtimeSendV1 {
                    lease: std::mem::ManuallyDrop::new(Some(lease)),
                    completion: std::mem::ManuallyDrop::new(Some(
                        super::ManagedPacketBackendCompletionV1 {
                            result: Err(ManagedSendFailureV1::RealtimeWindowClosed),
                            attempted_at,
                            completed_at: attempted_at,
                        },
                    )),
                    submission: RealtimeSubmissionStateV1::Deferred,
                };
            }
            Err(WindowExpired { attempted_at, .. }) => {
                return ManagedRealtimeSendV1 {
                    lease: std::mem::ManuallyDrop::new(Some(lease)),
                    completion: std::mem::ManuallyDrop::new(Some(
                        super::ManagedPacketBackendCompletionV1 {
                            result: Err(ManagedSendFailureV1::RealtimeWindowClosed),
                            attempted_at,
                            completed_at: attempted_at,
                        },
                    )),
                    submission: RealtimeSubmissionStateV1::Deferred,
                };
            }
            Err(Invariant(_)) => fatal_invariant_or_shutdown_static(
                "managed realtime send could not authorize its exact due slot",
            ),
        };
        if lease.authority.epoch() != prepared_epoch
            || lease.authority.published.mode() != route.mode()
        {
            fatal_invariant_or_shutdown_static(
                "prepared realtime socket identity changed under its active-I/O lease",
            );
        }
        let inner = lease.authority.retained_inner();
        let backend = &inner.backend;
        let prepared_backend = backend.prepare_realtime(
            buffers,
            match route {
                PreparedManagedRealtimeRouteV1::Connected { .. } => None,
                PreparedManagedRealtimeRouteV1::Unconnected => Some(destination),
            },
        );
        // The final gate includes descriptor acquisition and all header/audit
        // preparation. Only dispatch to the prebuilt platform send remains.
        let (descriptor, entry) = match inner
            .descriptor
            .borrow_realtime(lease.authority.active_io(), authorization)
        {
            Ok(acquired) => acquired,
            Err(PreparationGuardClosed { .. }) => fatal_invariant_or_shutdown_static(
                "managed realtime send observed preparation failure after authorization",
            ),
            Err(WindowExpired { attempted_at, .. }) => {
                prepared_backend.cancel();
                return ManagedRealtimeSendV1 {
                    lease: std::mem::ManuallyDrop::new(Some(lease)),
                    completion: std::mem::ManuallyDrop::new(Some(
                        super::ManagedPacketBackendCompletionV1 {
                            result: Err(ManagedSendFailureV1::RealtimeWindowClosed),
                            attempted_at,
                            completed_at: attempted_at,
                        },
                    )),
                    submission: RealtimeSubmissionStateV1::Deferred,
                };
            }
            Err(Invariant(_)) => fatal_invariant_or_shutdown_static(
                "managed realtime send failed backend-entry authorization",
            ),
        };
        let raw_result = prepared_backend.send(descriptor);
        let attempted_at = entry.entered_at();
        if entry.complete_after_backend_return().is_err() {
            fatal_invariant_or_shutdown_static(
                "managed realtime send failed slot terminal publication",
            );
        }
        let result = match route {
            PreparedManagedRealtimeRouteV1::Connected { policy } => raw_result
                .map(|length| ManagedSendResult {
                    length,
                    path: ManagedSendPath::Connected,
                })
                .map_err(|error| {
                    let fallback = policy.is_some_and(|policy| {
                        policy
                            .resolve_serving_send_error_v1(
                                pkthere_socket_policy::v1::ServingSendErrorStageV1::ConnectedSend,
                                &error,
                            )
                            .disposition
                            == pkthere_socket_policy::v1::ServingSendErrorDispositionV1::SwitchToDisconnectedSendTo
                    });
                    if fallback || (cfg!(test) && error.raw_os_error() == Some(DEST_ADDR_REQUIRED)) {
                        ManagedSendFailureV1::AssociationStale(AssociationStale::new(prepared_epoch))
                    } else {
                        ManagedSendFailureV1::Io(error)
                    }
                }),
            PreparedManagedRealtimeRouteV1::Unconnected => raw_result
                .map(|length| ManagedSendResult {
                    length,
                    path: ManagedSendPath::Unconnected,
                })
                .map_err(ManagedSendFailureV1::Io),
        };
        ManagedRealtimeSendV1 {
            lease: std::mem::ManuallyDrop::new(Some(lease)),
            completion: std::mem::ManuallyDrop::new(Some(
                super::ManagedPacketBackendCompletionV1 {
                    result,
                    attempted_at,
                    completed_at: Instant::now(),
                },
            )),
            submission: RealtimeSubmissionStateV1::Submitted,
        }
    }
}

impl Drop for ReadyManagedRealtimeSendV1<'_, '_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-managed-socket-realtime-send-readymanagedrealtimesend-drop|drop"]
    fn drop(&mut self) {
        if self.lease.is_some() || self.due.is_some() || self.rejected.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(socket_io_owner_emergency_failure_code(17));
        }
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod realtime_send_loom {
    use crate::net::managed_socket::PreparedWorkerSocketIoOwnerV1;
    use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Prepared;
    use crate::net::managed_socket::realtime_send::ManagedRealtimePrestageOutcomeV1::Rejected;
    use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Deferred;
    use crate::net::managed_socket::realtime_send::ManagedRealtimeSubmissionOutcomeV1::Submitted;

    use crate::authority::ModeledAuthorityContextV1;
    use crate::authority::OperationId::RefcountClone;
    use crate::authority::OperationId::ThreadJoin;
    use crate::authority::modeled_operation;
    use crate::net::managed_socket::test_support::{FakeBackend, fake_socket};
    use crate::worker_support::IcmpRealtimeScheduleV1;
    use crate::worker_support::UtcPhaseAnchorV1;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use loom::thread;
    use std::io::IoSlice;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::Arc as StdArc;
    use std::time::{Duration, Instant};

    #[test]
    #[doc = "pkthere-evidence|managed-realtime-prestage-production-core|ICMP-REALTIME-SLOT-001|production-core|loom|net::managed_socket::realtime_send::realtime_send_loom::production_managed_socket_prestage_binds_due_authorizes_and_enters_backend_once"]
    fn production_managed_socket_prestage_binds_due_authorizes_and_enters_backend_once() {
        let mut model = loom::model::Builder::new();
        model.max_threads = 3;
        model.check(|| {
            let actor = thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(|| {
                    let operations = ModeledAuthorityContextV1::new();
                    let backend = StdArc::new(FakeBackend::default());
                    backend
                        .state
                        .lock()
                        .expect("fake backend state")
                        .calls
                        .reserve_exact(1);
                    let clone_operation = modeled_operation(&operations, RefcountClone);
                    let backend_for_socket = StdArc::clone(&backend);
                    clone_operation.terminal_release();
                    let socket = fake_socket(backend_for_socket);
                    let origin = Instant::now();
                    let anchor = UtcPhaseAnchorV1::modeled(0, origin);
                    let schedule = IcmpRealtimeScheduleV1::new(100, 0, 1, anchor, origin)
                        .expect("worker-zero schedule");
                    let expected_lane = schedule.socket_worker_lane();
                    let expected_direction = schedule.transmit_direction();
                    let mut schedule = Some(schedule);
                    let mut socket_owner = PreparedWorkerSocketIoOwnerV1::prepare(&socket, 0)
                        .expect("prepare worker socket")
                        .activate();
                    let lease = socket_owner
                        .acquire_send_lease()
                        .expect("acquire send lease");
                    let destination =
                        socket2::SockAddr::from(SocketAddr::from((Ipv4Addr::LOCALHOST, 2140)));
                    let buffers = [IoSlice::new(b"loom-production-realtime-send")];
                    let prestaged = match lease.prestage_realtime_send(
                        expected_lane,
                        expected_direction,
                        &buffers,
                        &destination,
                    ) {
                        Prepared { transaction, .. } => transaction,
                        Rejected { transaction, .. } => {
                            drop(transaction);
                            panic!("production prestage rejected")
                        }
                    };
                    let gate = Arc::new(AtomicUsize::new(0));
                    let prestaged = super::with_modeled_realtime_claim_time(
                        prestaged,
                        super::modeled_realtime_claim_time_v1(
                            origin + Duration::from_micros(9_900),
                        ),
                    );
                    let prestaged =
                        super::with_modeled_realtime_window_gate(prestaged, gate.as_ref());
                    let closer = {
                        let clone_operation = modeled_operation(&operations, RefcountClone);
                        let gate = Arc::clone(&gate);
                        clone_operation.terminal_release();
                        thread::spawn(move || {
                            let _closed =
                                gate.compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire);
                        })
                    };
                    let terminal = prestaged.bind_schedule(&mut schedule).submit();
                    let join_operation = modeled_operation(&operations, ThreadJoin);
                    let closer_result = closer.join();
                    join_operation.terminal_release();
                    closer_result.expect("window closer");
                    let (completion, submission) =
                        terminal.into_completion_and_submission_evidence();
                    let submitted = match submission {
                        Submitted(evidence) => {
                            evidence.terminalize();
                            assert_eq!(gate.load(Ordering::Acquire), 2);
                            assert!(completion.result().is_ok());
                            true
                        }
                        Deferred(evidence) => {
                            evidence.terminalize();
                            assert_eq!(gate.load(Ordering::Acquire), 1);
                            assert!(completion.result().is_err());
                            false
                        }
                    };
                    assert!(schedule.is_some(), "terminal returned exact schedule");
                    let calls = backend.state.lock().expect("fake backend state");
                    assert_eq!(
                        calls
                            .calls
                            .iter()
                            .filter(|call| matches!(**call, "send" | "send_to"))
                            .count(),
                        usize::from(submitted)
                    );
                    drop(calls);
                    drop(schedule.take());
                    socket_owner
                        .into_retired_control_plane()
                        .expect("retire worker socket owner");
                    socket.terminal_release();
                })
                .expect("spawn managed-socket actor");
            drop(actor);
        });
    }

    #[test]
    #[should_panic(expected = "weakened early claim entered backend after the window closed")]
    #[doc = "pkthere-evidence|scheduled-realtime-prestage-early-claim-weakened|ICMP-REALTIME-SLOT-001|negative-control|loom|net::managed_socket::realtime_send::realtime_send_loom::weakened_claim_before_final_preparation_can_submit_after_concurrent_window_close"]
    fn weakened_claim_before_final_preparation_can_submit_after_concurrent_window_close() {
        let mut model = loom::model::Builder::new();
        model.max_threads = 3;
        model.preemption_bound = Some(2);
        model.check(|| {
            let actor = thread::Builder::new()
                .stack_size(4 * 1024 * 1024)
                .spawn(weakened_early_claim_actor)
                .expect("spawn weakened actor");
            drop(actor);
        });
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn weakened_early_claim_actor() {
        let operations = ModeledAuthorityContextV1::new();
        let origin = Instant::now();
        let anchor = UtcPhaseAnchorV1::modeled(0, origin);
        let schedule =
            IcmpRealtimeScheduleV1::new(10, 0, 1, anchor, origin).expect("modeled schedule");
        let mut returned = None;
        let due = schedule
            .claim_due_owned(origin + Duration::from_millis(100), &mut returned)
            .expect("weakened early Due claim");
        let closed = Arc::new(AtomicUsize::new(0));
        let closer = {
            let clone_operation = modeled_operation(&operations, RefcountClone);
            let closed = Arc::clone(&closed);
            clone_operation.terminal_release();
            thread::spawn(move || closed.store(1, Ordering::Release))
        };
        thread::yield_now();
        let entered_backend = true;
        let _submission = due
            .complete_backend_preparation_rejected()
            .expect("weakened owner eventually returns schedule");
        let join_operation = modeled_operation(&operations, ThreadJoin);
        let closer_result = closer.join();
        join_operation.terminal_release();
        closer_result.expect("window closer");
        assert!(
            closed.load(Ordering::Acquire) == 0 || !entered_backend,
            "weakened early claim entered backend after the window closed"
        );
    }
}
#[cfg(test)]
mod realtime_send_test_support {
    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    use super::modeled_realtime_window_closed_v1;
    use super::{
        ManagedRealtimeSendV1, PrestagedManagedRealtimeSendV1, RealtimeClaimTimeV1,
        ScheduledPrestagedManagedRealtimeSendV1,
    };
    use crate::worker_support::IcmpRealtimeScheduleV1;

    #[must_use = "modeled realtime preparation must bind and terminalize its exact schedule"]
    pub(crate) struct ModeledRealtimePrestageV1<'socket, 'buffers, 'wire> {
        prestaged: PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire>,
        claim_time: RealtimeClaimTimeV1,
        #[cfg(all(loom, not(miri), not(target_env = "musl")))]
        window_gate: Option<&'buffers loom::sync::atomic::AtomicUsize>,
    }

    #[must_use = "modeled realtime transaction must submit or cancel its exact owners"]
    pub(crate) struct ModeledScheduledRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
        scheduled: ScheduledPrestagedManagedRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire>,
        claim_time: RealtimeClaimTimeV1,
        #[cfg(all(loom, not(miri), not(target_env = "musl")))]
        window_gate: Option<&'buffers loom::sync::atomic::AtomicUsize>,
    }

    pub(in crate::net::managed_socket) fn with_modeled_realtime_claim_time<
        'socket,
        'buffers,
        'wire,
    >(
        prestaged: PrestagedManagedRealtimeSendV1<'socket, 'buffers, 'wire>,
        claim_time: RealtimeClaimTimeV1,
    ) -> ModeledRealtimePrestageV1<'socket, 'buffers, 'wire> {
        ModeledRealtimePrestageV1 {
            prestaged,
            claim_time,
            #[cfg(all(loom, not(miri), not(target_env = "musl")))]
            window_gate: None,
        }
    }

    #[cfg(all(loom, not(miri), not(target_env = "musl")))]
    pub(in crate::net::managed_socket) fn with_modeled_realtime_window_gate<
        'socket,
        'buffers,
        'wire,
    >(
        mut prestaged: ModeledRealtimePrestageV1<'socket, 'buffers, 'wire>,
        gate: &'buffers loom::sync::atomic::AtomicUsize,
    ) -> ModeledRealtimePrestageV1<'socket, 'buffers, 'wire> {
        prestaged.window_gate = Some(gate);
        prestaged
    }

    impl<'socket, 'buffers, 'wire> ModeledRealtimePrestageV1<'socket, 'buffers, 'wire> {
        pub(crate) fn bind_schedule<'schedule>(
            self,
            schedule: &'schedule mut Option<IcmpRealtimeScheduleV1>,
        ) -> ModeledScheduledRealtimeSendV1<'socket, 'schedule, 'buffers, 'wire> {
            ModeledScheduledRealtimeSendV1 {
                scheduled: self.prestaged.bind_schedule(schedule),
                claim_time: self.claim_time,
                #[cfg(all(loom, not(miri), not(target_env = "musl")))]
                window_gate: self.window_gate,
            }
        }
    }

    impl<'socket> ModeledScheduledRealtimeSendV1<'socket, '_, '_, '_> {
        pub(crate) fn submit(self) -> ManagedRealtimeSendV1<'socket> {
            #[cfg(all(loom, not(miri), not(target_env = "musl")))]
            return self.submit_with_window_gate();
            #[cfg(not(all(loom, not(miri), not(target_env = "musl"))))]
            self.scheduled.submit_with_claim_time(self.claim_time)
        }

        #[cfg(all(loom, not(miri), not(target_env = "musl")))]
        fn submit_with_window_gate(mut self) -> ManagedRealtimeSendV1<'socket> {
            if let Some(gate) = self.window_gate.take()
                && gate
                    .compare_exchange(
                        0,
                        2,
                        loom::sync::atomic::Ordering::AcqRel,
                        loom::sync::atomic::Ordering::Acquire,
                    )
                    .is_err()
            {
                return self
                    .scheduled
                    .cancel_window_closed(modeled_realtime_window_closed_v1());
            }
            self.scheduled.submit_with_claim_time(self.claim_time)
        }
    }
}
