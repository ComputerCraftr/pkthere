#[cfg(not(test))]
use crate::authority::deferred_observation_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::control_plane::ClientFlowTransitionCompletionV1::Activated;
use crate::control_plane::ClientFlowTransitionCompletionV1::Rejected as ClientFlowTransitionRejected;
use crate::control_plane::ClientFlowTransitionRequestV1;
use crate::control_plane::StaleAssociationTransitionCompletionV1::Recovered;
use crate::control_plane::StaleAssociationTransitionCompletionV1::Rejected as StaleAssociationTransitionRejected;
use crate::control_plane::StaleAssociationTransitionRequestV1;
use crate::control_plane::TxRolloverRequestV1;
use crate::control_plane::WorkerClientFlowTransitionBeginV1::Published as ClientFlowTransitionPublished;
use crate::control_plane::WorkerClientFlowTransitionBeginV1::Rejected as ClientFlowTransitionPublishRejected;
use crate::control_plane::WorkerClientFlowTransitionPendingV1;
use crate::control_plane::WorkerClientFlowTransitionProgressV1::Complete as ClientFlowTransitionComplete;
use crate::control_plane::WorkerClientFlowTransitionProgressV1::Pending as ClientFlowTransitionPending;
use crate::control_plane::WorkerClientFlowTransitionReadyV1;
use crate::control_plane::WorkerStaleAssociationTransitionBeginV1::Busy as WorkerStaleAssociationTransitionBeginV1Busy;
use crate::control_plane::WorkerStaleAssociationTransitionBeginV1::Failed as WorkerStaleAssociationTransitionBeginV1Failed;
use crate::control_plane::WorkerStaleAssociationTransitionBeginV1::Published as WorkerStaleAssociationTransitionBeginV1Published;
use crate::control_plane::WorkerStaleAssociationTransitionPendingV1;
use crate::control_plane::WorkerStaleAssociationTransitionProgressV1::Complete as WorkerStaleAssociationTransitionProgressV1Complete;
use crate::control_plane::WorkerStaleAssociationTransitionProgressV1::Pending as WorkerStaleAssociationTransitionProgressV1Pending;
use crate::control_plane::WorkerStaleAssociationTransitionReadyV1;
use crate::control_plane::WorkerTxRolloverBeginV1::Published as WorkerTxRolloverBeginV1Published;
use crate::control_plane::WorkerTxRolloverBeginV1::Rejected as WorkerTxRolloverBeginV1Rejected;
use crate::control_plane::WorkerTxRolloverPendingV1;
use crate::control_plane::WorkerTxRolloverProgressV1::Complete as WorkerTxRolloverProgressV1Complete;
use crate::control_plane::WorkerTxRolloverProgressV1::Pending as WorkerTxRolloverProgressV1Pending;
use crate::control_plane::WorkerTxRolloverReadyV1;
use crate::net::packet_transaction::packet_admission::AdmittedPacketIdentityV1;
use crate::net::payload::BufferedPayload;
use crate::runtime_support::RuntimeFailure;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

type InlinePacketOwnerWidthV1 = [std::mem::MaybeUninit<u8>; std::mem::size_of::<BufferedPayload>()];

const fn inline_packet_owner_width_v1() -> InlinePacketOwnerWidthV1 {
    [std::mem::MaybeUninit::uninit(); std::mem::size_of::<BufferedPayload>()]
}

fn publish_worker_packet_transition_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(deferred_observation_emergency_failure_code(8));
}

// These transitions have different protocol state machines but deliberately
// share the same fixed, retained-core construction. Keeping the construction
// in one source definition prevents their ownership wrappers from drifting.
macro_rules! impl_retained_worker_transition_core_v1 {
    ($transition:ty, $core:ty) => {
        impl $transition {
            fn from_core(core: $core) -> Self {
                Self {
                    core: Some(ManuallyDrop::new(core)),
                }
            }
        }
    };
}

#[must_use = "client-flow transition must be consumed into its next exact state"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct ClientFlowWorkerTransitionV1 {
    core: Option<ManuallyDrop<ClientFlowWorkerTransitionCoreV1>>,
}

#[must_use]
enum ClientFlowWorkerTransitionCoreV1 {
    Ready {
        ready: WorkerClientFlowTransitionReadyV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Pending {
        pending: WorkerClientFlowTransitionPendingV1,
        payload: ManuallyDrop<BufferedPayload>,
    },
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) enum ClientFlowWorkerBeginV1 {
    Published {
        transition: ClientFlowWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Rejected {
        transition: ClientFlowWorkerTransitionV1,
        payload: ManuallyDrop<BufferedPayload>,
    },
}

#[must_use]
pub(in crate::net::packet_transaction) enum ClientFlowWorkerProgressV1 {
    Ready {
        transition: ClientFlowWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Pending {
        transition: ClientFlowWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Complete {
        transition: ClientFlowWorkerTransitionV1,
        completion: ClientFlowWorkerCompletionV1,
    },
}

pub(in crate::net::packet_transaction) struct ClientFlowAdmissionPermitV1 {
    pub(in crate::net::packet_transaction) _private: (),
}

impl ClientFlowAdmissionPermitV1 {
    pub(in crate::net::packet_transaction) const fn acknowledge_receiver_preparation(&self) {}
}

#[must_use]
pub(super) enum ClientFlowAdmissionV1 {
    Ready(ClientFlowAdmissionPermitV1),
    Pending,
}

#[must_use]
pub(in crate::net::packet_transaction) struct ActivatedClientFlowPacketV1 {
    pub(super) identity: AdmittedPacketIdentityV1,
    pub(super) payload: BufferedPayload,
}

#[must_use]
pub(in crate::net::packet_transaction) enum ClientFlowWorkerCompletionV1 {
    Activated(ActivatedClientFlowPacketV1),
    Rejected(BufferedPayload),
}

impl ActivatedClientFlowPacketV1 {
    fn after_worker_publication(
        identity: AdmittedPacketIdentityV1,
        mut payload: BufferedPayload,
    ) -> Self {
        payload.rebind_after_worker_publication(identity);
        Self { identity, payload }
    }

    pub(in crate::net::packet_transaction) fn into_payload(self) -> BufferedPayload {
        self.payload
    }
}

impl ClientFlowWorkerTransitionV1 {
    pub(in crate::net::packet_transaction) fn new(
        ready: WorkerClientFlowTransitionReadyV1,
    ) -> Self {
        Self::from_core(ClientFlowWorkerTransitionCoreV1::Ready {
            ready,
            _packet_width: inline_packet_owner_width_v1(),
        })
    }

    fn into_core(mut self) -> ClientFlowWorkerTransitionCoreV1 {
        ManuallyDrop::into_inner(self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("client-flow transition lost its exact core")
        }))
    }

    pub(in crate::net::packet_transaction) fn is_pending(&self) -> bool {
        matches!(
            self.core.as_deref(),
            Some(ClientFlowWorkerTransitionCoreV1::Pending { .. })
        )
    }

    pub(in crate::net::packet_transaction) fn begin(
        self,
        request: ClientFlowTransitionRequestV1,
        payload: BufferedPayload,
    ) -> ClientFlowWorkerBeginV1 {
        let ClientFlowWorkerTransitionCoreV1::Ready { ready, .. } = self.into_core() else {
            fatal_invariant_or_shutdown_static(
                "client-flow transition began while its exact packet was pending",
            );
        };
        match ready.begin(request) {
            ClientFlowTransitionPublished { pending, .. } => ClientFlowWorkerBeginV1::Published {
                transition: Self::from_core(ClientFlowWorkerTransitionCoreV1::Pending {
                    pending,
                    payload: ManuallyDrop::new(payload),
                }),
                _packet_width: inline_packet_owner_width_v1(),
            },
            ClientFlowTransitionPublishRejected(rejected) => {
                let ready = rejected.terminalize();
                ClientFlowWorkerBeginV1::Rejected {
                    transition: Self::from_core(ClientFlowWorkerTransitionCoreV1::Ready {
                        ready,
                        _packet_width: inline_packet_owner_width_v1(),
                    }),
                    payload: ManuallyDrop::new(payload),
                }
            }
        }
    }

    pub(in crate::net::packet_transaction) fn poll(
        self,
    ) -> Result<ClientFlowWorkerProgressV1, RuntimeFailure> {
        match self.into_core() {
            ClientFlowWorkerTransitionCoreV1::Ready { ready, .. } => {
                Ok(ClientFlowWorkerProgressV1::Ready {
                    transition: Self::from_core(ClientFlowWorkerTransitionCoreV1::Ready {
                        ready,
                        _packet_width: inline_packet_owner_width_v1(),
                    }),
                    _packet_width: inline_packet_owner_width_v1(),
                })
            }
            ClientFlowWorkerTransitionCoreV1::Pending { pending, payload } => {
                match pending.try_complete()? {
                    ClientFlowTransitionPending(pending) => {
                        Ok(ClientFlowWorkerProgressV1::Pending {
                            transition: Self::from_core(
                                ClientFlowWorkerTransitionCoreV1::Pending { pending, payload },
                            ),
                            _packet_width: inline_packet_owner_width_v1(),
                        })
                    }
                    ClientFlowTransitionComplete { ready, result } => {
                        let payload = ManuallyDrop::into_inner(payload);
                        let completion = match result {
                            Activated(identity) => ClientFlowWorkerCompletionV1::Activated(
                                ActivatedClientFlowPacketV1::after_worker_publication(
                                    identity, payload,
                                ),
                            ),
                            ClientFlowTransitionRejected => {
                                ClientFlowWorkerCompletionV1::Rejected(payload)
                            }
                        };
                        Ok(ClientFlowWorkerProgressV1::Complete {
                            transition: Self::from_core(ClientFlowWorkerTransitionCoreV1::Ready {
                                ready,
                                _packet_width: inline_packet_owner_width_v1(),
                            }),
                            completion,
                        })
                    }
                }
            }
        }
    }

    pub(in crate::net::packet_transaction) fn finish_for_worker_shutdown(
        self,
    ) -> Option<BufferedPayload> {
        match self.into_core() {
            ClientFlowWorkerTransitionCoreV1::Ready { ready, .. } => {
                ready.terminal_release();
                None
            }
            ClientFlowWorkerTransitionCoreV1::Pending {
                pending, payload, ..
            } => {
                pending.terminal_release();
                Some(ManuallyDrop::into_inner(payload))
            }
        }
    }
}

impl_retained_worker_transition_core_v1!(
    ClientFlowWorkerTransitionV1,
    ClientFlowWorkerTransitionCoreV1
);

impl Drop for ClientFlowWorkerTransitionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-worker-transitions-clientflowworkertransition-drop|drop"]
    fn drop(&mut self) {
        if self.core.is_some() {
            publish_worker_packet_transition_abandonment_v1();
        }
    }
}

#[must_use = "stale-association transition must be consumed into its next exact state"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct StaleAssociationWorkerTransitionV1 {
    core: Option<ManuallyDrop<StaleAssociationWorkerTransitionCoreV1>>,
}

#[must_use]
enum StaleAssociationWorkerTransitionCoreV1 {
    Ready {
        ready: WorkerStaleAssociationTransitionReadyV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Pending {
        pending: WorkerStaleAssociationTransitionPendingV1,
        payload: ManuallyDrop<BufferedPayload>,
    },
}

#[must_use]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) enum StaleAssociationWorkerBeginV1 {
    Published {
        transition: StaleAssociationWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Rejected {
        transition: StaleAssociationWorkerTransitionV1,
        payload: ManuallyDrop<BufferedPayload>,
    },
    Failed(StaleAssociationWorkerPublicationFailureV1),
}

#[must_use = "failed stale-association publication must retire its exact packet and lane owners"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct StaleAssociationWorkerPublicationFailureV1 {
    rejected: ManuallyDrop<Option<crate::control_plane::FailedWorkerStaleAssociationTransitionV1>>,
    payload: ManuallyDrop<Option<BufferedPayload>>,
}

impl StaleAssociationWorkerPublicationFailureV1 {
    pub(in crate::net::packet_transaction) fn terminalize(
        mut self,
        stats: &mut crate::stats::StatsRecorder,
    ) -> RuntimeFailure {
        self.payload
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "failed stale-association publication lost its retained packet",
                )
            })
            .bind_retire_without_send(stats)
            .terminalize();
        self.rejected
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "failed stale-association publication lost its causal lane failure",
                )
            })
            .terminalize()
    }
}

impl Drop for StaleAssociationWorkerPublicationFailureV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-stale-association-publication-failure|drop"]
    fn drop(&mut self) {
        if self.rejected.is_some() || self.payload.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(deferred_observation_emergency_failure_code(25));
        }
    }
}

#[must_use]
pub(in crate::net::packet_transaction) enum StaleAssociationWorkerProgressV1 {
    Ready {
        transition: StaleAssociationWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Pending {
        transition: StaleAssociationWorkerTransitionV1,
        _packet_width: InlinePacketOwnerWidthV1,
    },
    Complete {
        transition: StaleAssociationWorkerTransitionV1,
        completion: StaleAssociationWorkerCompletionV1,
    },
    Failed(StaleAssociationWorkerPollFailureV1),
}

#[must_use]
pub(in crate::net::packet_transaction) enum StaleAssociationWorkerCompletionV1 {
    Recovered(BufferedPayload),
    Rejected(BufferedPayload),
}

#[must_use = "failed stale-association polling must retire its packet before worker finality"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct StaleAssociationWorkerPollFailureV1 {
    payload: ManuallyDrop<Option<BufferedPayload>>,
    failure: Option<RuntimeFailure>,
}

impl StaleAssociationWorkerPollFailureV1 {
    pub(in crate::net::packet_transaction) fn terminalize(
        mut self,
        stats: &mut crate::stats::StatsRecorder,
    ) -> RuntimeFailure {
        self.payload
            .take()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "stale-association poll failure lost its retained packet",
                )
            })
            .bind_retire_without_send(stats)
            .terminalize();
        self.failure.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "stale-association poll failure lost causal failure evidence",
            )
        })
    }
}

impl Drop for StaleAssociationWorkerPollFailureV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-stale-association-poll-failure|drop"]
    fn drop(&mut self) {
        if self.payload.is_some() {
            publish_worker_packet_transition_abandonment_v1();
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod failure_allocation_tests {
    use super::StaleAssociationWorkerPollFailureV1;
    use crate::allocation_test_support::{count_allocations, count_deallocations};
    use crate::cli::SupportedProtocol;
    use crate::net::payload::{BufferedPayload, PayloadEvent};
    use crate::runtime_support::RuntimeFailure;
    use std::mem::ManuallyDrop;
    use std::time::Instant;

    fn packet() -> BufferedPayload {
        let event = PayloadEvent::user_payload_plain(SupportedProtocol::UDP, b"retained");
        BufferedPayload::from_event_at(&event, None, Instant::now())
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-stale-association-poll-failure|drop"]
    fn abandoned_poll_failure_retains_packet_without_heap_work() {
        let owner: StaleAssociationWorkerPollFailureV1 = StaleAssociationWorkerPollFailureV1 {
            payload: ManuallyDrop::new(Some(packet())),
            failure: Some(RuntimeFailure::fatal_static("test causal failure")),
        };
        let (((), allocations), deallocations) =
            count_deallocations(|| count_allocations(|| drop(owner)));
        assert_eq!(allocations, 0);
        assert_eq!(deallocations, 0);
    }
}

impl StaleAssociationWorkerTransitionV1 {
    pub(in crate::net::packet_transaction) fn new(
        ready: WorkerStaleAssociationTransitionReadyV1,
    ) -> Self {
        Self::from_core(StaleAssociationWorkerTransitionCoreV1::Ready {
            ready,
            _packet_width: inline_packet_owner_width_v1(),
        })
    }

    fn into_core(mut self) -> StaleAssociationWorkerTransitionCoreV1 {
        ManuallyDrop::into_inner(self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("stale-association transition lost its exact core")
        }))
    }

    pub(in crate::net::packet_transaction) fn begin(
        self,
        request: StaleAssociationTransitionRequestV1,
        payload: BufferedPayload,
    ) -> StaleAssociationWorkerBeginV1 {
        let StaleAssociationWorkerTransitionCoreV1::Ready { ready, .. } = self.into_core() else {
            fatal_invariant_or_shutdown_static(
                "stale-association transition began while its exact packet was pending",
            );
        };
        match ready.begin(request) {
            WorkerStaleAssociationTransitionBeginV1Published { pending, .. } => {
                StaleAssociationWorkerBeginV1::Published {
                    transition: Self::from_core(StaleAssociationWorkerTransitionCoreV1::Pending {
                        pending,
                        payload: ManuallyDrop::new(payload),
                    }),
                    _packet_width: inline_packet_owner_width_v1(),
                }
            }
            WorkerStaleAssociationTransitionBeginV1Busy(rejected) => {
                let ready = rejected.terminalize();
                StaleAssociationWorkerBeginV1::Rejected {
                    transition: Self::from_core(StaleAssociationWorkerTransitionCoreV1::Ready {
                        ready,
                        _packet_width: inline_packet_owner_width_v1(),
                    }),
                    payload: ManuallyDrop::new(payload),
                }
            }
            WorkerStaleAssociationTransitionBeginV1Failed(rejected) => {
                StaleAssociationWorkerBeginV1::Failed(StaleAssociationWorkerPublicationFailureV1 {
                    rejected: ManuallyDrop::new(Some(rejected)),
                    payload: ManuallyDrop::new(Some(payload)),
                })
            }
        }
    }

    pub(in crate::net::packet_transaction) fn poll(self) -> StaleAssociationWorkerProgressV1 {
        match self.into_core() {
            StaleAssociationWorkerTransitionCoreV1::Ready { ready, .. } => {
                StaleAssociationWorkerProgressV1::Ready {
                    transition: Self::from_core(StaleAssociationWorkerTransitionCoreV1::Ready {
                        ready,
                        _packet_width: inline_packet_owner_width_v1(),
                    }),
                    _packet_width: inline_packet_owner_width_v1(),
                }
            }
            StaleAssociationWorkerTransitionCoreV1::Pending { pending, payload } => {
                let progress = match pending.try_complete() {
                    Ok(progress) => progress,
                    Err(failure) => {
                        return StaleAssociationWorkerProgressV1::Failed(
                            StaleAssociationWorkerPollFailureV1 {
                                payload: ManuallyDrop::new(Some(ManuallyDrop::into_inner(payload))),
                                failure: Some(failure),
                            },
                        );
                    }
                };
                match progress {
                    WorkerStaleAssociationTransitionProgressV1Pending(pending) => {
                        StaleAssociationWorkerProgressV1::Pending {
                            transition: Self::from_core(
                                StaleAssociationWorkerTransitionCoreV1::Pending {
                                    pending,
                                    payload,
                                },
                            ),
                            _packet_width: inline_packet_owner_width_v1(),
                        }
                    }
                    WorkerStaleAssociationTransitionProgressV1Complete { ready, result } => {
                        let payload = ManuallyDrop::into_inner(payload);
                        let completion = match result {
                            Recovered => StaleAssociationWorkerCompletionV1::Recovered(payload),
                            StaleAssociationTransitionRejected => {
                                StaleAssociationWorkerCompletionV1::Rejected(payload)
                            }
                        };
                        StaleAssociationWorkerProgressV1::Complete {
                            transition: Self::from_core(
                                StaleAssociationWorkerTransitionCoreV1::Ready {
                                    ready,
                                    _packet_width: inline_packet_owner_width_v1(),
                                },
                            ),
                            completion,
                        }
                    }
                }
            }
        }
    }

    pub(in crate::net::packet_transaction) fn finish_for_worker_shutdown(
        self,
    ) -> Option<BufferedPayload> {
        match self.into_core() {
            StaleAssociationWorkerTransitionCoreV1::Ready { ready, .. } => {
                ready.terminal_release();
                None
            }
            StaleAssociationWorkerTransitionCoreV1::Pending {
                pending, payload, ..
            } => {
                pending.terminal_release();
                Some(ManuallyDrop::into_inner(payload))
            }
        }
    }
}

impl_retained_worker_transition_core_v1!(
    StaleAssociationWorkerTransitionV1,
    StaleAssociationWorkerTransitionCoreV1
);

impl Drop for StaleAssociationWorkerTransitionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-worker-transitions-staleassociationworkertransition-drop|drop"]
    fn drop(&mut self) {
        if self.core.is_some() {
            publish_worker_packet_transition_abandonment_v1();
        }
    }
}

#[must_use]
pub(crate) struct TxRolloverPacketPermitV1 {
    _private: (),
}
impl TxRolloverPacketPermitV1 {
    pub(crate) const fn consume(self) {}
}

#[must_use]
pub(in crate::net::packet_transaction) enum TxRolloverWorkerCompletionV1 {
    Activated(TxRolloverPacketPermitV1),
    AwaitingHandshake,
    Consumed(TxRolloverPacketPermitV1),
}

#[must_use]
enum TxRolloverWorkerTransitionCoreV1 {
    Ready(WorkerTxRolloverReadyV1),
    Pending(WorkerTxRolloverPendingV1),
}

#[must_use = "Tx rollover transition must be consumed into its next exact state"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) struct TxRolloverWorkerTransitionV1 {
    core: Option<ManuallyDrop<TxRolloverWorkerTransitionCoreV1>>,
}

#[must_use = "the exact worker Tx-rollover begin state must be retained"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(in crate::net::packet_transaction) enum TxRolloverWorkerBeginV1 {
    Published(TxRolloverWorkerTransitionV1),
    Rejected(TxRolloverWorkerTransitionV1),
}

#[must_use]
pub(in crate::net::packet_transaction) enum TxRolloverWorkerProgressV1 {
    Pending(TxRolloverWorkerTransitionV1),
    Complete {
        transition: TxRolloverWorkerTransitionV1,
        completion: TxRolloverWorkerCompletionV1,
    },
}

impl TxRolloverWorkerTransitionV1 {
    pub(in crate::net::packet_transaction) fn new(ready: WorkerTxRolloverReadyV1) -> Self {
        Self::from_core(TxRolloverWorkerTransitionCoreV1::Ready(ready))
    }

    fn into_core(mut self) -> TxRolloverWorkerTransitionCoreV1 {
        ManuallyDrop::into_inner(self.core.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("Tx rollover transition lost its exact core")
        }))
    }

    pub(in crate::net::packet_transaction) fn begin(
        self,
        request: TxRolloverRequestV1,
    ) -> TxRolloverWorkerBeginV1 {
        let core = self.into_core();
        let TxRolloverWorkerTransitionCoreV1::Ready(ready) = core else {
            request.finish_redundant();
            return TxRolloverWorkerBeginV1::Rejected(Self::from_core(core));
        };
        match ready.begin(request) {
            WorkerTxRolloverBeginV1Published(pending) => {
                TxRolloverWorkerBeginV1::Published(Self::from_core(
                    TxRolloverWorkerTransitionCoreV1::Pending(ManuallyDrop::into_inner(pending)),
                ))
            }
            WorkerTxRolloverBeginV1Rejected(ready) => {
                TxRolloverWorkerBeginV1::Rejected(Self::from_core(
                    TxRolloverWorkerTransitionCoreV1::Ready(ManuallyDrop::into_inner(ready)),
                ))
            }
        }
    }

    pub(in crate::net::packet_transaction) fn poll(
        self,
    ) -> Result<TxRolloverWorkerProgressV1, RuntimeFailure> {
        let core = self.into_core();
        let TxRolloverWorkerTransitionCoreV1::Pending(pending) = core else {
            return Ok(TxRolloverWorkerProgressV1::Pending(Self::from_core(core)));
        };
        match pending.try_complete()? {
            WorkerTxRolloverProgressV1Pending(pending) => Ok(TxRolloverWorkerProgressV1::Pending(
                Self::from_core(TxRolloverWorkerTransitionCoreV1::Pending(pending)),
            )),
            WorkerTxRolloverProgressV1Complete { ready, result } => {
                let completion = if result.is_activated() {
                    TxRolloverWorkerCompletionV1::Activated(TxRolloverPacketPermitV1 {
                        _private: (),
                    })
                } else if result.is_awaiting_handshake() {
                    TxRolloverWorkerCompletionV1::AwaitingHandshake
                } else {
                    TxRolloverWorkerCompletionV1::Consumed(TxRolloverPacketPermitV1 {
                        _private: (),
                    })
                };
                Ok(TxRolloverWorkerProgressV1::Complete {
                    transition: Self::from_core(TxRolloverWorkerTransitionCoreV1::Ready(ready)),
                    completion,
                })
            }
        }
    }

    pub(in crate::net::packet_transaction) fn into_shutdown_payload(
        self,
    ) -> Option<BufferedPayload> {
        match self.into_core() {
            TxRolloverWorkerTransitionCoreV1::Ready(ready) => ready.terminal_release(),
            TxRolloverWorkerTransitionCoreV1::Pending(pending) => pending.terminal_release(),
        }
        None
    }
}

impl_retained_worker_transition_core_v1!(
    TxRolloverWorkerTransitionV1,
    TxRolloverWorkerTransitionCoreV1
);

impl Drop for TxRolloverWorkerTransitionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-client-loop-worker-transitions-txrolloverworkertransition-drop|drop"]
    fn drop(&mut self) {
        if self.core.is_some() {
            publish_worker_packet_transition_abandonment_v1();
        }
    }
}
