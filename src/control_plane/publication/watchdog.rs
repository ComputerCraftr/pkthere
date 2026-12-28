use crate::atomic_core::IdleTransitionAttempt::{Authorized, Cancelled, NotDue};
use crate::atomic_core::{
    IdleTransitionBackend, MonotonicClockV1 as _, RevalidatedDeadlineV1, SystemMonotonicClockV1,
    attempt_idle_transition,
};
use crate::authority::clone_shared_owner;
use crate::cli::MAX_FORWARDING_THREADS;
use crate::cli::{RuntimeConfig, TimeoutAction, WorkerFlowMode};
use crate::control_plane::{
    ControlSyncPayloadsV1, IcmpSequenceControlOwnersV1, MaintenanceRepairPermitV1,
    PendingWorkerPublicationV1, WorkerControlWakePermitV1, WorkerSendPublicationCoordinatorV1,
};
use crate::deferred_observability::{
    DiagnosticLevelV1::{Error, Warning},
    DiagnosticReasonV1::Lifecycle,
    publish_worker_reason,
};
use crate::flow_state::{
    ClientFlowTransactionV1, ExpiredPendingIcmpClientLock, ExpiredReplyIdHandshakeV1,
    FlowAuthorityError, FlowRuntimeStateV1, StagedClientFlowPublicationV1,
};
use crate::net::sock_mgr::{
    ClearedClientFlow, ClientFlowClearPreflightV1, SequencePairResetPublicationV1, SocketManager,
};
use crate::runtime_support::{
    FailureClass::RetryableContention, RuntimeFailure, ShutdownControllerV1,
    acknowledge_unavailable_target_input, publish_process_fatal_static,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

#[path = "watchdog_cancellation.rs"]
mod cancellation;
use cancellation::{
    BoundWatchdogAuthorizedPreclearCancellationV1, BoundWatchdogPreflightCancellationV1,
};
#[path = "watchdog_snapshot.rs"]
mod watchdog_snapshot;
pub(in crate::control_plane) use watchdog_snapshot::watchdog_deadline_for_flow_v1;
use watchdog_snapshot::{
    handshake_timeout_reached, watchdog_flow_snapshot, watchdog_flow_snapshot_at,
};
#[path = "watchdog_publication.rs"]
mod complete_publication;
pub(super) use complete_publication::PendingWatchdogPublicationV1;

struct WatchdogManagerIndexWorkspaceV1 {
    indices: [usize; MAX_FORWARDING_THREADS],
    len: usize,
}

impl WatchdogManagerIndexWorkspaceV1 {
    fn prepare(mode: WorkerFlowMode, manager_count: usize, flow_index: usize) -> Result<Self, ()> {
        let mut workspace = Self {
            indices: [0; MAX_FORWARDING_THREADS],
            len: 0,
        };
        if mode == WorkerFlowMode::SharedFlow {
            if manager_count > workspace.indices.len() {
                return Err(());
            }
            for (manager_index, slot) in workspace.indices[..manager_count].iter_mut().enumerate() {
                *slot = manager_index;
            }
            workspace.len = manager_count;
        } else {
            workspace.indices[0] = flow_index;
            workspace.len = 1;
        }
        Ok(workspace)
    }

    fn as_slice(&self) -> &[usize] {
        &self.indices[..self.len]
    }
}

pub(in crate::control_plane) fn service_watchdog_control_plane_v1(
    schedule: crate::control_plane::WatchdogScheduleV1<'_>,
    sock_mgrs: &mut [SocketManager],
    flow_states: &[Arc<FlowRuntimeStateV1>],
    exit_code_set: &ShutdownControllerV1,
    sequences: &mut IcmpSequenceControlOwnersV1,
    worker_publications: &mut WorkerSendPublicationCoordinatorV1,
    sync_payloads: &mut ControlSyncPayloadsV1,
) -> Result<Option<PendingWorkerPublicationV1>, RuntimeFailure> {
    let crate::control_plane::WatchdogScheduleV1 { cfg, due } = schedule;
    for idx in due.watchdog_indices() {
        let flow_state = flow_states.get(idx).ok_or_else(|| {
            RuntimeFailure::fatal_static("watchdog deadline referenced an unknown flow")
        })?;
        if flow_state
            .repair_maintenance_schedule_control_plane(MaintenanceRepairPermitV1::new())
            .is_err()
        {
            publish_process_fatal_static("control-plane maintenance schedule repair failed");
            return Err(RuntimeFailure::fatal_static(
                "control-plane maintenance schedule repair failed",
            ));
        }
        let manager_indices =
            WatchdogManagerIndexWorkspaceV1::prepare(cfg.worker_flow_mode, sock_mgrs.len(), idx)
                .map_err(|()| {
                    RuntimeFailure::fatal_static(
                        "watchdog manager set exceeds preallocated index workspace",
                    )
                })?;
        match (WatchdogIdleLifecycleV1 {
            deadline: WatchdogDeadlineAuthorityV1::from_runtime_policy(flow_state, cfg),
            flow_state,
            managers: sock_mgrs,
            manager_indices: manager_indices.as_slice(),
            shutdown: exit_code_set,
            action: cfg.on_timeout,
            cfg,
            flow_index: idx,
            sequences,
            worker_publications,
            sync_payloads,
        })
        .execute()
        {
            Ok(Err(WatchdogNoPublicationV1::StopSharedFlow)) => break,
            Ok(Err(WatchdogNoPublicationV1::NotDue)) => continue,
            Ok(Err(WatchdogNoPublicationV1::ExitRequested)) => {
                publish_worker_reason(Warning, Lifecycle, [9, cfg.timeout_secs, idx as u64, 0])
                    .discard_observational();
                return Ok(None);
            }
            Ok(Ok(pending)) => return Ok(Some(pending)),
            Err(failure) => {
                publish_worker_reason(
                    Error,
                    Lifecycle,
                    [failure.code(), idx as u64, failure.detail_code(), 0],
                )
                .discard_observational();
                publish_process_fatal_static(failure.message());
                return Err(RuntimeFailure::fatal_static(failure.message()));
            }
        }
    }
    Ok(None)
}

struct RuntimeIdleTransition {
    flow_state: Arc<FlowRuntimeStateV1>,
    idle_timeout: Duration,
}

/// Closed owner of pending-client timeout sampling and terminal release.
/// Callers cannot supply a timestamp or retain the flow reservation.
#[must_use]
struct PendingClientExpiryLifecycleV1<'state> {
    flow_state: &'state FlowRuntimeStateV1,
}

impl<'state> PendingClientExpiryLifecycleV1<'state> {
    const fn new(flow_state: &'state FlowRuntimeStateV1) -> Self {
        Self { flow_state }
    }

    fn execute(self) -> Result<Option<ExpiredPendingIcmpClientLock>, FlowAuthorityError> {
        let clock = SystemMonotonicClockV1;
        let tentative = watchdog_flow_snapshot_at(self.flow_state)?;
        if !tentative
            .pending_icmp_client_deadline
            .is_some_and(|deadline| clock.sample() >= deadline)
        {
            return Ok(None);
        }
        let expired = self
            .flow_state
            .expire_pending_icmp_client_lock_control_plane(clock.sample())?;
        Ok(expired)
    }
}

#[must_use = "watchdog payload retirement evidence must remain in its exact transaction"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
struct WatchdogPayloadRetiredV1 {
    flow_index: usize,
}

#[must_use = "cleared watchdog ownership must publish or remain retained for abandonment"]
struct WatchdogIdleClearedV1<'publication> {
    resources: std::mem::ManuallyDrop<Option<WatchdogClearedResourcesV1>>,
    coordinator: Option<&'publication mut WorkerSendPublicationCoordinatorV1>,
}

struct WatchdogClearedResourcesV1 {
    cleared: ClearedClientFlow,
    expired_handshake: Option<ExpiredReplyIdHandshakeV1>,
    flow: Option<StagedClientFlowPublicationV1<'static>>,
    flow_owner: Option<Arc<FlowRuntimeStateV1>>,
    flow_index: usize,
    worker_sequences: Option<crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1>,
}

/// Private one-shot input assembled only by the watchdog lifecycle before any
/// clear stage starts. It prevents the preparation helper from accepting a
/// later, independently selected flow/payload/publication authority.
struct WatchdogClearBindingV1<'owners, 'flow> {
    sequences: &'owners mut IcmpSequenceControlOwnersV1,
    payloads: &'owners mut ControlSyncPayloadsV1,
    coordinator: &'owners mut WorkerSendPublicationCoordinatorV1,
    flow_owner: &'flow Arc<FlowRuntimeStateV1>,
    flow_index: usize,
}

/// Consuming owner of the sequence reset and every temporary worker
/// capability needed by the same watchdog clear. No error can return after
/// capability minting without executing the explicit control-plane terminal.
#[must_use = "prepared watchdog clear must execute or retain exact sequence custody"]
struct PreparedWatchdogClearV1<'owners> {
    reservation: std::mem::ManuallyDrop<Option<ClientFlowTransactionV1<'static>>>,
    protocol_reset: std::mem::ManuallyDrop<Option<SequencePairResetPublicationV1<'owners>>>,
    worker_sequences:
        std::mem::ManuallyDrop<Option<crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1>>,
    flow_owner: std::mem::ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
    flow_index: usize,
    expired_handshake: Option<ExpiredReplyIdHandshakeV1>,
    prior_payload_retirement: Option<WatchdogPayloadRetiredV1>,
    payloads: Option<&'owners mut ControlSyncPayloadsV1>,
    coordinator: Option<&'owners mut WorkerSendPublicationCoordinatorV1>,
}

#[must_use = "cleared watchdog sequence must stage publication or retain exact custody"]
struct ClearedWatchdogSequenceV1<'owners> {
    reservation: std::mem::ManuallyDrop<Option<ClientFlowTransactionV1<'static>>>,
    cleared: std::mem::ManuallyDrop<Option<ClearedClientFlow>>,
    worker_sequences:
        std::mem::ManuallyDrop<Option<crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1>>,
    flow_owner: std::mem::ManuallyDrop<Option<Arc<FlowRuntimeStateV1>>>,
    flow_index: usize,
    expired_handshake: Option<ExpiredReplyIdHandshakeV1>,
    prior_payload_retirement: Option<WatchdogPayloadRetiredV1>,
    payloads: Option<&'owners mut ControlSyncPayloadsV1>,
    coordinator: Option<&'owners mut WorkerSendPublicationCoordinatorV1>,
}

impl<'owners> PreparedWatchdogClearV1<'owners> {
    fn prepare(
        binding: WatchdogClearBindingV1<'owners, '_>,
        expired_handshake: Option<ExpiredReplyIdHandshakeV1>,
        prior_payload_retirement: Option<WatchdogPayloadRetiredV1>,
        authorization: WatchdogIdleAuthorizationV1,
    ) -> Result<Self, WatchdogIdleFailureV1> {
        let WatchdogClearBindingV1 {
            sequences,
            payloads,
            coordinator,
            flow_owner,
            flow_index,
        } = binding;
        let WatchdogIdleAuthorizationV1 {
            reservation,
            deadline: _,
        } = authorization;
        let worker_sequences = match sequences.worker_capabilities() {
            Ok(worker_sequences) => worker_sequences,
            Err(_) => {
                reservation
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                return Err(WatchdogIdleFailureV1::SequenceReset);
            }
        };
        let protocol_reset = match sequences.prepare_client_flow_reset(flow_index, None) {
            Ok(protocol_reset) => protocol_reset,
            Err(_) => {
                worker_sequences.retire_control_plane();
                reservation
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                return Err(WatchdogIdleFailureV1::SequenceReset);
            }
        };
        Ok(Self {
            reservation: std::mem::ManuallyDrop::new(Some(reservation)),
            protocol_reset: std::mem::ManuallyDrop::new(Some(protocol_reset)),
            worker_sequences: std::mem::ManuallyDrop::new(Some(worker_sequences)),
            flow_owner: std::mem::ManuallyDrop::new(Some(clone_shared_owner(flow_owner))),
            flow_index,
            expired_handshake,
            prior_payload_retirement,
            payloads: Some(payloads),
            coordinator: Some(coordinator),
        })
    }

    fn cancel_missing_preflight(mut self) -> Result<(), WatchdogIdleFailureV1> {
        let _reset = self.protocol_reset.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog cancellation lost sequence reset transaction",
            )
        });
        self.worker_sequences
            .take()
            .unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "watchdog cancellation lost sequence finality",
                )
            })
            .retire_control_plane();
        drop(self.flow_owner.take());
        self.reservation
            .take()
            .unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "watchdog cancellation lost flow reservation",
                )
            })
            .cancel_unpublished()
            .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)
    }

    fn clear(
        mut self,
        managers: &mut [SocketManager],
        preflight: ClientFlowClearPreflightV1,
    ) -> Result<
        Result<ClearedWatchdogSequenceV1<'owners>, WatchdogNoPublicationV1>,
        WatchdogIdleFailureV1,
    > {
        let reservation = self.reservation.as_mut().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog clear lost bound flow reservation",
            )
        });
        match SocketManager::clear_client_flow_group_with_preflight(
            managers,
            preflight,
            reservation,
            self.protocol_reset.take().unwrap_or_else(|| {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "watchdog clear lost sequence reset transaction",
                )
            }),
        ) {
            Ok(cleared) => Ok(Ok(ClearedWatchdogSequenceV1 {
                reservation: std::mem::ManuallyDrop::new(self.reservation.take()),
                cleared: std::mem::ManuallyDrop::new(Some(cleared)),
                worker_sequences: std::mem::ManuallyDrop::new(Some(
                    self.worker_sequences.take().unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog clear lost sequence finality",
                        )
                    }),
                )),
                flow_owner: std::mem::ManuallyDrop::new(self.flow_owner.take()),
                flow_index: self.flow_index,
                expired_handshake: self.expired_handshake.take(),
                prior_payload_retirement: self.prior_payload_retirement.take(),
                payloads: self.payloads.take(),
                coordinator: self.coordinator.take(),
            })),
            Err(error) => {
                let retryable = error.class() == RetryableContention;
                self.worker_sequences
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog clear failure lost sequence finality",
                        )
                    })
                    .retire_control_plane();
                if retryable && let Some(flow) = self.flow_owner.as_ref() {
                    flow.notify_worker_control_plane(WorkerControlWakePermitV1::new());
                }
                drop(self.flow_owner.take());
                self.reservation
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog clear failure lost flow reservation",
                        )
                    })
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                if retryable {
                    Ok(Err(WatchdogNoPublicationV1::NotDue))
                } else {
                    Err(WatchdogIdleFailureV1::ClientFlowClear(
                        error.diagnostic_code(),
                    ))
                }
            }
        }
    }
}

impl<'owners> ClearedWatchdogSequenceV1<'owners> {
    fn stage(mut self) -> Result<WatchdogIdleClearedV1<'owners>, WatchdogIdleFailureV1> {
        let flow_index = self.flow_index;
        if let Some(prior) = self.prior_payload_retirement.take() {
            if prior.flow_index != flow_index {
                self.worker_sequences
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog payload binding failure lost sequence finality",
                        )
                    })
                    .retire_control_plane();
                self.reservation
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog payload binding failure lost flow reservation",
                        )
                    })
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                return Err(WatchdogIdleFailureV1::PayloadRetirement);
            }
        } else {
            let retirement = if self.expired_handshake.is_some() {
                self.payloads
                    .as_deref_mut()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog staging lost payload retirement authority",
                        )
                    })
                    .timeout_flow(flow_index)
            } else {
                self.payloads
                    .as_deref_mut()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog staging lost payload retirement authority",
                        )
                    })
                    .reset_flow(flow_index)
            };
            if retirement.is_err() {
                self.worker_sequences
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog payload retirement failure lost sequence finality",
                        )
                    })
                    .retire_control_plane();
                self.reservation
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog payload retirement failure lost flow reservation",
                        )
                    })
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                return Err(WatchdogIdleFailureV1::PayloadRetirement);
            }
        }
        let reservation = self.reservation.take().unwrap_or_else(|| {
            crate::runtime_support::fatal_invariant_or_shutdown_static(
                "watchdog staging lost bound flow reservation",
            )
        });
        let flow = match reservation.into_staged_worker_publication() {
            Ok(flow) => flow,
            Err(_) => {
                self.worker_sequences
                    .take()
                    .unwrap_or_else(|| {
                        crate::runtime_support::fatal_invariant_or_shutdown_static(
                            "watchdog staging failure lost sequence finality",
                        )
                    })
                    .retire_control_plane();
                return Err(WatchdogIdleFailureV1::ReservationCompletion);
            }
        };
        Ok(WatchdogIdleClearedV1 {
            coordinator: self.coordinator.take(),
            resources: std::mem::ManuallyDrop::new(Some(WatchdogClearedResourcesV1 {
                cleared: self.cleared.take().unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "watchdog staging lost cleared socket resources",
                    )
                }),
                expired_handshake: self.expired_handshake.take(),
                flow: Some(flow),
                flow_owner: self.flow_owner.take(),
                flow_index,
                worker_sequences: Some(self.worker_sequences.take().unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "watchdog staging lost sequence finality",
                    )
                })),
            })),
        })
    }
}

impl Drop for PreparedWatchdogClearV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-prepared-watchdog-clear|drop"]
    fn drop(&mut self) {
        if self.reservation.is_some()
            || self.protocol_reset.is_some()
            || self.worker_sequences.is_some()
        {
            super::record_worker_activation_abandonment_v1(22);
        }
    }
}

impl Drop for ClearedWatchdogSequenceV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-cleared-watchdog-sequence|drop"]
    fn drop(&mut self) {
        if self.reservation.is_some() || self.cleared.is_some() || self.worker_sequences.is_some() {
            super::record_worker_activation_abandonment_v1(23);
        }
    }
}

#[derive(Clone, Copy)]
#[must_use]
enum WatchdogNoPublicationV1 {
    NotDue,
    StopSharedFlow,
    ExitRequested,
}

#[derive(Clone, Copy)]
#[must_use]
enum WatchdogIdleFailureV1 {
    TimeoutAuthority,
    HandshakeExpiry,
    ClientFlowClear(u64),
    SequenceReset,
    PayloadRetirement,
    WorkerPublication,
    ReservationCompletion,
}

impl WatchdogIdleFailureV1 {
    const fn code(self) -> u64 {
        match self {
            Self::TimeoutAuthority => 3,
            Self::HandshakeExpiry => 4,
            Self::ClientFlowClear(_) => 5,
            Self::ReservationCompletion => 6,
            Self::SequenceReset => 7,
            Self::PayloadRetirement => 10,
            Self::WorkerPublication => 11,
        }
    }

    const fn message(self) -> &'static str {
        match self {
            Self::TimeoutAuthority => "watchdog timeout transition failed",
            Self::HandshakeExpiry => "watchdog handshake expiry failed",
            Self::ClientFlowClear(_) => "watchdog client-lock cleanup failed",
            Self::ReservationCompletion => "watchdog client-lock completion failed",
            Self::SequenceReset => "watchdog sequence reset failed",
            Self::PayloadRetirement => "watchdog payload retirement failed",
            Self::WorkerPublication => "watchdog worker publication failed",
        }
    }

    const fn detail_code(self) -> u64 {
        match self {
            Self::ClientFlowClear(code) => code,
            _ => 0,
        }
    }
}

/// Closed owner of the timeout decision and its terminal disposition.
///
/// The caller receives only observational output after every flow/manager
/// authority has been released. It cannot retain the reservation, choose a
/// terminal state, or manually order clear versus completion.
#[must_use]
struct WatchdogIdleLifecycleV1<'state, 'manager, 'publication, 'shutdown> {
    deadline: WatchdogDeadlineAuthorityV1,
    flow_state: &'state Arc<FlowRuntimeStateV1>,
    managers: &'manager mut [SocketManager],
    manager_indices: &'manager [usize],
    shutdown: &'shutdown ShutdownControllerV1,
    action: TimeoutAction,
    cfg: &'state RuntimeConfig,
    flow_index: usize,
    sequences: &'publication mut IcmpSequenceControlOwnersV1,
    worker_publications: &'publication mut WorkerSendPublicationCoordinatorV1,
    sync_payloads: &'publication mut ControlSyncPayloadsV1,
}

impl<'state, 'manager, 'publication, 'shutdown>
    WatchdogIdleLifecycleV1<'state, 'manager, 'publication, 'shutdown>
{
    fn execute(
        mut self,
    ) -> Result<Result<PendingWorkerPublicationV1, WatchdogNoPublicationV1>, WatchdogIdleFailureV1>
    {
        let prior_payload_retirement =
            match PendingClientExpiryLifecycleV1::new(self.flow_state).execute() {
                Ok(None) => None,
                Ok(Some(expired)) => {
                    publish_worker_reason(
                        Warning,
                        Lifecycle,
                        [
                            2,
                            self.cfg.icmp_handshake_timeout_secs,
                            self.flow_index as u64,
                            expired.trace.packet_id,
                        ],
                    )
                    .discard_observational();
                    self.sync_payloads
                        .timeout_flow(self.flow_index)
                        .map_err(|_| WatchdogIdleFailureV1::PayloadRetirement)?;
                    Some(WatchdogPayloadRetiredV1 {
                        flow_index: self.flow_index,
                    })
                }
                Err(error) if error.class().is_fatal() => {
                    acknowledge_unavailable_target_input(error);
                    return Err(WatchdogIdleFailureV1::TimeoutAuthority);
                }
                Err(_) => return Ok(Err(WatchdogNoPublicationV1::NotDue)),
            };
        let flow_snapshot = match watchdog_flow_snapshot(self.flow_state) {
            Ok(snapshot) => snapshot,
            Err(error) if error.class().is_fatal() => {
                acknowledge_unavailable_target_input(error);
                return Err(WatchdogIdleFailureV1::TimeoutAuthority);
            }
            Err(_) => return Ok(Err(WatchdogNoPublicationV1::NotDue)),
        };
        if !flow_snapshot.locked {
            return Ok(Err(
                if self.cfg.worker_flow_mode == WorkerFlowMode::SharedFlow {
                    WatchdogNoPublicationV1::StopSharedFlow
                } else {
                    WatchdogNoPublicationV1::NotDue
                },
            ));
        }
        let mut clear_preflight = if self.action == TimeoutAction::Drop {
            if !self
                .deadline
                .tentatively_due()
                .map_err(|_| WatchdogIdleFailureV1::TimeoutAuthority)?
            {
                return Ok(Err(WatchdogNoPublicationV1::NotDue));
            }
            Some(
                SocketManager::preflight_client_flow_clear(
                    self.managers,
                    self.manager_indices.iter().copied(),
                )
                .map_err(|error| WatchdogIdleFailureV1::ClientFlowClear(error.diagnostic_code()))?,
            )
        } else {
            None
        };
        let authorization = match self.deadline.attempt() {
            Ok(Some(authorization)) => authorization,
            Ok(None) => {
                BoundWatchdogPreflightCancellationV1::bind(clear_preflight).terminalize()?;
                return Ok(Err(WatchdogNoPublicationV1::NotDue));
            }
            Err(error)
                if matches!(
                    error.class(),
                    crate::runtime_support::FailureClass::RetryableContention
                        | crate::runtime_support::FailureClass::Shutdown
                ) =>
            {
                BoundWatchdogPreflightCancellationV1::bind(clear_preflight).terminalize()?;
                return Ok(Err(WatchdogNoPublicationV1::NotDue));
            }
            Err(_) => {
                BoundWatchdogPreflightCancellationV1::bind(clear_preflight).terminalize()?;
                return Err(WatchdogIdleFailureV1::TimeoutAuthority);
            }
        };
        match self.action {
            TimeoutAction::Drop => {
                let expired_handshake = match self.flow_state.expire_reply_id_handshake_under(
                    &authorization.reservation,
                    &authorization.deadline,
                ) {
                    Ok(expired) => expired,
                    Err(_) => {
                        BoundWatchdogAuthorizedPreclearCancellationV1::bind(
                            authorization,
                            clear_preflight.take(),
                        )
                        .terminalize()?;
                        return Err(WatchdogIdleFailureV1::HandshakeExpiry);
                    }
                };
                let sequence_reset = PreparedWatchdogClearV1::prepare(
                    WatchdogClearBindingV1 {
                        sequences: self.sequences,
                        payloads: self.sync_payloads,
                        coordinator: self.worker_publications,
                        flow_owner: self.flow_state,
                        flow_index: self.flow_index,
                    },
                    expired_handshake,
                    prior_payload_retirement,
                    authorization,
                )?;
                let Some(clear_preflight) = clear_preflight.take() else {
                    sequence_reset.cancel_missing_preflight()?;
                    return Err(WatchdogIdleFailureV1::ClientFlowClear(0));
                };
                let cleared = match sequence_reset.clear(self.managers, clear_preflight)? {
                    Ok(cleared) => cleared,
                    Err(not_published) => return Ok(Err(not_published)),
                };
                cleared
                    .stage()?
                    .publish(self.cfg, self.managers, self.manager_indices)
                    .map(Ok)
                    .map_err(|_| WatchdogIdleFailureV1::WorkerPublication)
            }
            TimeoutAction::Exit => {
                authorization
                    .reservation
                    .cancel_unpublished()
                    .map_err(|_| WatchdogIdleFailureV1::ReservationCompletion)?;
                self.shutdown.request_graceful();
                Ok(Err(WatchdogNoPublicationV1::ExitRequested))
            }
        }
    }
}

/// Sealed owner of watchdog clock sampling and timeout evidence.
///
/// Runtime callers can request an attempt, but cannot supply a timestamp,
/// deadline result, or terminal decision to the transition core.
#[must_use]
struct WatchdogDeadlineAuthorityV1 {
    transition: RuntimeIdleTransition,
}

/// Opaque timeout authorization minted by the production idle-transition core.
///
/// Keeping the post-drain sample beside the reservation prevents watchdog
/// callers from replacing either half of the revalidated decision.
#[must_use]
struct WatchdogIdleAuthorizationV1 {
    reservation: ClientFlowTransactionV1<'static>,
    deadline: RevalidatedDeadlineV1<Instant>,
}

impl WatchdogDeadlineAuthorityV1 {
    fn from_runtime_policy(flow_state: &Arc<FlowRuntimeStateV1>, cfg: &RuntimeConfig) -> Self {
        Self {
            transition: RuntimeIdleTransition {
                flow_state: clone_shared_owner(flow_state),
                idle_timeout: Duration::from_secs(cfg.timeout_secs),
            },
        }
    }

    fn attempt(self) -> Result<Option<WatchdogIdleAuthorizationV1>, FlowAuthorityError> {
        attempt_idle_transition(&SystemMonotonicClockV1, self.transition).map(|attempt| {
            match attempt {
                Authorized(reservation) => Some(reservation),
                NotDue | Cancelled => None,
            }
        })
    }

    fn tentatively_due(&mut self) -> Result<bool, FlowAuthorityError> {
        self.transition
            .tentative_timeout(SystemMonotonicClockV1.sample())
    }
}

impl IdleTransitionBackend for RuntimeIdleTransition {
    type Reservation = ClientFlowTransactionV1<'static>;
    type Authorization = WatchdogIdleAuthorizationV1;
    type Error = FlowAuthorityError;
    type Instant = Instant;

    fn tentative_timeout(&mut self, now: Instant) -> Result<bool, Self::Error> {
        let snapshot = watchdog_flow_snapshot_at(&self.flow_state)?;
        Ok(snapshot.locked
            && (handshake_timeout_reached(&snapshot, now)
                || self
                    .flow_state
                    .owned_idle_timeout_reached(now, self.idle_timeout)))
    }

    fn reserve_and_drain(&mut self) -> Result<Self::Reservation, Self::Error> {
        self.flow_state
            .try_reserve_client_flow_owned()
            .map_err(FlowAuthorityError::from)
    }

    fn revalidate_after_drain(
        &mut self,
        reservation: &Self::Reservation,
        now: Instant,
    ) -> Result<bool, Self::Error> {
        self.flow_state
            .timeout_due_under(reservation, now, self.idle_timeout)
    }

    fn authorize(
        self,
        reservation: Self::Reservation,
        deadline: RevalidatedDeadlineV1<Self::Instant>,
    ) -> Self::Authorization {
        WatchdogIdleAuthorizationV1 {
            reservation,
            deadline,
        }
    }
}

// These are deterministic std-thread/runtime regressions.  Compiling them in
// the Loom domain would bind their production synchronization to Loom without
// entering `loom::model`, which is an invalid execution domain rather than
// additional scheduler coverage.
#[cfg(all(test, not(miri), not(loom)))]
#[path = "watchdog_tests.rs"]
mod tests;

#[cfg(all(test, miri))]
#[path = "watchdog_miri_tests.rs"]
mod miri_tests;
