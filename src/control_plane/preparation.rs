use crate::atomic_core::MonotonicDeadlineV1;
use crate::atomic_core::SystemMonotonicClockV1;
use crate::atomic_core::deferred_spsc_workspace_bytes_v1;
use crate::atomic_core::{
    DeferredSpscConsumerV1, DeferredSpscProducerV1, DeferredSpscPushErrorV1, deferred_spsc_v1,
};
use crate::cli::RuntimeConfig;
use crate::deferred_observability::DiagnosticCodeV1::WorkerObservation;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Error;
use crate::deferred_observability::DiagnosticLevelV1::Warning;
use crate::deferred_observability::DiagnosticReasonV1::Resolver;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::flush_worker_diagnostics_v1;
use crate::deferred_observability::publish_worker_reason;
use crate::deferred_observability::publish_worker_record;
use crate::flow_state::FlowRuntimeStateV1;
use crate::flow_state::StagedClientFlowPublicationV1;
use crate::net::sock_mgr::DebugAddressResolver;
use crate::net::sock_mgr::DebugResolverDecision::AlreadyApplied;
use crate::net::sock_mgr::DebugResolverDecision::Apply;
use crate::net::sock_mgr::DebugResolverDecision::Rejected;
use crate::net::sock_mgr::ReresolveSummary;
use crate::net::sock_mgr::transaction_lock::TOPOLOGY_PUBLICATION_RETRY_DELAY;
use crate::net::socket::resolve_first;
use crate::runtime_support::FailureClass::RetryableContention;
use crate::runtime_support::static_failure_fingerprint;
use crate::runtime_support::{RuntimeFailure, ShutdownControllerV1};
use std::mem::ManuallyDrop;
use std::sync::Arc;
use std::time::Instant;

const PREPARATION_QUEUE_CAPACITY: usize = 1;

impl super::ControlPlaneThreadV1 {
    pub(super) fn service_prepared_topology(
        &mut self,
        preparation_due: bool,
        manager_owner: &mut super::ManagerControlOwnerV1,
    ) -> Result<bool, RuntimeFailure> {
        let retry = self
            .pending
            .prepared_topology
            .as_ref()
            .is_some_and(|pending| pending.retry_deadline() <= Instant::now())
            .then(|| self.pending.prepared_topology.take())
            .flatten();
        let mut requested = false;
        let prepared = if retry.is_none()
            && self.pending.prepared_topology.is_none()
            && self.pending.worker_publication.is_none()
            && let Some(preparation) = self.preparation.as_mut()
        {
            let prepared = preparation.try_collect()?;
            if preparation_due {
                requested = preparation.try_request()?;
            }
            prepared
        } else {
            None
        };
        let begin_result = if let Some(publication) = retry {
            publication.retry(manager_owner, &self.cfg, &self.flows)?
        } else if let Some(publication) = prepared {
            publication.begin(manager_owner, &self.cfg, &self.flows)?
        } else {
            return Ok(requested);
        };
        match begin_result {
            PreparedTopologyBeginResultV1::Staged(staged) => {
                for &flow_index in staged.packet_retirement_flows() {
                    self.sync_payloads.reset_flow(flow_index)?;
                }
                self.pending.worker_publication = Some(staged.publish_worker_generation(
                    &mut self.worker_send_publications,
                    &self.sequences,
                )?);
            }
            PreparedTopologyBeginResultV1::Contended(pending) => {
                self.pending.prepared_topology = Some(pending);
            }
        }
        Ok(true)
    }
}

pub(super) const fn workspace_bytes_v1() -> usize {
    deferred_spsc_workspace_bytes_v1::<TopologyPreparationRequestV1, PREPARATION_QUEUE_CAPACITY>(
        false,
    )
    .saturating_add(deferred_spsc_workspace_bytes_v1::<
        TopologyPreparationResultV1,
        PREPARATION_QUEUE_CAPACITY,
    >(false))
    .saturating_add(std::mem::size_of::<ControlPlanePreparationV1>())
    .saturating_add(std::mem::size_of::<TopologyPreparationThreadV1>())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TopologyPreparationRequestV1 {
    generation: u64,
    committed_debug_revision: Option<u64>,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct PreparedTopologyBundleV1 {
    generation: u64,
    listener: Option<std::net::SocketAddr>,
    upstream: Option<std::net::SocketAddr>,
    debug_revision: Option<u64>,
}

/// A resolved bundle whose only terminal operation is the concrete
/// control-plane publication transaction. This prevents manager publication
/// and preparation acknowledgement from being called in either order.
#[must_use]
pub(super) struct PreparedTopologyPublicationV1 {
    bundle: PreparedTopologyBundleV1,
}

#[must_use]
pub(super) struct PublishedTopologyV1 {
    bundle: PreparedTopologyBundleV1,
    summaries: Vec<ReresolveSummary>,
}

#[must_use]
pub(super) struct StagedPreparedTopologyV1 {
    bundle: PreparedTopologyBundleV1,
    summaries: Vec<ReresolveSummary>,
    flows: Vec<StagedClientFlowPublicationV1<'static>>,
    packet_retirement_flows: Vec<usize>,
}

#[must_use]
pub(super) enum PreparedTopologyBeginResultV1 {
    Staged(StagedPreparedTopologyV1),
    Contended(RetainedPreparedTopologyV1),
}

/// Exact prepared topology ownership retained across a retryable gate/lane
/// collision. The retry instant is owned here so callers cannot discard the
/// bundle or manufacture the next attempt time.
#[must_use]
pub(super) struct RetainedPreparedTopologyV1 {
    publication: PreparedTopologyPublicationV1,
    retry_deadline: MonotonicDeadlineV1<SystemMonotonicClockV1>,
}

impl RetainedPreparedTopologyV1 {
    fn new(publication: PreparedTopologyPublicationV1) -> Self {
        Self {
            publication,
            retry_deadline: MonotonicDeadlineV1::after(
                SystemMonotonicClockV1,
                TOPOLOGY_PUBLICATION_RETRY_DELAY,
            ),
        }
    }

    pub(super) fn retry_deadline(&self) -> std::time::Instant {
        self.retry_deadline.instant()
    }

    pub(super) fn retry(
        self,
        manager_owner: &mut super::ManagerControlOwnerV1,
        cfg: &RuntimeConfig,
        flows: &[Arc<FlowRuntimeStateV1>],
    ) -> Result<PreparedTopologyBeginResultV1, RuntimeFailure> {
        self.publication.begin(manager_owner, cfg, flows)
    }

    /// Consumes a preparation that never entered manager publication. The
    /// retained value contains only the resolved scalar bundle; no socket or
    /// flow-publication authority has been issued yet.
    pub(super) fn cancel_before_publication(self) {
        let Self {
            publication,
            retry_deadline: _,
        } = self;
        drop(publication);
    }
}

impl PreparedTopologyBundleV1 {
    pub(super) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) const fn listener(&self) -> Option<std::net::SocketAddr> {
        self.listener
    }

    pub(crate) const fn upstream(&self) -> Option<std::net::SocketAddr> {
        self.upstream
    }

    pub(super) const fn debug_revision(&self) -> Option<u64> {
        self.debug_revision
    }
}

impl PublishedTopologyV1 {
    pub(super) const fn bundle(&self) -> &PreparedTopologyBundleV1 {
        &self.bundle
    }

    pub(super) fn summaries(&self) -> &[ReresolveSummary] {
        &self.summaries
    }

    pub(super) fn retire_control_plane(self) {
        for summary in self.summaries {
            summary.retire_control_plane();
        }
    }
}

impl StagedPreparedTopologyV1 {
    #[cfg(test)]
    pub(super) fn staged_retirement_for_test(flow_index: usize) -> Self {
        Self {
            bundle: PreparedTopologyBundleV1 {
                generation: 1,
                listener: None,
                upstream: None,
                debug_revision: None,
            },
            summaries: Vec::new(),
            flows: Vec::new(),
            packet_retirement_flows: vec![flow_index],
        }
    }

    pub(super) fn summaries_mut(&mut self) -> &mut [ReresolveSummary] {
        &mut self.summaries
    }

    pub(super) fn packet_retirement_flows(&self) -> &[usize] {
        &self.packet_retirement_flows
    }

    pub(super) fn complete(
        self,
        preparation: &mut ControlPlanePreparationV1,
    ) -> Result<PublishedTopologyV1, RuntimeFailure> {
        for flow in self.flows {
            flow.complete_after_worker_ack().map_err(|error| {
                RuntimeFailure::fatal(format_args!(
                    "prepared topology visibility publication failed: {error}"
                ))
            })?;
        }
        preparation.committed_debug_revision = self.bundle.debug_revision();
        Ok(PublishedTopologyV1 {
            bundle: self.bundle,
            summaries: self.summaries,
        })
    }
}

impl PreparedTopologyPublicationV1 {
    pub(super) fn begin(
        self,
        manager_owner: &mut super::ManagerControlOwnerV1,
        cfg: &RuntimeConfig,
        flows: &[Arc<FlowRuntimeStateV1>],
    ) -> Result<PreparedTopologyBeginResultV1, RuntimeFailure> {
        let staged = match manager_owner.publish_prepared_topology(cfg, flows, &self.bundle) {
            Ok(staged) => staged,
            Err(error) if error.class() == RetryableContention => {
                return Ok(PreparedTopologyBeginResultV1::Contended(
                    RetainedPreparedTopologyV1::new(self),
                ));
            }
            Err(error) => {
                let operation = static_failure_fingerprint(error.operation());
                let raw_os_error = error
                    .raw_os_error()
                    .map_or(0, |value| u64::from(value.cast_unsigned()));
                let mut record = DiagnosticRecordV1::worker(
                    Error,
                    WorkerObservation,
                    usize::MAX,
                    DiagnosticDirectionV1::None,
                );
                record.values[0] = Resolver as u64;
                record.values[1..7].copy_from_slice(&[
                    4,
                    error.diagnostic_code(),
                    self.bundle.generation(),
                    self.bundle.debug_revision().unwrap_or_default(),
                    operation,
                    raw_os_error,
                ]);
                publish_worker_record(record, None).discard_observational();
                flush_worker_diagnostics_v1();
                return Err(RuntimeFailure::fatal(format_args!(
                    "control-plane topology publication failed for preparation {}: {error}",
                    self.bundle.generation()
                )));
            }
        };
        Ok(PreparedTopologyBeginResultV1::Staged(
            StagedPreparedTopologyV1 {
                bundle: self.bundle,
                summaries: staged.summaries,
                flows: staged.flows,
                packet_retirement_flows: staged.packet_retirement_flows,
            },
        ))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TopologyPreparationFailureKindV1 {
    ListenerResolution,
    UpstreamResolution,
    DebugInput,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TopologyPreparationFailureV1 {
    generation: u64,
    kind: TopologyPreparationFailureKindV1,
    os_code: Option<i32>,
}

#[must_use]
enum TopologyPreparationResultV1 {
    Prepared(PreparedTopologyBundleV1),
    Failed(TopologyPreparationFailureV1),
}

#[must_use]
pub(crate) struct ControlPlanePreparationV1 {
    requests: DeferredSpscProducerV1<TopologyPreparationRequestV1, PREPARATION_QUEUE_CAPACITY>,
    results: DeferredSpscConsumerV1<TopologyPreparationResultV1, PREPARATION_QUEUE_CAPACITY>,
    next_generation: u64,
    pending_generation: Option<u64>,
    committed_debug_revision: Option<u64>,
    request_wake: super::PendingControlWakeProducerV1,
}

#[must_use]
pub(crate) struct TopologyPreparationThreadV1 {
    cfg: Arc<RuntimeConfig>,
    shutdown: Arc<ShutdownControllerV1>,
    requests: DeferredSpscConsumerV1<TopologyPreparationRequestV1, PREPARATION_QUEUE_CAPACITY>,
    results: DeferredSpscProducerV1<TopologyPreparationResultV1, PREPARATION_QUEUE_CAPACITY>,
    request_wake: super::PendingControlWakeConsumerV1,
    result_wake: super::PendingControlWakeProducerV1,
    debug_resolver: Option<DebugAddressResolver>,
}

pub(crate) fn topology_preparation_v1(
    cfg: Arc<RuntimeConfig>,
    shutdown: Arc<ShutdownControllerV1>,
    control_wake: super::PendingControlWakeProducerV1,
) -> Result<(ControlPlanePreparationV1, TopologyPreparationThreadV1), RuntimeFailure> {
    let (request_tx, request_rx) = deferred_spsc_v1().map_err(|_| {
        RuntimeFailure::fatal(format_args!(
            "could not create topology preparation request lane"
        ))
    })?;
    let (result_tx, result_rx) = deferred_spsc_v1().map_err(|_| {
        RuntimeFailure::fatal(format_args!(
            "could not create topology preparation result lane"
        ))
    })?;
    let (request_wake_tx, request_wake_rx) = super::pending_control_wake_v1();
    Ok((
        ControlPlanePreparationV1 {
            requests: request_tx,
            results: result_rx,
            next_generation: 1,
            pending_generation: None,
            committed_debug_revision: None,
            request_wake: request_wake_tx,
        },
        TopologyPreparationThreadV1 {
            debug_resolver: cfg
                .debug_reresolve_address_file
                .clone()
                .map(DebugAddressResolver::new),
            cfg,
            shutdown,
            requests: request_rx,
            results: result_tx,
            request_wake: request_wake_rx,
            result_wake: control_wake,
        },
    ))
}

impl ControlPlanePreparationV1 {
    pub(crate) fn terminal_release(self) {
        let Self {
            requests,
            results,
            request_wake,
            ..
        } = self;
        requests.terminal_release();
        results.close();
        request_wake.terminal_close_consumer();
    }

    pub(super) fn try_request(&mut self) -> Result<bool, RuntimeFailure> {
        if self.pending_generation.is_some() {
            return Ok(false);
        }
        let generation = self.next_generation;
        let request = TopologyPreparationRequestV1 {
            generation,
            committed_debug_revision: self.committed_debug_revision,
        };
        match self.requests.try_push(request) {
            Ok(()) => {
                self.request_wake.notify();
                self.pending_generation = Some(generation);
                self.next_generation = generation.checked_add(1).ok_or_else(|| {
                    RuntimeFailure::fatal(format_args!("topology preparation generation exhausted"))
                })?;
                Ok(true)
            }
            Err(DeferredSpscPushErrorV1::Full(_)) => Ok(false),
            Err(DeferredSpscPushErrorV1::ConsumerClosed(_)) => Err(RuntimeFailure::fatal(
                format_args!("topology preparation thread exited before request publication"),
            )),
            Err(DeferredSpscPushErrorV1::CursorExhausted(_))
            | Err(DeferredSpscPushErrorV1::Corrupted(_)) => Err(RuntimeFailure::fatal(
                format_args!("topology preparation request lane failed"),
            )),
        }
    }

    pub(super) fn try_collect(
        &mut self,
    ) -> Result<Option<PreparedTopologyPublicationV1>, RuntimeFailure> {
        let Some(result) = self.results.try_pop().map_err(|_| {
            RuntimeFailure::fatal(format_args!("topology preparation result lane failed"))
        })?
        else {
            return Ok(None);
        };
        let generation = match &result {
            TopologyPreparationResultV1::Prepared(bundle) => bundle.generation,
            TopologyPreparationResultV1::Failed(failure) => failure.generation,
        };
        if self.pending_generation != Some(generation) {
            return Err(RuntimeFailure::fatal(format_args!(
                "topology preparation returned a stale or unexpected generation"
            )));
        }
        self.pending_generation = None;
        match result {
            TopologyPreparationResultV1::Prepared(bundle) => {
                Ok(Some(PreparedTopologyPublicationV1 { bundle }))
            }
            TopologyPreparationResultV1::Failed(failure) => {
                let kind = match failure.kind {
                    TopologyPreparationFailureKindV1::ListenerResolution => "listener",
                    TopologyPreparationFailureKindV1::UpstreamResolution => "upstream",
                    TopologyPreparationFailureKindV1::DebugInput => "debug-input",
                };
                publish_worker_reason(
                    Warning,
                    Resolver,
                    [
                        3,
                        u64::from(failure.os_code.unwrap_or_default().unsigned_abs()),
                        u64::from(kind == "upstream"),
                        generation,
                    ],
                )
                .discard_observational();
                Ok(None)
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn request_after_peer_terminal_for_test(
    preparation: &mut ControlPlanePreparationV1,
) -> Result<bool, RuntimeFailure> {
    preparation.try_request()
}

impl TopologyPreparationThreadV1 {
    pub(crate) fn cancel_before_start(self) -> Result<(), RuntimeFailure> {
        self.finish_execution(Ok(()))
    }

    pub(crate) fn execute(self) -> Result<(), RuntimeFailure> {
        let mut retained = ManuallyDrop::new(self);
        let result = retained.execute_retained();
        ManuallyDrop::into_inner(retained).finish_execution(result)
    }

    fn execute_retained(&mut self) -> Result<(), RuntimeFailure> {
        self.request_wake.register_current_thread()?;
        while !self.shutdown.is_requested() {
            self.request_wake.begin_drain()?;
            if let Some(request) = self.requests.try_pop().map_err(|_| {
                RuntimeFailure::fatal(format_args!("topology preparation request lane failed"))
            })? {
                let result = self.resolve(request);
                match self.results.try_push(result) {
                    Ok(()) => self.result_wake.notify(),
                    Err(DeferredSpscPushErrorV1::ConsumerClosed(_)) => return Ok(()),
                    Err(DeferredSpscPushErrorV1::Full(_))
                    | Err(DeferredSpscPushErrorV1::CursorExhausted(_))
                    | Err(DeferredSpscPushErrorV1::Corrupted(_)) => {
                        return Err(RuntimeFailure::fatal(format_args!(
                            "topology preparation result ownership was not accepted"
                        )));
                    }
                }
                continue;
            }
            if self.request_wake.publication_raced_with_drain() {
                continue;
            }
            match self.request_wake.wait() {
                Ok(()) => {}
                Err(..) if self.shutdown.is_requested() => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn finish_execution(self, result: Result<(), RuntimeFailure>) -> Result<(), RuntimeFailure> {
        self.requests.close();
        self.results.terminal_release();
        self.result_wake.terminal_release();
        result
    }

    fn resolve(&mut self, request: TopologyPreparationRequestV1) -> TopologyPreparationResultV1 {
        if let Some(resolver) = self.debug_resolver.as_mut() {
            if let Some(revision) = request.committed_debug_revision {
                resolver.mark_applied(revision);
            }
            return match resolver.read(
                self.cfg.reresolve_mode.allow_listen(),
                self.cfg.reresolve_mode.allow_upstream(),
            ) {
                Apply(update) => TopologyPreparationResultV1::Prepared(PreparedTopologyBundleV1 {
                    generation: request.generation,
                    listener: update.listen_addr,
                    upstream: update.upstream_addr,
                    debug_revision: Some(update.revision),
                }),
                AlreadyApplied { .. } | Rejected { .. } => {
                    TopologyPreparationResultV1::Failed(TopologyPreparationFailureV1 {
                        generation: request.generation,
                        kind: TopologyPreparationFailureKindV1::DebugInput,
                        os_code: None,
                    })
                }
            };
        }
        let listener = if self.cfg.reresolve_mode.allow_listen() {
            match resolve_first(&self.cfg.listen_str) {
                Ok(address) => Some(address),
                Err(error) => {
                    return TopologyPreparationResultV1::Failed(TopologyPreparationFailureV1 {
                        generation: request.generation,
                        kind: TopologyPreparationFailureKindV1::ListenerResolution,
                        os_code: error.raw_os_error(),
                    });
                }
            }
        } else {
            None
        };
        let upstream = if self.cfg.reresolve_mode.allow_upstream() {
            match resolve_first(&self.cfg.upstream_str) {
                Ok(address) => Some(address),
                Err(error) => {
                    return TopologyPreparationResultV1::Failed(TopologyPreparationFailureV1 {
                        generation: request.generation,
                        kind: TopologyPreparationFailureKindV1::UpstreamResolution,
                        os_code: error.raw_os_error(),
                    });
                }
            }
        } else {
            None
        };
        TopologyPreparationResultV1::Prepared(PreparedTopologyBundleV1 {
            generation: request.generation,
            listener,
            upstream,
            debug_revision: None,
        })
    }
}
