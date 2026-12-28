use crate::app_runtime::RuntimeWorkspaceCapacityV1;
use crate::cli::IcmpReplyIdRequest;
use crate::deferred_observability::DiagnosticCodeV1::SocketTransition;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::SocketTransitionActionV1;
use crate::deferred_observability::publish_worker_record;
use crate::endpoint::LogicalEndpoint;
use crate::flow_key::{FlowTuple, SocketLegFlow};
use crate::net::sock_mgr::error::ManagerFailureMessage;
use pkthere_socket_policy::v1::{SocketEvidenceKey, SocketRole};
use std::io;
use std::net::SocketAddr;

use super::{ManagerError, ManagerFailureCode, TransactionJournalEntry};

pub(super) fn publish_socket_evidence(
    key: SocketEvidenceKey,
    action: SocketTransitionActionV1,
    kernel_addr: SocketAddr,
) {
    let mut record = DiagnosticRecordV1::worker(
        Debug,
        SocketTransition,
        usize::MAX,
        DiagnosticDirectionV1::None,
    );
    record.values[0] = u64::from(key.process_id);
    record.values[1] = u64::from(key.role == SocketRole::Upstream);
    record.values[2] = if key.domain == socket2::Domain::IPV4 {
        4
    } else if key.domain == socket2::Domain::IPV6 {
        6
    } else {
        0
    };
    record.values[3] = u64::from(key.socket_slot);
    record.values[4] = key.generation;
    record.values[5] = action as u64;
    record.source = Some(kernel_addr);
    publish_worker_record(record, None).discard_observational();
}

#[inline]
pub(super) fn upstream_leg_flow(
    local_reply: LogicalEndpoint,
    local_source_id_request: IcmpReplyIdRequest,
    remote: LogicalEndpoint,
) -> SocketLegFlow {
    let source_id = local_source_id_request
        .resolved_reply_id(local_reply.id())
        .unwrap_or_else(|| local_reply.id());
    let local_source = local_reply.with_id(source_id);
    SocketLegFlow::new(
        Some(FlowTuple::new(remote, local_reply)),
        Some(FlowTuple::new(local_source, remote)),
    )
}

pub(super) fn transaction_failure(
    operation: &'static str,
    cause: ManagerFailureCode,
    journal: Vec<TransactionJournalEntry>,
) -> ManagerError {
    ManagerError::TransactionFailed {
        operation,
        cause: ManagerFailureMessage::new(cause),
        journal,
    }
}

pub(super) fn reserved_vec<T>(
    capacity: RuntimeWorkspaceCapacityV1,
    operation: &'static str,
) -> Result<Vec<T>, ManagerError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(capacity.get())
        .map_err(|source| ManagerError::io(operation, io::Error::other(source)))?;
    Ok(values)
}

#[cfg(test)]
pub(crate) mod test_fixtures {
    use crate::app_runtime::RuntimeWorkspaceCapacityV1;
    use crate::cli::{IcmpReplyIdRequest, SupportedProtocol, TimeoutAction::Drop};
    use crate::endpoint::LogicalEndpoint;
    use crate::flow_claim::FlowClaimV1;
    use crate::flow_key::{ClientFlowKey, SocketLegFlow};
    use crate::flow_state::ClientFlowTransactionV1;
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::{
        IcmpSequenceArenaOwnerV1, IcmpSequenceRxArenaOwnerV1, IcmpSequenceRxLifecycleV1,
        IcmpSequenceTxArenaOwnerV1, IcmpSequenceTxLifecycleV1, SequenceResetDirectionV1,
    };
    use crate::net::sock_mgr::{
        ClientFlowUpdate, ClientFlowWorkspaceV1, ManagerError, PreparedClientFlowGroup,
        PublishedUpdate, ResolvedUpstreamSocketPlanV1, SequencePairResetPublicationV1,
        SocketManager, SocketManagerInit, StateVersion, WorkerSocketBundleV1,
    };
    use crate::net::socket::ListenerSocketRequestV1;
    use crate::net::socket::RealizedListenerSocketV1;
    use crate::net::socket::make_socket;
    use pkthere_socket_policy::v1::{
        ListenerLockLifecycle, ListenerWorkerSocketPolicy, listener_worker_socket_policy,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};

    pub(crate) struct PreparedSequencePairResetPublicationV1 {
        pub(in crate::net::sock_mgr) client_tx_arena: IcmpSequenceTxArenaOwnerV1,
        pub(in crate::net::sock_mgr) client_rx_arena: IcmpSequenceRxArenaOwnerV1,
        pub(in crate::net::sock_mgr) upstream_tx_arena: IcmpSequenceTxArenaOwnerV1,
        pub(in crate::net::sock_mgr) upstream_rx_arena: IcmpSequenceRxArenaOwnerV1,
        pub(in crate::net::sock_mgr) client_tx: IcmpSequenceTxLifecycleV1,
        pub(in crate::net::sock_mgr) client_rx: IcmpSequenceRxLifecycleV1,
        pub(in crate::net::sock_mgr) upstream_tx: IcmpSequenceTxLifecycleV1,
        pub(in crate::net::sock_mgr) upstream_rx: IcmpSequenceRxLifecycleV1,
    }

    impl PreparedSequencePairResetPublicationV1 {
        pub(crate) fn new(flow: &FlowRuntimeStateV1) -> Self {
            let (client_tx_arena, client_rx_arena) =
                IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow).into_directional();
            let (upstream_tx_arena, upstream_rx_arena) =
                IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow).into_directional();
            Self {
                client_tx_arena,
                client_rx_arena,
                upstream_tx_arena,
                upstream_rx_arena,
                client_tx: IcmpSequenceTxLifecycleV1::new(),
                client_rx: IcmpSequenceRxLifecycleV1::new(),
                upstream_tx: IcmpSequenceTxLifecycleV1::new(),
                upstream_rx: IcmpSequenceRxLifecycleV1::new(),
            }
        }
    }

    pub(crate) fn establish_prepared_client_flow_transaction(
        reset: &mut PreparedSequencePairResetPublicationV1,
        prepared: PreparedClientFlowGroup<'_, '_>,
        transaction: ClientFlowTransactionV1<'_>,
    ) -> Result<WorkerSocketBundleV1, ManagerError> {
        establish_prepared_client_flow_transaction_with_claim(reset, prepared, transaction, None)
    }

    pub(crate) fn establish_prepared_client_flow_transaction_with_claim(
        reset: &mut PreparedSequencePairResetPublicationV1,
        prepared: PreparedClientFlowGroup<'_, '_>,
        mut transaction: ClientFlowTransactionV1<'_>,
        claim: Option<FlowClaimV1>,
    ) -> Result<WorkerSocketBundleV1, ManagerError> {
        let socket_slot = prepared.update.admitting_listener_slot;
        let publication = match SocketManager::establish_client_flow_group(
            prepared,
            &mut transaction,
            claim,
            SequencePairResetPublicationV1::new(
                SequenceResetDirectionV1::new(
                    &reset.client_tx_arena,
                    &reset.client_rx_arena,
                    &mut reset.client_tx,
                    &mut reset.client_rx,
                ),
                None,
                SequenceResetDirectionV1::new(
                    &reset.upstream_tx_arena,
                    &reset.upstream_rx_arena,
                    &mut reset.upstream_tx,
                    &mut reset.upstream_rx,
                ),
            ),
        ) {
            Ok(publication) => publication,
            Err(error) => {
                transaction.cancel_unpublished()?;
                return Err(error);
            }
        };
        let updates = publication.into_all_publications();
        transaction
            .into_staged_worker_publication()?
            .complete_after_worker_ack()?;
        let mut updates = updates?;
        let index = updates
            .iter()
            .position(|update| {
                update.handles.route.listener.evidence_key.socket_slot == socket_slot
            })
            .ok_or_else(|| {
                ManagerError::io(
                    "test client-flow publication",
                    std::io::Error::other("publication omitted the admitting socket slot"),
                )
            })?;
        Ok(updates.swap_remove(index).handles)
    }

    pub(in crate::net::sock_mgr) fn set_test_upstream_peer_ids(
        manager: &mut SocketManager,
        observed_topology_epoch: u64,
        source_id: u16,
        reply_id: u16,
    ) -> Result<PublishedUpdate, ManagerError> {
        let mut workspace = ClientFlowWorkspaceV1::new(1)?;
        let socket_slot = manager.socket_slot();
        let publication = SocketManager::set_upstream_peer_ids_group_at_topology(
            &mut workspace,
            std::slice::from_mut(manager),
            std::iter::once(0),
            socket_slot,
            observed_topology_epoch,
            source_id,
            reply_id,
        )?;
        let mut updates = publication.into_all_publications()?;
        if updates.len() != 1 {
            return Err(ManagerError::io(
                "test upstream peer-ID publication",
                std::io::Error::other("single-manager test produced a non-singleton publication"),
            ));
        }
        Ok(updates.pop().expect("checked singleton publication"))
    }

    pub(in crate::net::sock_mgr) fn make_mgr() -> SocketManager {
        make_mgr_with_slot(0)
    }

    pub(in crate::net::sock_mgr) fn make_mgr_with_slot(socket_slot: u32) -> SocketManager {
        make_mgr_with_slot_and_worker_policy(socket_slot, listener_worker_socket_policy(2, false))
    }

    pub(in crate::net::sock_mgr) fn make_mgr_with_slot_and_worker_policy(
        socket_slot: u32,
        worker_policy: ListenerWorkerSocketPolicy,
    ) -> SocketManager {
        make_mgr_with_slot_worker_policy_and_debug(socket_slot, worker_policy, false)
    }

    pub(in crate::net::sock_mgr) fn make_mgr_with_slot_worker_policy_and_debug(
        socket_slot: u32,
        worker_policy: ListenerWorkerSocketPolicy,
        debug_unconnected: bool,
    ) -> SocketManager {
        make_mgr_with_slot_worker_policy_debug_and_source_request(
            socket_slot,
            worker_policy,
            debug_unconnected,
            IcmpReplyIdRequest::Default,
        )
    }

    pub(in crate::net::sock_mgr) fn make_mgr_with_slot_worker_policy_debug_and_source_request(
        socket_slot: u32,
        worker_policy: ListenerWorkerSocketPolicy,
        debug_unconnected: bool,
        upstream_source_id_request: IcmpReplyIdRequest,
    ) -> SocketManager {
        let listen_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0);
        let RealizedListenerSocketV1 {
            socket: client_sock,
            logical_local: actual_listen,
            kernel_local: listen_local_kernel_addr,
            socket_type: listen_sock_type,
            policy: listen_policy,
        } = make_socket(ListenerSocketRequestV1 {
            bind_addr: listen_addr,
            socket_slot: 0,
            generation: 1,
            protocol: SupportedProtocol::UDP,
            worker_policy,
            timeout_action: Drop,
            debug_unconnected,
            allow_debug_kernel_echo_self_handshake: false,
        })
        .expect("create client sock");

        let upstream_sock = UdpSocket::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0))
            .expect("bind upstream udp");
        let upstream_addr = upstream_sock.local_addr().expect("upstream udp addr");

        SocketManager::new(SocketManagerInit {
            socket_slot,
            manager_capacity: RuntimeWorkspaceCapacityV1::for_test(1),
            worker_io_lanes: RuntimeWorkspaceCapacityV1::for_test(2),
            client_sock,
            listen_local_filter: actual_listen,
            listen_local_kernel_addr,
            listen_sock_type,
            listen_target: listen_addr.to_string(),
            listen_proto: SupportedProtocol::UDP,
            listen_policy,
            listen_worker_socket_policy: worker_policy,
            listen_debug_unconnected: debug_unconnected,
            upstream_target: upstream_addr.to_string(),
            upstream_plan: ResolvedUpstreamSocketPlanV1::resolve(
                LogicalEndpoint::from_socket_addr(upstream_addr),
                upstream_source_id_request,
                IcmpReplyIdRequest::Default,
                SupportedProtocol::UDP,
                false,
                1,
                false,
            )
            .expect("resolve test upstream plan"),
            upstream_debug_unconnected: false,
            upstream_icmp_kernel_echo_self_handshake: false,
            shared_upstream_identity: None,
            timeout_act: Drop,
            debug_sockets: false,
        })
        .expect("create socket manager")
    }

    pub(in crate::net::sock_mgr) fn listener_policy_connects_after_lock(
        manager: &SocketManager,
    ) -> bool {
        manager
            .test_handle_snapshot()
            .route
            .listener
            .policy
            .listener_lifecycle
            .is_some_and(ListenerLockLifecycle::connects_after_lock)
    }

    pub(in crate::net::sock_mgr) fn establish_test_client_flow(
        manager: &mut SocketManager,
        flow_state: &FlowRuntimeStateV1,
        flow: ClientFlowKey,
        listener_flow: SocketLegFlow,
        client: SocketAddr,
    ) -> Result<StateVersion, ManagerError> {
        let mut workspace = ClientFlowWorkspaceV1::new(1)?;
        let socket_slot = manager.socket_slot();
        let prepared = SocketManager::prepare_client_flow_group(
            &mut workspace,
            std::slice::from_mut(manager),
            std::iter::once(0),
            ClientFlowUpdate {
                flow,
                listener_flow,
                admitting_listener_slot: socket_slot,
                client,
            },
        )?;
        let mut reset = PreparedSequencePairResetPublicationV1::new(flow_state);
        let transaction = flow_state.reserve_client_flow();
        let handles =
            establish_prepared_client_flow_transaction(&mut reset, prepared, transaction)?;
        Ok(handles.route.version)
    }

    pub(in crate::net::sock_mgr) fn clear_test_client_flow(
        manager: &mut SocketManager,
        flow_state: &FlowRuntimeStateV1,
    ) -> Result<StateVersion, ManagerError> {
        let mut transaction = flow_state.reserve_client_flow();
        let mut reset = PreparedSequencePairResetPublicationV1::new(flow_state);
        let preflight = SocketManager::preflight_client_flow_clear(
            std::slice::from_mut(manager),
            std::iter::once(0),
        )?;
        let mut updates = SocketManager::clear_client_flow_group_with_preflight(
            std::slice::from_mut(manager),
            preflight,
            &mut transaction,
            SequencePairResetPublicationV1::new(
                SequenceResetDirectionV1::new(
                    &reset.client_tx_arena,
                    &reset.client_rx_arena,
                    &mut reset.client_tx,
                    &mut reset.client_rx,
                ),
                None,
                SequenceResetDirectionV1::new(
                    &reset.upstream_tx_arena,
                    &reset.upstream_rx_arena,
                    &mut reset.upstream_tx,
                    &mut reset.upstream_rx,
                ),
            ),
        )?
        .updates;
        transaction
            .into_staged_worker_publication()?
            .complete_after_worker_ack()?;
        assert_eq!(updates.len(), 1);
        Ok(updates
            .pop()
            .expect("single manager clear")
            .handles
            .route
            .version)
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod reresolve_preflight_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl"), not(windows)))]

    use crate::net::managed_socket::ManagedSocket;
    use crate::net::managed_socket::test_support::modeled_worker_prepared_listener_v1;
    use crate::net::sock_mgr::manager_reresolve::{
        PreparedListenerReplacementSocketV1, UpstreamReresolvePlan,
    };
    use crate::net::sock_mgr::manager_reresolve_apply::ReresolvePreflightPhysicalOwnersV1;
    use crate::net::sock_mgr::{SocketEvidenceKey, SocketUpdateKind};
    use crate::net::socket::PreparedWorkerListenerSocketV1;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicBool, Ordering};
    use loom::thread;
    use std::mem::ManuallyDrop;

    const MODELED_RERESOLVE_PREFLIGHT_STACK_BYTES: usize = 64 * 1024;

    #[cfg(all(test, loom, not(miri), not(target_env = "musl"), not(windows)))]
    fn execute_on_sized_actor(operation: impl FnOnce() + Send + 'static) {
        thread::Builder::new()
            .stack_size(MODELED_RERESOLVE_PREFLIGHT_STACK_BYTES)
            .spawn(operation)
            .expect("sized reresolve-preflight actor")
            .join()
            .expect("sized reresolve-preflight actor join");
    }

    fn physical_owner_v1() -> (ReresolvePreflightPhysicalOwnersV1, ManagedSocket) {
        let (prepared, retained) = modeled_worker_prepared_listener_v1();
        let prepared = PreparedWorkerListenerSocketV1::modeled_for_reresolve_loom(prepared);
        let evidence = SocketEvidenceKey::initial(
            pkthere_socket_policy::v1::SocketRole::Listener,
            0,
            std::net::SocketAddr::from((std::net::Ipv4Addr::LOCALHOST, 0)),
        );
        (
            ReresolvePreflightPhysicalOwnersV1 {
                listener_snapshots: ManuallyDrop::new(Vec::new()),
                upstream_snapshots: ManuallyDrop::new(Vec::new()),
                prepared_listener: ManuallyDrop::new(vec![Some(
                    PreparedListenerReplacementSocketV1 {
                        socket: prepared,
                        evidence,
                        update: SocketUpdateKind::Replaced,
                    },
                )]),
                upstream_plans: ManuallyDrop::new(Vec::<UpstreamReresolvePlan>::new()),
            },
            retained,
        )
    }

    #[test]
    #[doc = "pkthere-evidence|reresolve-preflight-contention-retirement-loom|MANAGER-ACK-FINALITY-001|production-core|loom|net::sock_mgr::manager_helpers::reresolve_preflight_loom::production_topology_contention_consumes_the_exact_prepared_listener_owner"]
    fn production_topology_contention_consumes_the_exact_prepared_listener_owner() {
        loom::model(|| {
            execute_on_sized_actor(|| {
                let contended = Arc::new(AtomicBool::new(false));
                let publish_contention = Arc::clone(&contended);
                let contender = thread::spawn(move || {
                    publish_contention.store(true, Ordering::Release);
                });
                while !contended.load(Ordering::Acquire) {
                    thread::yield_now();
                }
                let (physical, retained) = physical_owner_v1();
                assert_eq!(
                    crate::net::managed_socket::test_support::modeled_owner_count_v1(&retained),
                    2
                );
                physical
                    .retire_unpublished()
                    .expect("retryable contention consumes every prepared physical owner");
                assert_eq!(
                    crate::net::managed_socket::test_support::modeled_owner_count_v1(&retained),
                    1
                );
                retained.terminal_release();
                contender.join().expect("contention actor");
            });
        });
    }

    #[test]
    #[should_panic(expected = "weakened contention retained the prepared listener owner")]
    #[doc = "pkthere-evidence|reresolve-preflight-contention-retirement-weakened|MANAGER-ACK-FINALITY-001|negative-control|loom|net::sock_mgr::manager_helpers::reresolve_preflight_loom::weakened_topology_contention_drops_the_prepared_listener_vector"]
    fn weakened_topology_contention_drops_the_prepared_listener_vector() {
        loom::model(|| {
            execute_on_sized_actor(|| {
                let (physical, retained) = physical_owner_v1();
                let ReresolvePreflightPhysicalOwnersV1 {
                    prepared_listener, ..
                } = physical;
                drop(ManuallyDrop::into_inner(prepared_listener));
                assert_eq!(
                    crate::net::managed_socket::test_support::modeled_owner_count_v1(&retained),
                    1,
                    "weakened contention retained the prepared listener owner"
                );
            });
        });
    }
}
