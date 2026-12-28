use super::{WatchdogIdleLifecycleV1, WatchdogNoPublicationV1};
use crate::cli::{IcmpReplyIdRequest, TimeoutAction};
use crate::control_plane::sync_payload_lanes_v1;
use crate::control_plane::{IcmpSequenceControlOwnersV1, WorkerSendPublicationCoordinatorV1};
use crate::diagnostics::PacketTraceId;
use crate::flow_state::{
    ControlTransactionKeyV1, FlowRuntimeStateV1, RxCandidateCompletionV1, pending_client_lock,
    publish_control_observation_fixture_v1,
};
use crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1;
use crate::net::packet_transaction::admission_test_support::test_config;
use crate::net::payload::IcmpPayloadMeta;
use crate::runtime_support::ShutdownControllerV1;
use crate::worker_support::ScriptedCandidateAckSendHarnessV1;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[test]
#[doc = "pkthere-miri|Watchdog pending-client expiry enters the production lifecycle consumes its exact receive observation activation and payload and permits normal retirement of the bound sequence owners|pkthere|--bin|pkthere|control_plane::publication::watchdog::miri_tests::pending_client_expiry_uses_the_actual_watchdog_lifecycle_and_control_transaction"]
fn pending_client_expiry_uses_the_actual_watchdog_lifecycle_and_control_transaction() {
    let flow = Arc::new(FlowRuntimeStateV1::with_handshake_timeout_for_test(
        Duration::ZERO,
    ));
    let pending = pending_client_lock();
    let inbound = pending
        .listener_flow
        .inbound
        .expect("pending client has an inbound tuple");
    let control = pending
        .full_observed_control()
        .expect("pending client has exact negotiate control");
    let observed_at = Instant::now();
    let transaction_key = ControlTransactionKeyV1::new(
        flow.flow_epoch(),
        true,
        Some(pending.flow_key),
        IcmpPayloadMeta::new_control(inbound.src.id(), inbound.dst.id(), 17, control),
    );
    let observation =
        publish_control_observation_fixture_v1(&flow, 0, true, observed_at, Some(transaction_key))
            .expect("publish exact receive observation")
            .expect("retain exact receive observation")
            .into_rx_candidate(pending)
            .expect("bind exact pending candidate")
            .into_owned(
                pending,
                PacketTraceId {
                    worker_id: 0,
                    c2u: true,
                    packet_id: 92,
                },
            )
            .expect("transfer exact receive observation to control plane");

    let client_sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
    let client_liveness = client_sequences.liveness_probe_for_test();
    let attempt = observation
        .try_execute_control_plane(&flow, &client_sequences.worker_shared())
        .expect("execute actual receive-candidate transaction");
    let outcome = match attempt {
        Ok(outcome) => outcome,
        Err(_) => panic!("uncontended receive-candidate transaction retained unexpectedly"),
    };
    let activation = match outcome
        .reply_owner
        .complete_control_plane(
            &flow,
            &client_sequences.worker_shared(),
            ScriptedCandidateAckSendHarnessV1::pass().execute(),
        )
        .expect("complete exact candidate acknowledgement")
    {
        RxCandidateCompletionV1::InitialActivation(activation) => activation,
        RxCandidateCompletionV1::Complete => {
            panic!("inactive candidate acknowledgement must retain initial activation")
        }
    };

    let mut payload_bootstrap =
        sync_payload_lanes_v1(1, Duration::from_secs(1)).expect("pending expiry payload lanes");
    let mut payload_worker = payload_bootstrap
        .take_worker(0)
        .expect("pending expiry payload worker");
    assert!(matches!(
        payload_worker
            .take_for_initial_candidate_activation(&activation, Instant::now())
            .expect("consume exact activation against worker payload state"),
        crate::control_plane::InitialCandidatePacketV1::Missing
    ));
    let mut payload_control = payload_bootstrap
        .take_control_plane()
        .expect("pending expiry payload control");

    let upstream_sequences = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
    let upstream_liveness = upstream_sequences.liveness_probe_for_test();
    let mut sequences = IcmpSequenceControlOwnersV1::new(
        vec![client_sequences, upstream_sequences],
        vec![[0, 1]],
        1,
    )
    .expect("pending expiry sequence owners");
    let shutdown = ShutdownControllerV1::new(1).expect("pending expiry shutdown");
    let mut cfg = test_config(IcmpReplyIdRequest::Default);
    cfg.options.timeout_secs = 0;
    cfg.options.icmp_handshake_timeout_secs = 0;
    cfg.options.on_timeout = TimeoutAction::Drop;
    let mut managers = Vec::new();
    let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());

    let attempted = WatchdogIdleLifecycleV1 {
        deadline: super::WatchdogDeadlineAuthorityV1::from_runtime_policy(&flow, &cfg),
        flow_state: &flow,
        managers: &mut managers,
        manager_indices: &[],
        shutdown: &shutdown,
        action: TimeoutAction::Drop,
        cfg: &cfg,
        flow_index: 0,
        sequences: &mut sequences,
        worker_publications: &mut coordinator,
        sync_payloads: &mut payload_control,
    }
    .execute();
    let result = match attempted {
        Ok(result) => result,
        Err(_) => panic!("pending expiry watchdog lost bound authority"),
    };
    assert!(matches!(
        result,
        Err(WatchdogNoPublicationV1::StopSharedFlow)
    ));
    assert!(crate::flow_state::pending_icmp_client_lock_for_test(&flow).is_none());

    payload_worker
        .cancel_before_worker_start()
        .expect("retire pending expiry payload worker");
    payload_control.finish_for_shutdown();
    sequences.retire_control_plane();
    assert_eq!(client_liveness.arenas_are_live(), [false, false]);
    assert_eq!(upstream_liveness.arenas_are_live(), [false, false]);
}
