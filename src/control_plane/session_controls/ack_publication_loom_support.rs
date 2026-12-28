#![cfg(all(test, not(miri)))]

#[cfg(loom)]
use crate::cli::IcmpReplyIdRequest::Default;
#[cfg(loom)]
use crate::cli::RuntimeConfig;
#[cfg(loom)]
use crate::cli::SupportedProtocol::ICMP;
#[cfg(loom)]
use crate::control_plane::ControlPlaneTxIdentityAuthorityV1;
use crate::control_plane::IcmpSequenceControlOwnersV1;
#[cfg(loom)]
use crate::control_plane::session_controls::ack_publication::terminal_release_pending_for_allocation_test;
#[cfg(loom)]
use crate::control_plane::session_controls::{
    ControlTxPoolControlsV1, PendingTxHandshakeAckPublicationV1, TxPoolControlRequestV1,
    WorkerTxPoolControlProducerV1,
    ack_publication::{
        BoundPendingTxHandshakeAckPublicationV1, BoundTxHandshakeAckPublicationProgressV1,
        BoundTxPoolHandshakeDispatchV1,
    },
};
use crate::flow_state::FlowRuntimeStateV1;
#[cfg(loom)]
use crate::flow_state::OwnedTxHandshakeObservationV1;
#[cfg(loom)]
use crate::flow_state::TxPoolMaintenanceAttemptV1::Completed;
#[cfg(loom)]
use crate::flow_state::activate_upstream_session;
#[cfg(loom)]
use crate::net::payload::BufferedPayload;
#[cfg(loom)]
use crate::net::payload::PayloadEvent;
#[cfg(loom)]
use crate::runtime_support::RuntimeFailure;
#[cfg(loom)]
use crate::worker_support::ScriptedControlAttemptV1::Sent;
#[cfg(loom)]
use crate::worker_support::ScriptedControlSendHarnessV1;
#[cfg(loom)]
use crate::worker_support::admission_test_support::test_config;
#[cfg(loom)]
use crate::worker_support::test_support::unused_manager;
#[cfg(loom)]
use std::net::{Ipv4Addr, UdpSocket};
#[cfg(loom)]
use std::sync::Arc;
#[cfg(loom)]
use std::time::Instant;

#[cfg(loom)]
pub(super) const MODEL_OWNER_STACK_BYTES: usize = 64 * 1024 * 1024;
// Loom forwards this value to `generator`, which counts machine words rather
// than bytes. Seven MiB is therefore the largest established repository value
// that remains below generator's 64 MiB mapped-stack ceiling.
#[cfg(loom)]
pub(super) const MODEL_ACTOR_STACK_BYTES: usize = 7 * 1024 * 1024;
#[cfg(loom)]
pub(super) const MODEL_READER_STACK_BYTES: usize = 4 * 1024 * 1024;

pub(super) fn ack_sequence_owners(flow: &FlowRuntimeStateV1) -> IcmpSequenceControlOwnersV1 {
    IcmpSequenceControlOwnersV1::new(
        vec![
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow),
            crate::net::icmp_sequence::IcmpSequenceArenaOwnerV1::new_for_flow_for_test(flow),
        ],
        vec![[0, 1]],
        1,
    )
    .expect("ACK sequence owners")
}

#[cfg(loom)]
pub(super) fn primary_ack_observation(
    flow: &Arc<FlowRuntimeStateV1>,
) -> OwnedTxHandshakeObservationV1 {
    flow.begin_upstream_reply_id_handshake(
        2002,
        17,
        1,
        BufferedPayload::from_event(
            &PayloadEvent::user_payload_plain(ICMP, b"primary-writer-overlap"),
            None,
        ),
    )
    .assert_started_for_test();
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(flow, now, 0);
    let Sent(exchange) = transport
        .execute_due(flow)
        .expect("send exact primary handshake")
    else {
        panic!("exact primary handshake was not due");
    };
    exchange
        .into_owned_peer_response()
        .expect("seal exact primary ACK observation")
}

#[cfg(loom)]
pub(super) fn reserve_ack_observation(
    flow: &Arc<FlowRuntimeStateV1>,
) -> (OwnedTxHandshakeObservationV1, IcmpSequenceControlOwnersV1) {
    activate_upstream_session(flow, 17);
    let mut sequences = ack_sequence_owners(flow);
    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        .expect("bind reserve-ACK peer")
        .local_addr()
        .expect("reserve-ACK peer address");
    let manager = unused_manager(peer);
    let cfg = test_config(Default);
    let now = Instant::now();
    let mut transport = ScriptedControlSendHarnessV1::at_for_flow(flow, now, 0);
    let maintenance = sequences
        .reserve_tx_maintenance(0, flow, &manager, &cfg)
        .expect("bind exact reserve maintenance")
        .execute()
        .expect("stage exact reserve candidate");
    let Completed(installation) = maintenance else {
        panic!("exact reserve maintenance did not complete");
    };
    assert!(matches!(
        installation
            .install()
            .expect("install exact reserve window"),
        super::super::sequence_owners::TxPoolMaintenanceInstallationOutcomeV1::Installed {
            candidate_added: 1,
            packet_retired: false,
        }
    ));
    transport
        .advance(pkthere_runtime_profile::IcmpReadyPublicationProtocolV1::retry_backoff())
        .expect("advance scripted clock beyond reserve publication");
    let Sent(exchange) = transport
        .execute_due(flow)
        .expect("send exact reserve candidate")
    else {
        panic!("exact reserve candidate was not due");
    };
    (
        exchange
            .into_owned_peer_response()
            .expect("seal exact reserve ACK observation"),
        sequences,
    )
}

#[cfg(loom)]
pub(super) fn duplicate_ack_observation(
    flow: &Arc<FlowRuntimeStateV1>,
    original: &OwnedTxHandshakeObservationV1,
) -> OwnedTxHandshakeObservationV1 {
    original.duplicate_observation_for_loom(flow)
}

#[cfg(loom)]
pub(super) fn dispatch_pending_ack<'lane, 'control, State>(
    pending: PendingTxHandshakeAckPublicationV1,
    worker: &mut WorkerTxPoolControlProducerV1<State>,
    control: &'lane mut ControlTxPoolControlsV1,
    flows: &'control [Arc<FlowRuntimeStateV1>],
    sequences: &'control mut IcmpSequenceControlOwnersV1,
    identity: &'control mut ControlPlaneTxIdentityAuthorityV1,
    cfg: &'control RuntimeConfig,
) -> BoundTxHandshakeAckPublicationProgressV1<'lane, 'control> {
    dispatch_ack_request(
        TxPoolControlRequestV1::handshake(pending),
        worker,
        control,
        flows,
        sequences,
        identity,
        cfg,
    )
}

#[cfg(loom)]
pub(super) fn terminal_release_pending_for_loom(
    pending: BoundPendingTxHandshakeAckPublicationV1<'_>,
) -> Result<(), RuntimeFailure> {
    terminal_release_pending_for_allocation_test(pending)
}

#[cfg(loom)]
pub(super) fn dispatch_ack_request<'lane, 'control, State>(
    request: TxPoolControlRequestV1,
    worker: &mut WorkerTxPoolControlProducerV1<State>,
    control: &'lane mut ControlTxPoolControlsV1,
    flows: &'control [Arc<FlowRuntimeStateV1>],
    sequences: &'control mut IcmpSequenceControlOwnersV1,
    identity: &'control mut ControlPlaneTxIdentityAuthorityV1,
    cfg: &'control RuntimeConfig,
) -> BoundTxHandshakeAckPublicationProgressV1<'lane, 'control> {
    if let Err(error) = worker.producer.try_push(request) {
        let _retained = std::mem::ManuallyDrop::new(error.into_value());
        panic!("publish exact ACK request");
    }
    let owned = control
        .bind_next()
        .execute()
        .expect("dequeue exact ACK request")
        .expect("exact ACK request was published");
    let BoundTxPoolHandshakeDispatchV1::Handshake(progress) = owned
        .bind_execution(flows, sequences, identity, cfg)
        .dispatch_handshake()
    else {
        panic!("exact ACK request changed kind");
    };
    progress
}
