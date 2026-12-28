use super::{
    IcmpCompletionRetentionPlanV1, IcmpReplayWindowPlanV1, IcmpSequenceArenaOwnerV1,
    ReplyWaitRegistrationV1, SequenceAdmissionError, publish_outbound_request_seq,
    register_pending_reply_completion, reserve_outbound_request_seq, validate_request_submission,
};
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};
use crate::net::framing_shim::SessionId;
use crate::net::managed_socket::wait_until_wake;
use crate::net::payload::IcmpPayloadMeta;
use std::sync::Arc;
use std::time::Duration;

#[test]
#[doc = "pkthere-evidence|request-completion-targeted-reply-wake|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::flow_state::icmp_sequence::reply_completion_tests::actual_completion_terminal_wakes_only_the_registered_reply_worker"]
fn actual_completion_terminal_wakes_only_the_registered_reply_worker() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let target = flow
        .register_worker_command_wake(FlowReaderLane::new(0))
        .expect("registered reply worker");
    let other = flow
        .register_worker_command_wake(FlowReaderLane::new(1))
        .expect("other worker");
    let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).expect("bounded reply horizon");
    let completion = IcmpCompletionRetentionPlanV1::for_reply_horizon(1, replay)
        .expect("bounded completion plan");
    let arena =
        IcmpSequenceArenaOwnerV1::new_client_prepared_with_reply_wake(1, completion, &flow, replay);
    let mut sender = arena.worker_capability();
    let receiver = arena.worker_capability();
    for success in [true, false] {
        let reservation = reserve_outbound_request_seq(&arena, &mut sender, SessionId::for_tests())
            .expect("request slot");
        let sequence = reservation.sequence();
        publish_outbound_request_seq(&reservation);
        let armed = reservation.arm_data_evidence().expect("request armed");
        let meta = IcmpPayloadMeta::new(1, 1, sequence, SessionId::for_tests(), None);
        assert!(matches!(
            register_pending_reply_completion(&receiver, &meta, &target),
            ReplyWaitRegistrationV1::Registered
        ));
        assert!(matches!(
            register_pending_reply_completion(&receiver, &meta, &other),
            ReplyWaitRegistrationV1::Duplicate
        ));
        assert_eq!(
            validate_request_submission(&receiver, meta.session_id(), meta.seq()),
            Err(SequenceAdmissionError::SubmissionPending)
        );
        if success {
            armed
                .complete_success_for_test()
                .expect("successful backend");
        } else {
            armed.complete_failure_for_test().expect("failed backend");
        }
        assert!(
            wait_until_wake(target.receiver(), Duration::from_secs(1)).expect("target readiness")
        );
        assert!(!wait_until_wake(other.receiver(), Duration::ZERO).expect("other readiness"));
        target.drain().expect("consume exact wake");
        assert_eq!(
            validate_request_submission(&receiver, meta.session_id(), meta.seq()).is_ok(),
            success
        );
        assert!(matches!(
            register_pending_reply_completion(&receiver, &meta, &target),
            ReplyWaitRegistrationV1::RecheckTerminal
        ));
    }
}

#[test]
fn completion_registration_rejects_a_foreign_flow_wake_capability() {
    let flow = Arc::new(FlowRuntimeStateV1::new());
    let foreign = Arc::new(FlowRuntimeStateV1::new());
    let target = foreign
        .register_worker_command_wake(FlowReaderLane::new(0))
        .expect("foreign worker");
    let replay = IcmpReplayWindowPlanV1::for_receive_capacity(8).expect("reply horizon");
    let completion =
        IcmpCompletionRetentionPlanV1::for_reply_horizon(1, replay).expect("completion plan");
    let arena =
        IcmpSequenceArenaOwnerV1::new_client_prepared_with_reply_wake(1, completion, &flow, replay);
    let mut sender = arena.worker_capability();
    let receiver = arena.worker_capability();
    let reserved =
        reserve_outbound_request_seq(&arena, &mut sender, SessionId::for_tests()).expect("request");
    let meta = IcmpPayloadMeta::new(1, 1, reserved.sequence(), SessionId::for_tests(), None);
    assert!(matches!(
        register_pending_reply_completion(&receiver, &meta, &target),
        ReplyWaitRegistrationV1::RecheckTerminal
    ));
    reserved.cancel_normal();
    assert!(
        !wait_until_wake(target.receiver(), Duration::ZERO).expect("foreign wake remains quiet")
    );
}
