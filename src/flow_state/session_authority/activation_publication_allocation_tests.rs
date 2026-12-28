use crate::allocation_test_support::count_allocations;
use crate::flow_state::session_authority::activation_publication::SessionActivationPublicationV1;
use crate::flow_state::{FlowReaderLane, FlowRuntimeStateV1};

#[test]
#[doc = "pkthere-allocation-evidence|session-activation-publication-v1|drop"]
fn staged_activation_abandonment_retains_topology_and_directional_owners_without_allocation() {
    let state = FlowRuntimeStateV1::with_ready_session_target_and_reader_lanes(1, 1);
    let mut transaction = state.reserve_client_flow();
    let prepared = transaction
        .reserve_topology()
        .expect("close topology")
        .socket_transitions_applied()
        .expect("record socket phase")
        .manager_state_prepared()
        .expect("record manager phase");
    let activation: SessionActivationPublicationV1<'_, '_> =
        SessionActivationPublicationV1::new(prepared).expect("stage directional owners");
    let ((), allocations) = count_allocations(|| drop(activation));
    assert_eq!(allocations, 0, "activation Drop allocated");
    assert!(state.try_topology_read(FlowReaderLane::new(0)).is_err());
}
