use crate::allocation_test_support::count_allocations;
use crate::net::packet_transaction::finality::sealed::WorkerPacketRunCausalEvidenceSealedV1;
use crate::runtime_support::RuntimeFailure;
use crate::stats::Stats;
#[test]
#[doc = "pkthere-evidence|worker-packet-finality-before-stats-seal|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::finality::tests::packet_finality_token_consumes_stats_recorder_before_terminal_publication"]
fn packet_finality_token_consumes_stats_recorder_before_terminal_publication() {
    let mut stats = Stats::with_worker_shards(1);
    let recorder = stats.recorder(0);
    let finality = super::begin_worker_packet_finality();
    let terminal = finality.bind_completed().terminalize().seal_stats(recorder);
    assert!(terminal.into_result().is_ok());
}

#[test]
fn packet_finality_failure_survives_stats_sealing() {
    let mut stats = Stats::with_worker_shards(1);
    let recorder = stats.recorder(0);
    let failure = RuntimeFailure::fatal_static("packet finality failed");
    let finality = super::begin_worker_packet_finality();
    let terminal = finality
        .bind_failure(TestPacketRunFailureV1(failure))
        .terminalize()
        .seal_stats(recorder);
    assert!(terminal.into_result().is_err());
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-no-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::finality::tests::packet_finality_terminal_permit_allocates_nothing"]
#[doc = "pkthere-allocation-supplement|packet-finality-terminal-permit-v1"]
fn packet_finality_terminal_permit_allocates_nothing() {
    let finality = super::begin_worker_packet_finality();
    let (_, allocations) = count_allocations(|| finality.bind_completed().terminalize());
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-allocation-supplement|packet-finality-bound-failure-v1"]
fn packet_finality_bound_failure_terminal_allocates_nothing() {
    let finality = super::begin_worker_packet_finality();
    let failure = RuntimeFailure::fatal_static("packet finality failed");
    let (_, allocations) = count_allocations(|| {
        finality
            .bind_failure(TestPacketRunFailureV1(failure))
            .terminalize()
    });
    assert_eq!(allocations, 0);
}

#[test]
#[doc = "pkthere-evidence|worker-packet-finality-armed-drop-no-allocation|WORKER-PACKET-FINALITY-001|production-core|native|net::packet_transaction::finality::tests::armed_worker_packet_finality_drop_publishes_fixed_evidence_without_allocation"]
#[doc = "pkthere-allocation-evidence|allocation-drop-worker-support-finality-workerpacketfinalityowner-drop|drop"]
fn armed_worker_packet_finality_drop_publishes_fixed_evidence_without_allocation() {
    super::reset_worker_packet_finality_abandonments_v1();
    let finality: super::WorkerPacketFinalityOwnerV1 = super::begin_worker_packet_finality();
    let ((), allocations) = count_allocations(|| drop(finality));
    assert_eq!(allocations, 0);
    assert_eq!(super::worker_packet_finality_abandonments_v1(), 1);
}

#[must_use]
struct TestPacketRunFailureV1(RuntimeFailure);

impl super::WorkerPacketRunCausalEvidenceV1 for TestPacketRunFailureV1 {
    fn into_failure(self) -> RuntimeFailure {
        self.0
    }
}

impl WorkerPacketRunCausalEvidenceSealedV1 for TestPacketRunFailureV1 {}
