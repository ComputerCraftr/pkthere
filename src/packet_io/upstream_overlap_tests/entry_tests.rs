use super::{
    PipelineStage, SupportedProtocol, prove_bidirectional_send_overlap,
    prove_icmp_complete_pipeline_overlap, prove_udp_complete_pipeline_overlap,
    run_client_to_upstream_thread, run_upstream_to_client_thread,
};
use crate::allocation_test_support::count_allocations;
use crate::net::packet_transaction::client_loop::run;
use crate::net::packet_transaction::finality::begin_worker_packet_finality;
use crate::net::packet_transaction::pipeline_audit::TestPipelineSuiteGuard;
use crate::net::packet_transaction::upstream::run_upstream_to_client_thread_inner;

#[test]
fn udp_and_active_icmp_directions_overlap_through_real_stable_send_authorities() {
    let _suite = TestPipelineSuiteGuard::acquire().expect("serialize singleton pipeline hook");
    prove_bidirectional_send_overlap(SupportedProtocol::UDP);
    prove_bidirectional_send_overlap(SupportedProtocol::ICMP);
}

#[test]
#[doc = "pkthere-evidence|udp-complete-pipeline-overlap|BARRIER-UDP-001|production-core|native|net::packet_transaction::upstream_overlap_tests::entry_tests::udp_directions_overlap_through_complete_production_receive_to_send_pipeline"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-client-free-run-client-to-upstream-thread|invoke"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-client-loop-free-run|invoke"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-upstream-free-run-upstream-to-client-thread|invoke"]
#[doc = "pkthere-allocation-evidence|allocation-hot-worker-support-upstream-free-run-upstream-to-client-thread-inner|invoke"]
fn udp_directions_overlap_through_complete_production_receive_to_send_pipeline() {
    let _suite = TestPipelineSuiteGuard::acquire().expect("serialize singleton pipeline hook");
    for (stage_index, stage) in PipelineStage::ALL.into_iter().enumerate() {
        for direction in [true, false] {
            if stage_index == 0 {
                prove_udp_complete_pipeline_overlap(
                    direction,
                    stage,
                    |context, startup, readiness| {
                        let (drained, allocations) =
                            count_allocations(|| run(context, startup, readiness));
                        assert_eq!(allocations, 0, "client serving root allocated");
                        drained
                    },
                    |mut context, startup, readiness, stale, deferred, tx_pool| {
                        let (drained, allocations) = count_allocations(|| {
                            run_upstream_to_client_thread_inner(
                                &mut context,
                                startup,
                                readiness,
                                stale,
                                deferred,
                                tx_pool,
                            )
                        });
                        assert_eq!(allocations, 0, "upstream inner serving root allocated");
                        match drained {
                            Ok(_stop) => begin_worker_packet_finality()
                                .bind_completed()
                                .terminalize(),
                            Err(failure) => begin_worker_packet_finality()
                                .bind_failure(failure)
                                .terminalize(),
                        }
                    },
                );
            } else {
                prove_udp_complete_pipeline_overlap(
                    direction,
                    stage,
                    |context, startup, readiness| {
                        let (drained, allocations) = count_allocations(|| {
                            run_client_to_upstream_thread(context, startup, readiness)
                        });
                        assert_eq!(allocations, 0, "client thread root allocated");
                        drained
                    },
                    |context, startup, readiness, stale, deferred, tx_pool| {
                        let (drained, allocations) = count_allocations(|| {
                            run_upstream_to_client_thread(
                                context, startup, readiness, stale, deferred, tx_pool,
                            )
                        });
                        assert_eq!(allocations, 0, "upstream thread root allocated");
                        drained
                    },
                );
            }
        }
    }
}

#[test]
#[doc = "pkthere-evidence|icmp-complete-pipeline-overlap|BARRIER-ICMP-001|production-core|native|net::packet_transaction::upstream_overlap_tests::entry_tests::icmp_directions_overlap_through_complete_production_receive_to_send_pipeline"]
fn icmp_directions_overlap_through_complete_production_receive_to_send_pipeline() {
    let _suite = TestPipelineSuiteGuard::acquire().expect("serialize singleton pipeline hook");
    for direction in [true, false] {
        for stage in PipelineStage::ALL {
            prove_icmp_complete_pipeline_overlap(direction, stage);
        }
    }
}
