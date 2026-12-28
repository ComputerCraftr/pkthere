use super::PreparedTopologyBundleV1;
use crate::deferred_observability::DiagnosticCodeV1::ResolverEvidence;
use crate::deferred_observability::DiagnosticDirectionV1;
use crate::deferred_observability::DiagnosticLevelV1::Debug;
use crate::deferred_observability::DiagnosticRecordV1;
use crate::deferred_observability::publish_worker_record;
use crate::net::sock_mgr::ReresolveSummary;

pub(super) fn publish_prepared_topology_evidence(
    bundle: &PreparedTopologyBundleV1,
    summaries: &[ReresolveSummary],
) {
    let Some(revision) = bundle.debug_revision() else {
        return;
    };
    for summary in summaries {
        let mut record = DiagnosticRecordV1::worker(
            Debug,
            ResolverEvidence,
            usize::MAX,
            DiagnosticDirectionV1::None,
        );
        record.values[0] = revision;
        record.values[1] = 3;
        record.source = bundle.listener();
        record.destination = bundle.upstream();
        record.values[2] = summary.listener_update as u64;
        record.values[3] = summary.upstream_update as u64;
        record.values[4] = u64::from(summary.old_listener_key.socket_slot);
        record.values[5] = summary.old_listener_key.generation;
        record.values[6] = u64::from(summary.new_listener_key.socket_slot);
        record.values[7] = summary.new_listener_key.generation;
        record.values[8] = u64::from(summary.old_upstream_key.socket_slot);
        record.values[9] = summary.old_upstream_key.generation;
        record.values[10] = u64::from(summary.new_upstream_key.socket_slot);
        record.values[11] = summary.new_upstream_key.generation;
        record.values[12] = u64::from(summary.old_listener_key.process_id);
        record.values[13] = domain_code(summary.old_listener_key.domain);
        record.values[14] = domain_code(summary.new_listener_key.domain);
        record.values[15] = domain_code(summary.old_upstream_key.domain);
        record.values[16] = domain_code(summary.new_upstream_key.domain);
        publish_worker_record(record, None).discard_observational();
    }
}

fn domain_code(domain: socket2::Domain) -> u64 {
    if domain == socket2::Domain::IPV4 {
        4
    } else if domain == socket2::Domain::IPV6 {
        6
    } else {
        0
    }
}
