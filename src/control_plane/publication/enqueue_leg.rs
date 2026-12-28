use super::{RuntimeFailure, WorkerSendPublicationCoordinatorV1};
use crate::net::icmp_sequence::WorkerIcmpSequenceCapabilityV1;
use crate::net::sock_mgr::PreparedReceiverPublicationV1;
use crate::net::sock_mgr::PublishedUpdate;
use crate::net::sock_mgr::WorkerSocketBundleV1;
use crate::runtime_support::publish_process_fatal_static;

impl WorkerSendPublicationCoordinatorV1 {
    pub(super) fn retire_unsubmitted_worker_leg(
        handles: WorkerSocketBundleV1,
        receiver: Option<PreparedReceiverPublicationV1>,
    ) {
        if let Some(receiver) = receiver
            && receiver.retire_control_plane().is_err()
        {
            publish_process_fatal_static("worker publication receiver retirement failed");
        }
        handles.retire_control_plane();
    }

    pub(super) fn retire_unsubmitted_peer_publications(publications: &mut Vec<PublishedUpdate>) {
        while let Some(publication) = publications.pop() {
            publication.retire_control_plane();
        }
    }

    pub(super) fn enqueue_peer_leg(
        &mut self,
        worker_id: usize,
        handles: WorkerSocketBundleV1,
        receiver: Option<PreparedReceiverPublicationV1>,
        client_sequence: &WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<(), RuntimeFailure> {
        self.participants.enqueue_production(
            worker_id,
            handles,
            receiver,
            client_sequence,
            upstream_sequence,
        )
    }
}
