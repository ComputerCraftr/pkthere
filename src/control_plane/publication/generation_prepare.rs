use super::{
    PreparedWorkerPublicationGenerationV1, PreparedWorkerPublicationResourcesV1, PublishedUpdate,
    RuntimeFailure, WorkerPublicationGenerationBindingV1, WorkerSendPublicationCoordinatorV1,
};

#[must_use = "incoming worker publication resources must complete or retain custody"]
struct IncomingWorkerPublicationResourcesV1<'borrow> {
    resources: std::mem::ManuallyDrop<Option<PreparedWorkerPublicationResourcesV1<'borrow>>>,
}
impl Drop for IncomingWorkerPublicationResourcesV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-incoming-worker-publication-resources|drop"]
    fn drop(&mut self) {
        if self.resources.is_some() {
            super::record_worker_activation_abandonment_v1(18);
        }
    }
}
impl WorkerSendPublicationCoordinatorV1 {
    pub(super) fn prepare_generation_with_resources<'borrow>(
        &'borrow mut self,
        resources: PreparedWorkerPublicationResourcesV1<'borrow>,
    ) -> Result<PreparedWorkerPublicationGenerationV1<'borrow>, RuntimeFailure> {
        let mut incoming = IncomingWorkerPublicationResourcesV1 {
            resources: std::mem::ManuallyDrop::new(Some(resources)),
        };
        self.mark_generation_started()?;
        let identity = self.active_generation.ok_or_else(|| {
            RuntimeFailure::fatal_static("prepared worker publication lost its generation")
        })?;
        Ok(PreparedWorkerPublicationGenerationV1 {
            coordinator: Some(self),
            binding: Some(WorkerPublicationGenerationBindingV1 { identity }),
            resources: Some(std::mem::ManuallyDrop::new(
                incoming.resources.take().unwrap_or_else(|| {
                    crate::runtime_support::fatal_invariant_or_shutdown_static(
                        "prepared generation lost incoming resources",
                    )
                }),
            )),
            handshake_staged: None,
            terminal: false,
        })
    }

    pub(in crate::control_plane) fn prepare_peer_generation<'borrow>(
        &'borrow mut self,
        publications: Vec<PublishedUpdate>,
        sequences: crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1,
    ) -> Result<PreparedWorkerPublicationGenerationV1<'borrow>, RuntimeFailure> {
        if self.active_generation.is_some() || self.generation_was_started {
            sequences.retire_control_plane();
            super::FatalRetainedPeerPublicationsV1::new(publications).retain_for_fatal_shutdown();
            return Err(RuntimeFailure::fatal_static(
                "worker publication generation identity overlapped a live generation",
            ));
        }
        if self.next_generation == u64::MAX {
            sequences.retire_control_plane();
            super::FatalRetainedPeerPublicationsV1::new(publications).retain_for_fatal_shutdown();
            return Err(RuntimeFailure::fatal_static(
                "worker publication generation identity exhausted",
            ));
        }
        self.prepare_generation_with_resources(PreparedWorkerPublicationResourcesV1::Peer {
            publications,
            sequences: std::mem::ManuallyDrop::new(sequences),
        })
    }

    pub(in crate::control_plane) fn prepare_handshake_generation<'borrow>(
        &'borrow mut self,
        publications: Vec<PublishedUpdate>,
        staged: crate::net::icmp_sequence::StagedMatchedTxPublicationV1<'static>,
    ) -> Result<PreparedWorkerPublicationGenerationV1<'borrow>, RuntimeFailure> {
        let staged = std::mem::ManuallyDrop::new(staged);
        let mut prepared = self.prepare_generation_with_resources(
            PreparedWorkerPublicationResourcesV1::Handshake { publications },
        )?;
        prepared.handshake_staged = Some(staged);
        Ok(prepared)
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::{PublishedUpdate, WorkerSendPublicationCoordinatorV1};
    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-drop-incoming-worker-publication-resources|drop"]
    fn incoming_publication_abandonment_retains_physical_allocation() {
        let owner: super::IncomingWorkerPublicationResourcesV1<'_> =
            super::IncomingWorkerPublicationResourcesV1 {
                resources: std::mem::ManuallyDrop::new(Some(
                    super::PreparedWorkerPublicationResourcesV1::Handshake {
                        publications: Vec::with_capacity(4),
                    },
                )),
            };
        let (((), allocations), deallocations) =
            crate::allocation_test_support::count_deallocations(|| {
                crate::allocation_test_support::count_allocations(|| drop(owner))
            });
        assert_eq!(allocations, 0);
        assert_eq!(deallocations, 0);
    }
    #[test]
    #[doc = "pkthere-evidence|worker-publication-incoming-failure-fixed-retention|DROP-EVIDENCE-CONSTANCY-001|production-core|native|control_plane::publication::generation_prepare::tests::failed_generation_start_retains_incoming_publication_allocation"]
    fn failed_generation_start_retains_incoming_publication_allocation() {
        let mut coordinator = WorkerSendPublicationCoordinatorV1::new(Vec::new());
        coordinator.mark_generation_started().unwrap();
        let publications = Vec::<PublishedUpdate>::with_capacity(4);
        let (failed, deallocations) = crate::allocation_test_support::count_deallocations(|| {
            coordinator
                .prepare_peer_generation(
                    publications,
                    crate::net::icmp_sequence::WorkerSequenceCapabilitySetV1::new(Vec::new()),
                )
                .is_err()
        });
        assert!(failed);
        assert_eq!(
            deallocations, 0,
            "failed preparation implicitly freed incoming resources"
        );
        let retirement = coordinator
            .complete_generation_retirement(coordinator.active_generation.unwrap())
            .unwrap();
        assert_eq!(retirement.identity.generation, 1);
        assert!(coordinator.active_generation.is_none());
    }
}
