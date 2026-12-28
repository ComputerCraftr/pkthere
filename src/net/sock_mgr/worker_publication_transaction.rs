use crate::atomic_core::OwnershipTransferOutcomeV1;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::net::sock_mgr::worker_publication::RetainedWorkerPublicationControlForModelV1;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationCollectErrorV1, WorkerPublicationProgressV1, WorkerPublicationResourceV1,
    WorkerPublicationTransactionV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
impl<Resource: WorkerPublicationResourceV1> WorkerPublicationTransactionV1<Resource> {
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn try_complete(
        mut self,
    ) -> OwnershipTransferOutcomeV1<
        WorkerPublicationProgressV1<Resource>,
        (Self, WorkerPublicationCollectErrorV1<Resource>),
    > {
        let mut control =
            std::mem::ManuallyDrop::into_inner(self.control.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "worker publication transaction lost its control endpoint",
                )
            }));
        self.armed = false;
        match control.try_collect() {
            Ok(None) => {
                OwnershipTransferOutcomeV1::accepted(WorkerPublicationProgressV1::Pending(Self {
                    control: Some(std::mem::ManuallyDrop::new(control)),
                    generation: self.generation,
                    armed: true,
                }))
            }
            Ok(Some(response)) => {
                OwnershipTransferOutcomeV1::accepted(WorkerPublicationProgressV1::Complete {
                    control,
                    response,
                })
            }
            Err(error) => OwnershipTransferOutcomeV1::rejected((
                Self {
                    control: Some(std::mem::ManuallyDrop::new(control)),
                    generation: self.generation,
                    armed: true,
                },
                error,
            )),
        }
    }
}

pub(super) fn publish_worker_publication_transaction_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(receiver_claim_emergency_failure_code(11));
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl<Resource: WorkerPublicationResourceV1> RetainedWorkerPublicationControlForModelV1<Resource> {
    pub(super) fn is_retained_for_observation(&self) -> bool {
        let _exact_control = &self.0;
        true
    }
}
#[cfg(all(test, not(loom)))]
mod worker_publication_abandonment_tests {
    use crate::allocation_test_support::count_allocations;
    use crate::net::sock_mgr::worker_bundle::SealedWorkerPublicationResourceV1;
    use crate::net::sock_mgr::worker_publication::{
        ConsumedWorkerPublicationServingBeginV1, WorkerPublicationParticipantV1,
        WorkerPublicationProgressV1, WorkerPublicationResourceV1, WorkerPublicationResponseV1,
        WorkerPublicationServingBeginV1, WorkerPublicationTransactionV1, ready_worker_resource_v1,
        staged_worker_resource_v1, worker_resource_publication_v1,
    };
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[must_use]
    struct DropResource(Arc<AtomicUsize>);

    impl Drop for DropResource {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl SealedWorkerPublicationResourceV1 for DropResource {}

    impl WorkerPublicationResourceV1 for DropResource {
        type Staged = Self;
        type Retired = Self;

        fn install_staged(&mut self, staged: Self) -> Self {
            std::mem::replace(self, staged)
        }
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|worker-publication-transaction-v1|drop"]
    fn armed_control_transaction_abandonment_runs_no_resource_cleanup() {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let replacement_drops = Arc::new(AtomicUsize::new(0));
        let (control, participant, _retirement) = worker_resource_publication_v1(
            1,
            ready_worker_resource_v1(DropResource(Arc::clone(&initial_drops))),
            None,
        )
        .expect("publication core")
        .into_parts();
        let transaction: WorkerPublicationTransactionV1<DropResource> = control
            .begin(staged_worker_resource_v1(DropResource(Arc::clone(
                &replacement_drops,
            ))))
            .unwrap_or_else(|_| panic!("publication begin"));

        let ((), allocations) = count_allocations(|| {
            drop(transaction);
        });
        assert_eq!(allocations, 0, "armed transaction Drop allocated");
        assert_eq!(initial_drops.load(Ordering::Relaxed), 0);
        assert_eq!(replacement_drops.load(Ordering::Relaxed), 0);
        drop(participant);
        assert_eq!(initial_drops.load(Ordering::Relaxed), 0);
        assert_eq!(replacement_drops.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|worker-publication-serving-begin-v1|drop"]
    fn serving_begin_abandonment_retains_the_exact_participant_resource() {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let (_control, participant, _retirement) = worker_resource_publication_v1(
            1,
            ready_worker_resource_v1(DropResource(Arc::clone(&initial_drops))),
            None,
        )
        .expect("publication core")
        .into_parts();

        let serving: WorkerPublicationServingBeginV1<DropResource> =
            participant.begin_serving_iteration();
        let ((), allocations) = count_allocations(|| {
            drop(serving);
        });
        assert_eq!(allocations, 0, "serving-begin Drop allocated");
        assert_eq!(initial_drops.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|worker-publication-participant-v1|drop"]
    fn participant_abandonment_retains_the_exact_ready_resource_without_allocation() {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let (_control, participant, _retirement) = worker_resource_publication_v1(
            1,
            ready_worker_resource_v1(DropResource(Arc::clone(&initial_drops))),
            None,
        )
        .expect("publication core")
        .into_parts();
        let participant: WorkerPublicationParticipantV1<DropResource> = participant;

        let ((), allocations) = count_allocations(|| {
            drop(participant);
        });
        assert_eq!(allocations, 0, "participant Drop allocated");
        assert_eq!(initial_drops.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[doc = "pkthere-miri|Worker publication ManuallyDrop custody transfers every physical resource exactly once|pkthere|--bin|pkthere|net::sock_mgr::worker_publication_transaction::worker_publication_abandonment_tests::normal_publication_transfers_and_releases_every_physical_resource_exactly_once"]
    fn normal_publication_transfers_and_releases_every_physical_resource_exactly_once() {
        let initial_drops = Arc::new(AtomicUsize::new(0));
        let replacement_drops = Arc::new(AtomicUsize::new(0));
        let (control, participant, mut retirement) = worker_resource_publication_v1(
            1,
            ready_worker_resource_v1(DropResource(Arc::clone(&initial_drops))),
            None,
        )
        .expect("publication core")
        .into_parts();
        let publication = control
            .begin(staged_worker_resource_v1(DropResource(Arc::clone(
                &replacement_drops,
            ))))
            .unwrap_or_else(|_| panic!("publication begin"));
        let serving = participant.begin_serving_iteration();
        let mut permit = match serving.consume() {
            ConsumedWorkerPublicationServingBeginV1::Serving(permit) => permit,
            ConsumedWorkerPublicationServingBeginV1::Rejected(_) => {
                panic!("ready publication must enter serving")
            }
        };
        assert_eq!(
            permit
                .access()
                .expect("replacement is installed")
                .resource_mut()
                .0
                .load(Ordering::Relaxed),
            0,
        );
        let participant = permit.finish();
        let (mut control, installed) = match publication.try_complete().into_result() {
            Ok(WorkerPublicationProgressV1::Complete { control, response }) => (control, response),
            Ok(WorkerPublicationProgressV1::Pending(_)) => {
                panic!("serviced publication must have one ACK")
            }
            Err((_, error)) => panic!("publication completion failed: {error:?}"),
        };
        let WorkerPublicationResponseV1::Installed(ack) = installed else {
            panic!("installation ACK expected")
        };
        drop(ack.into_retired_resource());
        assert_eq!(initial_drops.load(Ordering::Relaxed), 1);

        participant
            .exit_to_control_plane()
            .expect("participant returns every terminal resource");
        let terminal = control
            .try_collect_response()
            .expect("terminal collection")
            .expect("terminal response");
        let WorkerPublicationResponseV1::Exited(exit) = terminal else {
            panic!("worker exit response expected")
        };
        control.terminal_release();
        retirement.terminal_release();
        let (installed, staged, retired) = exit.into_parts();
        assert!(staged.is_none());
        assert!(retired.is_none());
        drop(installed);
        assert_eq!(replacement_drops.load(Ordering::Relaxed), 1);
    }
}
