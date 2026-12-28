use super::{
    ParticipantBatchV1, ParticipantProgressV1, ParticipantProtocolV1, ParticipantStorageV1,
    PublicationParticipantBatchV1,
};
use crate::net::icmp_sequence::{
    WorkerIcmpSequenceCapabilityV1, duplicate_worker_sequence_capability_v1,
};
use crate::net::sock_mgr::{PreparedReceiverPublicationV1, WorkerSocketBundleV1};
use crate::runtime_support::RuntimeFailure;
use crate::worker_support::{
    RetiredWorkerSendPublicationV1, WorkerSendPublicationControlV1, WorkerSendPublicationExitV1,
    WorkerSendPublicationProgressV1, WorkerSendPublicationTransactionV1,
};

pub(super) struct ProductionParticipantV1;

impl ParticipantProtocolV1 for ProductionParticipantV1 {
    type Control = WorkerSendPublicationControlV1;
    type Transaction = WorkerSendPublicationTransactionV1;
    type Retired = RetiredWorkerSendPublicationV1;
    type Exit = WorkerSendPublicationExitV1;

    fn poll(
        transaction: Self::Transaction,
    ) -> Result<ParticipantProgressV1<Self>, (Self::Transaction, u64)> {
        transaction
            .try_complete()
            .into_result()
            .map(|progress| match progress {
                WorkerSendPublicationProgressV1::Pending(transaction) => {
                    ParticipantProgressV1::Pending(transaction)
                }
                WorkerSendPublicationProgressV1::Complete { control, retired } => {
                    ParticipantProgressV1::Complete { control, retired }
                }
                WorkerSendPublicationProgressV1::Exited { exit } => {
                    ParticipantProgressV1::Exited(exit)
                }
                WorkerSendPublicationProgressV1::EmergencyRetired { exit } => {
                    ParticipantProgressV1::EmergencyRetired(exit)
                }
            })
            .map_err(|(transaction, error)| (transaction, error.diagnostic_code()))
    }
    fn collect_terminal(control: &mut Self::Control) -> Result<Option<Self::Exit>, u64> {
        control
            .try_collect_terminal()
            .map_err(|error| error.diagnostic_code())
    }
    fn abandoned(exit: &Self::Exit) -> bool {
        exit.was_abandoned()
    }
    fn retire_replaced(retired: Self::Retired) -> std::io::Result<()> {
        retired.retire_control_plane()
    }
    fn retire_exit(exit: Self::Exit) -> std::io::Result<()> {
        exit.retire_control_plane()
    }
}

impl PublicationParticipantBatchV1 {
    pub(in crate::control_plane::publication) fn enqueue_production(
        &mut self,
        worker_id: usize,
        handles: WorkerSocketBundleV1,
        receiver: Option<PreparedReceiverPublicationV1>,
        client_sequence: &WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<(), RuntimeFailure> {
        #[cfg(not(all(test, loom, not(miri), not(target_env = "musl"))))]
        let ParticipantStorageV1::Production(batch) = &mut self.storage;
        #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
        let batch = match &mut self.storage {
            ParticipantStorageV1::Production(batch) => batch,
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(_) => {
                super::super::WorkerSendPublicationCoordinatorV1::retire_unsubmitted_worker_leg(
                    handles, receiver,
                );
                return Err(RuntimeFailure::fatal_static(
                    "production publication used model storage",
                ));
            }
        };
        batch.enqueue(
            worker_id,
            handles,
            receiver,
            client_sequence,
            upstream_sequence,
        )
    }
}

impl ParticipantBatchV1<ProductionParticipantV1> {
    fn enqueue(
        &mut self,
        worker_id: usize,
        handles: WorkerSocketBundleV1,
        receiver: Option<PreparedReceiverPublicationV1>,
        client_sequence: &WorkerIcmpSequenceCapabilityV1,
        upstream_sequence: &WorkerIcmpSequenceCapabilityV1,
    ) -> Result<(), RuntimeFailure> {
        use crate::control_plane::publication::WorkerSendPublicationCoordinatorV1 as Coordinator;
        if self.transactions.get(worker_id).is_none_or(Option::is_some) {
            Coordinator::retire_unsubmitted_worker_leg(handles, receiver);
            return Err(RuntimeFailure::fatal_static(
                "worker peer publication participant is missing or already pending",
            ));
        }
        let Some(control) = self.controls[worker_id].take() else {
            Coordinator::retire_unsubmitted_worker_leg(handles, receiver);
            return Err(RuntimeFailure::fatal_static(
                "worker peer publication participant exited before update",
            ));
        };
        match control
            .begin(
                handles,
                receiver,
                duplicate_worker_sequence_capability_v1(client_sequence),
                duplicate_worker_sequence_capability_v1(upstream_sequence),
            )
            .into_result()
        {
            Ok(transaction) => {
                self.transactions[worker_id] = Some(transaction);
                Ok(())
            }
            Err((control, error, handles)) => {
                use crate::deferred_observability::{
                    DiagnosticLevelV1::Error, DiagnosticReasonV1::SocketTransition,
                    publish_worker_reason,
                };
                publish_worker_reason(
                    Error,
                    SocketTransition,
                    [
                        3,
                        u64::try_from(worker_id).unwrap_or(u64::MAX),
                        error.diagnostic_code(),
                        0,
                    ],
                )
                .discard_observational();
                handles.retire_control_plane();
                self.controls[worker_id] = Some(control);
                Err(RuntimeFailure::fatal_static(
                    "worker peer publication could not begin",
                ))
            }
        }
    }
}
