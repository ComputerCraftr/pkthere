use super::{
    ParticipantBatchV1, ParticipantProgressV1, ParticipantProtocolV1, ParticipantStorageV1,
    PublicationParticipantBatchV1,
};
use crate::net::sock_mgr::ModeledPublicationResourceV1 as Resource;
use crate::net::sock_mgr::worker_publication::{
    WorkerPublicationControlV1, WorkerPublicationEndpointsV1, WorkerPublicationExitV1,
    WorkerPublicationParticipantV1, WorkerPublicationProgressV1, WorkerPublicationResponseV1,
    WorkerPublicationRetirementV1, WorkerPublicationTransactionV1, staged_worker_resource_v1,
};
use crate::runtime_support::RuntimeFailure;

// Only the normal ACK/exit protocol is exercised by this adapter. Emergency
// retirement has its separate actual-core models; it is not fabricated here.
pub(super) struct ModeledParticipantV1;
pub(super) struct ModelControlV1 {
    control: Option<WorkerPublicationControlV1<Resource>>,
    retirement: WorkerPublicationRetirementV1<Resource>,
}
pub(super) struct ModelTransactionV1 {
    transaction: WorkerPublicationTransactionV1<Resource>,
    retirement: WorkerPublicationRetirementV1<Resource>,
}

impl ParticipantProtocolV1 for ModeledParticipantV1 {
    type Control = ModelControlV1;
    type Transaction = ModelTransactionV1;
    type Retired = Resource;
    type Exit = WorkerPublicationExitV1<Resource>;

    fn poll(
        input: Self::Transaction,
    ) -> Result<ParticipantProgressV1<Self>, (Self::Transaction, u64)> {
        let ModelTransactionV1 {
            transaction,
            mut retirement,
        } = input;
        match transaction.try_complete().into_result() {
            Ok(WorkerPublicationProgressV1::Pending(transaction)) => {
                Ok(ParticipantProgressV1::Pending(ModelTransactionV1 {
                    transaction,
                    retirement,
                }))
            }
            Ok(WorkerPublicationProgressV1::Complete { control, response }) => match response {
                WorkerPublicationResponseV1::Installed(ack) => {
                    Ok(ParticipantProgressV1::Complete {
                        control: ModelControlV1 {
                            control: Some(control),
                            retirement,
                        },
                        retired: ack.into_retired_resource(),
                    })
                }
                WorkerPublicationResponseV1::Exited(exit) => {
                    control.terminal_release();
                    retirement.terminal_release();
                    Ok(ParticipantProgressV1::Exited(exit))
                }
            },
            Err((transaction, error)) => {
                let error = std::mem::ManuallyDrop::new(error);
                Err((
                    ModelTransactionV1 {
                        transaction,
                        retirement,
                    },
                    error.kind as u64,
                ))
            }
        }
    }

    fn collect_terminal(owner: &mut Self::Control) -> Result<Option<Self::Exit>, u64> {
        let response = owner
            .control
            .as_mut()
            .expect("live model control")
            .try_collect_response()
            .map_err(|error| {
                let error = std::mem::ManuallyDrop::new(error);
                error.kind as u64
            })?;
        match response {
            None => Ok(None),
            Some(WorkerPublicationResponseV1::Exited(exit)) => {
                owner
                    .control
                    .take()
                    .expect("exact model control")
                    .terminal_release();
                owner.retirement.terminal_release();
                Ok(Some(exit))
            }
            Some(WorkerPublicationResponseV1::Installed(ack)) => {
                let _retained = std::mem::ManuallyDrop::new(ack);
                panic!("ACK bypassed the actual publication transaction");
            }
        }
    }
    fn abandoned(_: &Self::Exit) -> bool {
        false
    }
    fn retire_replaced(retired: Self::Retired) -> std::io::Result<()> {
        drop(retired);
        Ok(())
    }
    fn retire_exit(exit: Self::Exit) -> std::io::Result<()> {
        drop(exit.into_resources());
        Ok(())
    }
}

impl PublicationParticipantBatchV1 {
    pub(in crate::control_plane::publication) fn modeled(
        endpoints: Vec<WorkerPublicationEndpointsV1<Resource>>,
    ) -> (Self, Vec<WorkerPublicationParticipantV1<Resource>>) {
        let mut controls = Vec::with_capacity(endpoints.len());
        let mut workers = Vec::with_capacity(endpoints.len());
        for endpoints in endpoints {
            let (control, worker, retirement) = endpoints.into_parts();
            controls.push(Some(ModelControlV1 {
                control: Some(control),
                retirement,
            }));
            workers.push(worker);
        }
        (
            Self {
                storage: ParticipantStorageV1::Modeled(ParticipantBatchV1::new(controls)),
            },
            workers,
        )
    }

    pub(in crate::control_plane::publication) fn enqueue_modeled(
        &mut self,
        resources: Vec<Resource>,
    ) -> Result<(), RuntimeFailure> {
        let ParticipantStorageV1::Modeled(batch) = &mut self.storage else {
            panic!("model resources used production participant storage");
        };
        assert_eq!(resources.len(), batch.controls.len());
        for (index, resource) in resources.into_iter().enumerate() {
            assert!(batch.transactions[index].is_none());
            let ModelControlV1 {
                mut control,
                retirement,
            } = batch.controls[index]
                .take()
                .expect("exact model participant");
            let transaction = match control
                .take()
                .expect("exact control endpoint")
                .begin(staged_worker_resource_v1(resource))
            {
                Ok(transaction) => transaction,
                Err(error) => {
                    let _retained = std::mem::ManuallyDrop::new((error, retirement));
                    return Err(RuntimeFailure::fatal_static(
                        "actual modeled publication could not begin",
                    ));
                }
            };
            batch.transactions[index] = Some(ModelTransactionV1 {
                transaction,
                retirement,
            });
        }
        Ok(())
    }
}
