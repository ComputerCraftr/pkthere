use crate::deferred_observability::{
    DiagnosticLevelV1::Error, DiagnosticReasonV1::SocketTransition, publish_worker_reason,
};
use crate::runtime_support::{RuntimeFailure, acknowledge_unavailable_target_input};
use crate::worker_support::WorkerSendPublicationControlV1;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[path = "participant_model.rs"]
mod model;
#[path = "participant_production.rs"]
mod production;

// This private domain owns the only protocol adapters. A caller cannot supply
// completion booleans or a callback to manufacture retirement progress.
trait ParticipantProtocolV1: Sized {
    type Control;
    type Transaction;
    type Retired;
    type Exit;

    fn poll(
        transaction: Self::Transaction,
    ) -> Result<ParticipantProgressV1<Self>, (Self::Transaction, u64)>;
    fn collect_terminal(control: &mut Self::Control) -> Result<Option<Self::Exit>, u64>;
    fn abandoned(exit: &Self::Exit) -> bool;
    fn retire_replaced(retired: Self::Retired) -> std::io::Result<()>;
    fn retire_exit(exit: Self::Exit) -> std::io::Result<()>;
}

#[must_use = "participant progress must drive the next publication transition"]
enum ParticipantProgressV1<P: ParticipantProtocolV1> {
    Pending(P::Transaction),
    Complete {
        control: P::Control,
        retired: P::Retired,
    },
    Exited(P::Exit),
    EmergencyRetired(P::Exit),
}

struct ParticipantBatchV1<P: ParticipantProtocolV1> {
    controls: Vec<Option<P::Control>>,
    transactions: Vec<Option<P::Transaction>>,
    replaced_retirements: Vec<Option<P::Retired>>,
    exit_retirements: Vec<Option<P::Exit>>,
}

impl<P: ParticipantProtocolV1> ParticipantBatchV1<P> {
    fn new(controls: Vec<Option<P::Control>>) -> Self {
        let transactions = (0..controls.len()).map(|_| None).collect();
        let replaced_retirements = (0..controls.len()).map(|_| None).collect();
        let exit_retirements = (0..controls.len()).map(|_| None).collect();
        Self {
            controls,
            transactions,
            replaced_retirements,
            exit_retirements,
        }
    }

    fn service(&mut self) -> Result<usize, RuntimeFailure> {
        let mut serviced = 0;
        for index in 0..self.controls.len() {
            if let Some(transaction) = self.transactions[index].take() {
                match P::poll(transaction) {
                    Ok(ParticipantProgressV1::Pending(transaction)) => {
                        self.transactions[index] = Some(transaction);
                    }
                    Ok(ParticipantProgressV1::Complete { control, retired }) => {
                        self.replaced_retirements[index] = Some(retired);
                        self.controls[index] = Some(control);
                        serviced += 1;
                    }
                    Ok(ParticipantProgressV1::Exited(exit)) => {
                        self.exit_retirements[index] = Some(exit);
                        self.controls[index] = None;
                        return Err(RuntimeFailure::fatal_static(
                            "worker exited before acknowledging send publication",
                        ));
                    }
                    Ok(ParticipantProgressV1::EmergencyRetired(exit)) => {
                        self.exit_retirements[index] = Some(exit);
                        self.controls[index] = None;
                        return Err(RuntimeFailure::fatal_static(
                            "worker emergency-retired send resources during publication",
                        ));
                    }
                    Err((transaction, diagnostic_code)) => {
                        self.transactions[index] = Some(transaction);
                        publish_worker_reason(
                            Error,
                            SocketTransition,
                            [
                                4,
                                u64::try_from(index).unwrap_or(u64::MAX),
                                diagnostic_code,
                                0,
                            ],
                        )
                        .discard_observational();
                        return Err(RuntimeFailure::fatal_static(
                            "worker send publication transaction failed",
                        ));
                    }
                }
                continue;
            }
            let Some(control) = self.controls[index].as_mut() else {
                continue;
            };
            if let Some(exit) = P::collect_terminal(control).map_err(|diagnostic_code| {
                publish_worker_reason(
                    Error,
                    SocketTransition,
                    [
                        5,
                        u64::try_from(index).unwrap_or(u64::MAX),
                        diagnostic_code,
                        0,
                    ],
                )
                .discard_observational();
                RuntimeFailure::fatal_static("worker send publication terminal collection failed")
            })? {
                let abandoned = P::abandoned(&exit);
                self.exit_retirements[index] = Some(exit);
                self.controls[index] = None;
                if abandoned {
                    return Err(RuntimeFailure::fatal_static(
                        "worker abandoned physical send resources",
                    ));
                }
                serviced += 1;
            }
        }
        Ok(serviced)
    }

    fn has_collected_retirements(&self) -> bool {
        self.replaced_retirements.iter().any(Option::is_some)
            || self.exit_retirements.iter().any(Option::is_some)
    }

    fn pending(&self) -> bool {
        self.transactions.iter().any(Option::is_some)
    }

    fn first_pending(&self) -> Option<usize> {
        self.transactions.iter().position(Option::is_some)
    }

    fn any_owned(&self) -> bool {
        self.controls.iter().any(Option::is_some)
            || self.pending()
            || self.has_collected_retirements()
    }

    fn retire_collected(&mut self) -> Result<(), RuntimeFailure> {
        let mut first_error = None;
        for retired in self
            .replaced_retirements
            .iter_mut()
            .filter_map(Option::take)
        {
            if let Err(error) = P::retire_replaced(retired)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        for exit in self.exit_retirements.iter_mut().filter_map(Option::take) {
            if let Err(error) = P::retire_exit(exit)
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        match first_error {
            Some(error) => {
                acknowledge_unavailable_target_input(error);
                Err(RuntimeFailure::fatal_static(
                    "worker physical retirement failed",
                ))
            }
            None => Ok(()),
        }
    }
}

enum ParticipantStorageV1 {
    Production(ParticipantBatchV1<production::ProductionParticipantV1>),
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Modeled(ParticipantBatchV1<model::ModeledParticipantV1>),
}

pub(super) struct PublicationParticipantBatchV1 {
    storage: ParticipantStorageV1,
}

impl PublicationParticipantBatchV1 {
    pub(super) fn new(controls: Vec<Option<WorkerSendPublicationControlV1>>) -> Self {
        Self {
            storage: ParticipantStorageV1::Production(ParticipantBatchV1::new(controls)),
        }
    }
    pub(super) fn service(&mut self) -> Result<usize, RuntimeFailure> {
        match &mut self.storage {
            ParticipantStorageV1::Production(batch) => batch.service(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.service(),
        }
    }
    pub(super) fn has_collected_retirements(&self) -> bool {
        match &self.storage {
            ParticipantStorageV1::Production(batch) => batch.has_collected_retirements(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.has_collected_retirements(),
        }
    }
    pub(super) fn pending(&self) -> bool {
        match &self.storage {
            ParticipantStorageV1::Production(batch) => batch.pending(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.pending(),
        }
    }
    pub(super) fn first_pending(&self) -> Option<usize> {
        match &self.storage {
            ParticipantStorageV1::Production(batch) => batch.first_pending(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.first_pending(),
        }
    }
    pub(super) fn any_owned(&self) -> bool {
        match &self.storage {
            ParticipantStorageV1::Production(batch) => batch.any_owned(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.any_owned(),
        }
    }
    pub(super) fn retire_collected(&mut self) -> Result<(), RuntimeFailure> {
        match &mut self.storage {
            ParticipantStorageV1::Production(batch) => batch.retire_collected(),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            ParticipantStorageV1::Modeled(batch) => batch.retire_collected(),
        }
    }
}
