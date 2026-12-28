use super::{
    BoundRecoveryCompletionPublicationV1, RecoveryCompletionRequestV1, WorkerRecoveryPayloadV1,
};
#[cfg(not(loom))]
use super::{
    BoundRecoveryPayloadSendTaskV1, BoundRecoveryRetentionPublicationV1,
    RecoveryRetentionRequestV1, WorkerRecoveryRetentionV1,
};
use std::sync::Arc;

pub(super) fn retained_completion<'worker>(
    worker: &'worker mut WorkerRecoveryPayloadV1,
    probe: Arc<()>,
) -> BoundRecoveryCompletionPublicationV1<'worker> {
    BoundRecoveryCompletionPublicationV1 {
        worker,
        request: Some(std::mem::ManuallyDrop::new(RecoveryCompletionRequestV1 {
            completion: None,
            expected_ack_destination: None,
            retention_probe: Some(probe),
        })),
    }
}

#[cfg(not(loom))]
pub(super) fn retained_task<'worker>(
    worker: &'worker mut WorkerRecoveryPayloadV1,
    probe: Arc<()>,
) -> BoundRecoveryPayloadSendTaskV1<'worker> {
    BoundRecoveryPayloadSendTaskV1 {
        worker: Some(worker),
        task: None,
        retention_probe: Some(std::mem::ManuallyDrop::new(probe)),
    }
}

#[cfg(not(loom))]
pub(super) fn retained_retention<'worker>(
    worker: &'worker mut WorkerRecoveryRetentionV1,
    probe: Arc<()>,
) -> BoundRecoveryRetentionPublicationV1<'worker> {
    BoundRecoveryRetentionPublicationV1 {
        worker,
        request: Some(std::mem::ManuallyDrop::new(RecoveryRetentionRequestV1 {
            proxy: None,
            retention: None,
            retention_probe: Some(probe),
        })),
    }
}
