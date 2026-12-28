#![cfg(all(test, loom))]

use super::ModeledAuthorityContextV1;
use crate::authority::{OperationId, SealedConsumingTransactionV1};
use std::sync::atomic::Ordering;

impl ModeledAuthorityContextV1 {
    fn begin_operation(&self, id: OperationId) -> ModeledOperationScopeV1<'_> {
        self.operations
            .lock()
            .expect("modeled operation authority remains available")
            .push(id);
        ModeledOperationScopeV1 {
            context: self,
            id,
            active: true,
        }
    }

    fn release_operation(&self, id: OperationId) {
        let mut operations = self
            .operations
            .lock()
            .expect("modeled operation authority remains available");
        assert_eq!(
            operations.pop(),
            Some(id),
            "modeled operation authority must terminalize in exact LIFO order"
        );
    }
}

#[must_use = "modeled operation authority must remain held through the exact operation"]
pub(crate) struct ModeledOperationScopeV1<'context> {
    context: &'context ModeledAuthorityContextV1,
    id: OperationId,
    active: bool,
}

impl SealedConsumingTransactionV1 for ModeledOperationScopeV1<'_> {}

impl ModeledOperationScopeV1<'_> {
    pub(crate) fn terminal_release(mut self) {
        self.context.release_operation(self.id);
        self.active = false;
    }
}

impl Drop for ModeledOperationScopeV1<'_> {
    fn drop(&mut self) {
        if self.active {
            self.context.abandoned.store(true, Ordering::Release);
        }
    }
}

pub(crate) fn modeled_operation(
    context: &ModeledAuthorityContextV1,
    operation: OperationId,
) -> ModeledOperationScopeV1<'_> {
    context.begin_operation(operation)
}
