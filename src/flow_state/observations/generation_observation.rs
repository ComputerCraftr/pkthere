use super::{ControlTransactionKeyV1, RetainedControlObservationV1};
use crate::flow_state::PendingIcmpClientLockMismatch;
use crate::net::framing_shim::GenerationAdvance;
use crate::net::framing_shim::IcmpTunnelControl::GenerationAdvance as GenerationAdvanceControl;
use std::time::Instant;

#[must_use]
pub(crate) struct RxGenerationObservationV1<'a> {
    pub(super) _retained: RetainedControlObservationV1<'a>,
    pub(super) transaction_key: ControlTransactionKeyV1,
    pub(super) observed_at: Instant,
}

#[must_use = "owned Rx-generation evidence must be transferred to its control owner"]
pub(crate) struct OwnedRxGenerationObservationV1 {
    transaction_key: ControlTransactionKeyV1,
    observed_at: Instant,
}

impl RxGenerationObservationV1<'_> {
    pub(crate) fn into_owned(
        self,
    ) -> Result<OwnedRxGenerationObservationV1, PendingIcmpClientLockMismatch> {
        let Some(GenerationAdvanceControl(_)) = self.transaction_key.icmp.control() else {
            return Err(PendingIcmpClientLockMismatch);
        };
        if !self.transaction_key.c2u {
            return Err(PendingIcmpClientLockMismatch);
        }
        self._retained
            .release()
            .map_err(|_| PendingIcmpClientLockMismatch)?;
        Ok(OwnedRxGenerationObservationV1 {
            transaction_key: self.transaction_key,
            observed_at: self.observed_at,
        })
    }
}

impl OwnedRxGenerationObservationV1 {
    pub(in crate::net::flow_state) fn parts(
        self,
    ) -> Result<OwnedRxGenerationObservationPartsV1, PendingIcmpClientLockMismatch> {
        let Some(GenerationAdvanceControl(advance)) = self.transaction_key.icmp.control() else {
            return Err(PendingIcmpClientLockMismatch);
        };
        Ok(OwnedRxGenerationObservationPartsV1 {
            expected_epoch: self.transaction_key.flow_epoch,
            advance,
            observed_at: self.observed_at,
        })
    }
}

#[must_use = "generation observation identity and time must be consumed together"]
pub(in crate::net::flow_state) struct OwnedRxGenerationObservationPartsV1 {
    pub(in crate::net::flow_state) expected_epoch: u64,
    pub(in crate::net::flow_state) advance: GenerationAdvance,
    pub(in crate::net::flow_state) observed_at: Instant,
}
