use crate::diagnostics::PacketTraceId;
use crate::net::packet_transaction::receive::ReceiveBufferLeaseV1;
use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;
use pkthere_socket_policy::v1::ResolvedSocketPolicy;
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u64)]
pub(crate) enum ServingReceiveInternalFailureV1 {
    BufferLease = 3,
    StatsFrontierPublication = 4,
    TopologyAdmission = 5,
    ControlObservationReservation = 6,
    PacketTraceExhaustion = 7,
    ControlObservationClassification = 8,
    PacketOwnership = 9,
    ManagedSocketActiveIoExhausted = 10,
}

#[must_use = "a receive-buffer claim must be consumed or observed unavailable"]
pub(super) enum ReceiveBufferClaimV1<'pool> {
    Claimed(super::ReceiveBufferLeaseV1<'pool>),
    Unavailable,
}

#[must_use]
pub(crate) struct ServingReceiveErrorV1 {
    error: io::Error,
    resolution: Option<pkthere_socket_policy::v1::ServingReceiveErrorResolutionV1>,
    internal_failure: Option<ServingReceiveInternalFailureV1>,
    internal_detail: u64,
}

impl ServingReceiveErrorV1 {
    pub(super) fn internal(
        internal_failure: ServingReceiveInternalFailureV1,
        error: io::Error,
    ) -> Self {
        Self {
            resolution: None,
            internal_failure: Some(internal_failure),
            internal_detail: 0,
            error,
        }
    }

    pub(super) fn socket(
        policy: ResolvedSocketPolicy,
        connected: bool,
        stage: pkthere_socket_policy::v1::ServingReceiveErrorStageV1,
        error: io::Error,
    ) -> Self {
        if matches!(
            error.kind(),
            io::ErrorKind::OutOfMemory | io::ErrorKind::ResourceBusy
        ) {
            return Self {
                error,
                resolution: None,
                internal_failure: Some(
                    ServingReceiveInternalFailureV1::ManagedSocketActiveIoExhausted,
                ),
                internal_detail: 0,
            };
        }
        let resolution = policy.resolve_serving_receive_error_v1(connected, stage, &error);
        Self {
            error,
            resolution: Some(resolution),
            internal_failure: None,
            internal_detail: 0,
        }
    }

    pub(crate) fn is_recoverable(&self) -> bool {
        self.resolution
            .is_some_and(pkthere_socket_policy::v1::ServingReceiveErrorResolutionV1::is_recoverable)
    }

    pub(crate) fn error(&self) -> &io::Error {
        &self.error
    }

    pub(crate) fn internal_failure_code(&self) -> u64 {
        self.internal_failure.map_or(0, |failure| failure as u64)
    }

    pub(crate) const fn internal_failure_detail(&self) -> u64 {
        self.internal_detail
    }
}

pub(super) fn claim_receive_buffer_v1(
    buffers: &mut ReceiveBufferPoolV1,
) -> Result<ReceiveBufferClaimV1<'_>, ServingReceiveErrorV1> {
    let Some(buffer) = buffers.pop() else {
        return Ok(ReceiveBufferClaimV1::Unavailable);
    };
    ReceiveBufferLeaseV1::new(buffer, buffers)
        .map(ReceiveBufferClaimV1::Claimed)
        .map_err(|error| {
            ServingReceiveErrorV1::internal(ServingReceiveInternalFailureV1::BufferLease, error)
        })
}

pub(super) fn next_packet_trace(
    next_packet_id: &mut u64,
    worker_id: usize,
    c2u: bool,
) -> Result<PacketTraceId, ServingReceiveErrorV1> {
    let packet_id = *next_packet_id;
    *next_packet_id = next_packet_id.checked_add(1).ok_or_else(|| {
        ServingReceiveErrorV1::internal(
            ServingReceiveInternalFailureV1::PacketTraceExhaustion,
            io::Error::from(io::ErrorKind::Other),
        )
    })?;
    Ok(PacketTraceId {
        worker_id,
        c2u,
        packet_id,
    })
}

#[cfg(test)]
mod tests {
    use super::ReceiveBufferClaimV1;
    use super::claim_receive_buffer_v1;
    use crate::net::packet_transaction::receive_return::ReceiveBufferPoolV1;

    #[test]
    fn exhausted_bounded_pool_is_typed_backpressure_not_a_receive_failure() {
        let mut pool = ReceiveBufferPoolV1::new(0).expect("empty bounded pool");
        assert!(matches!(
            claim_receive_buffer_v1(&mut pool),
            Ok(ReceiveBufferClaimV1::Unavailable)
        ));
    }
}
