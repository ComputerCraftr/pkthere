use super::{PollReceiveStatus, ReceiveAuthority, ReceivePacketContext, ServingReceiveErrorV1};
use crate::net::managed_socket::ManagedReadinessObservationV1;
use crate::net::managed_socket::descriptor_publication_is_transitioning;
use crate::net::sock_mgr::{
    ActivatedReceiverClaimV1, PreparedReceiverClaimV1, WorkerSocketBundleV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use pkthere_socket_policy::v1::ServingReceiveErrorStageV1::ReadinessPoll;

#[must_use]
pub(super) enum ReceiveReadinessV1<'socket> {
    Wake,
    Timeout,
    Readable(ManagedReadinessObservationV1<'socket>),
}

impl<'socket> ReceiveReadinessV1<'socket> {
    pub(super) fn into_readable(
        self,
    ) -> Result<ManagedReadinessObservationV1<'socket>, PollReceiveStatus> {
        match self {
            Self::Wake => Err(PollReceiveStatus::Wake),
            Self::Timeout => Err(PollReceiveStatus::Timeout),
            Self::Readable(readiness) => Ok(readiness),
        }
    }
}

pub(super) fn wait_for_receive_readiness<'socket>(
    receiver: &'socket mut Option<ActivatedReceiverClaimV1>,
    prepared_receiver: PreparedReceiverClaimV1,
    context: &mut ReceivePacketContext<'_, '_, '_>,
) -> Result<ReceiveReadinessV1<'socket>, ServingReceiveErrorV1> {
    if let Some(capture) = context.timing_wait.as_mut() {
        capture.wait_started(context.wait);
    }
    let readiness_result = receiver
        .as_mut()
        .unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("receive socket owner was retired before polling")
        })
        .wait_until_readable_or_wake(prepared_receiver, context.wake, context.wait);
    if let Some(capture) = context.timing_wait.as_mut() {
        capture.wait_resumed(context.wait);
    }
    let readiness = match readiness_result {
        Ok(readiness) => readiness,
        Err(error) if descriptor_publication_is_transitioning(&error) => {
            return Ok(ReceiveReadinessV1::Timeout);
        }
        Err(error) => {
            return Err(ServingReceiveErrorV1::socket(
                context.receive_policy,
                false,
                ReadinessPoll,
                error,
            ));
        }
    };
    match readiness.flags() {
        (_, true) => {
            readiness.release();
            Ok(ReceiveReadinessV1::Wake)
        }
        (false, false) => {
            readiness.release();
            Ok(ReceiveReadinessV1::Timeout)
        }
        (true, false) => Ok(ReceiveReadinessV1::Readable(readiness)),
    }
}

pub(super) fn observed_authority_is_current(
    receiver: &Option<ActivatedReceiverClaimV1>,
    context: &ReceivePacketContext<'_, '_, '_>,
    handles: &WorkerSocketBundleV1,
    observed: &ReceiveAuthority,
    topology_epoch: u64,
) -> bool {
    let receiver = receiver.as_ref().unwrap_or_else(|| {
        fatal_invariant_or_shutdown_static("receive socket owner was retired during validation")
    });
    observed.topology_epoch == topology_epoch
        && observed.association_epoch == topology_epoch
        && receiver.topology_epoch() == topology_epoch
        && receiver.generation() == observed.receiver_generation
        && handles.route.version == observed.publication_version
        && context.flow_state.flow_epoch() == observed.flow_epoch
}
