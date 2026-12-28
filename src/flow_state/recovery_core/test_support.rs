use crate::flow_state::ReadySession;
use crate::flow_state::SessionPoolTxLifecycleV1;
use crate::flow_state::recovery_core::RecoveryRestartDestinationV1;
pub(in crate::net::flow_state) fn bind_restart_at<'destination, Payload>(
    owner: super::AvailableRecoveryPayloadV1<Payload>,
    ready: ReadySession,
    sessions: &'destination mut SessionPoolTxLifecycleV1,
    sequence: u16,
    scheduled_at: std::time::Instant,
) -> super::RecoveryRestartPermitV1<'destination, Payload> {
    super::RecoveryRestartPermitV1 {
        owner,
        ready,
        scheduled_at,
        destination: RecoveryRestartDestinationV1::Production {
            sessions,
            sequence,
            _payload: std::marker::PhantomData,
        },
    }
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) fn bind_restart_modeled_at<'destination, Payload>(
    owner: super::AvailableRecoveryPayloadV1<Payload>,
    ready: ReadySession,
    slot: &'destination mut Option<super::RecoveryPayloadCustodyV1<Payload>>,
    scheduled_at: std::time::Instant,
) -> super::RecoveryRestartPermitV1<'destination, Payload> {
    super::RecoveryRestartPermitV1 {
        owner,
        ready,
        scheduled_at,
        destination: RecoveryRestartDestinationV1::Modeled { slot },
    }
}

#[cfg(all(loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::flow_state) fn weakened_rebind_slot<'foreign, Payload>(
    mut bound: super::BoundRecoveryCustodySlotV1<'_, Payload>,
    foreign: &'foreign mut Option<super::RecoveryPayloadCustodyV1<Payload>>,
) -> super::BoundRecoveryCustodySlotV1<'foreign, Payload> {
    super::BoundRecoveryCustodySlotV1 {
        slot: foreign,
        owner: bound.owner.take(),
    }
}
