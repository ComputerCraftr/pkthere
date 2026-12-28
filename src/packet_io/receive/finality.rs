#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::stats_emergency_failure_code;
use crate::flow_state::ControlObservationGuardV1;
use crate::flow_state::FlowAdmissionSnapshot;
use crate::flow_state::PollingControlObservationV1;
use crate::net::managed_socket::ManagedBoundReceiveObservationV1;
use crate::net::managed_socket::ManagedClassifiedReceiveObservationV1;
use crate::net::managed_socket::ManagedReceiveObservationV1;
use crate::net::packet_transaction::packet_admission::AdmittedBufferKindV1::Cadence as AdmittedBufferCadence;
use crate::net::packet_transaction::packet_admission::AdmittedBufferKindV1::SessionControl;
use crate::net::packet_transaction::packet_admission::AdmittedBufferKindV1::UserPayload as AdmittedBufferUserPayload;
use crate::net::packet_transaction::packet_admission::OwnedAdmittedWirePacketV1;
use crate::net::payload::BufferedPayload;
use crate::net::payload::BufferedPayloadReceiveOwnerV1::Cadence as BufferedPayloadReceiveOwnerV1Cadence;
use crate::net::payload::BufferedPayloadReceiveOwnerV1::UserPayload as BufferedPayloadReceiveOwnerV1UserPayload;
#[cfg(test)]
use crate::net::payload::PacketStatsFrontierSourceV1;
use crate::net::payload::PacketStatsFrontierV1;
use crate::net::payload::ReceiveBackedPayloadV1;
#[cfg(test)]
use crate::runtime_support::acknowledge_unavailable_target_input;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
#[cfg(test)]
use crate::stats::StatsReceivedPacketV1;
use crate::stats::StatsRecorder;
#[must_use = "a successful receive must be forwarded or explicitly excluded"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ReceiveStatsFinalityV1<'pool> {
    pub(super) storage: Option<ManuallyDrop<super::ReceiveBufferLeaseV1<'pool>>>,
    pub(super) stats_frontier: ManuallyDrop<Option<PacketStatsFrontierV1>>,
    pub(super) armed: bool,
}

#[must_use = "no-send receive finality must consume storage and stats together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct ReceiveNoSendFinalityV1<'pool, 'stats> {
    owner: Option<ManuallyDrop<ReceiveStatsFinalityV1<'pool>>>,
    stats: &'stats mut StatsRecorder,
}

#[must_use = "cadence receive frontier must remain bound through packet finality"]
#[doc = "pkthere-semantic-classification|lifecycle-finality-owner"]
pub(crate) struct ReceiveCadenceFinalityV1 {
    stats_frontier: ManuallyDrop<Option<PacketStatsFrontierV1>>,
    armed: bool,
}

impl<'pool> ReceiveStatsFinalityV1<'pool> {
    #[cfg(test)]
    pub(super) fn new_received_for_test(
        storage: super::ReceiveBufferLeaseV1<'pool>,
        received: StatsReceivedPacketV1,
    ) -> Self {
        Self {
            storage: Some(ManuallyDrop::new(storage)),
            stats_frontier: ManuallyDrop::new(Some(
                PacketStatsFrontierSourceV1::into_packet_stats_frontier(received),
            )),
            armed: true,
        }
    }

    pub(super) fn bind_no_send<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> ReceiveNoSendFinalityV1<'pool, 'stats> {
        ReceiveNoSendFinalityV1 {
            owner: Some(ManuallyDrop::new(self)),
            stats,
        }
    }

    pub(super) fn bytes(&self, length: usize) -> &[u8] {
        self.storage().bytes(length)
    }

    pub(super) fn into_cadence_finality(mut self) -> ReceiveCadenceFinalityV1 {
        let stats_frontier = self.stats_frontier.take();
        self.armed = false;
        super::return_receive_buffer_v1(self.take_storage());
        ReceiveCadenceFinalityV1 {
            stats_frontier: ManuallyDrop::new(stats_frontier),
            armed: true,
        }
    }

    fn storage(&self) -> &super::ReceiveBufferLeaseV1<'pool> {
        self.storage.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("received packet finality lost physical storage")
        })
    }

    fn take_storage(&mut self) -> super::ReceiveBufferLeaseV1<'pool> {
        ManuallyDrop::into_inner(self.storage.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("received packet finality lost physical storage")
        }))
    }
}

impl<'pool> ReceivedBufferObservationV1<'pool> {
    pub(super) fn bind_control<'flow>(
        self,
        polling: PollingControlObservationV1<'flow>,
    ) -> BoundReceivedBufferObservationV1<'pool, 'flow> {
        BoundReceivedBufferObservationV1 {
            finality: self.finality,
            observation: self.observation.bind_control(polling),
        }
    }

    pub(super) fn without_control<'flow>(self) -> BoundReceivedBufferObservationV1<'pool, 'flow> {
        BoundReceivedBufferObservationV1 {
            finality: self.finality,
            observation: self.observation.without_control(),
        }
    }

    pub(super) fn bind_no_send<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> ReceiveNoSendFinalityV1<'pool, 'stats> {
        self.finality.bind_no_send(stats)
    }
}

impl<'pool, 'flow> BoundReceivedBufferObservationV1<'pool, 'flow> {
    pub(super) fn bytes(&self) -> &[u8] {
        self.finality.bytes(self.observation.packet_length())
    }

    pub(super) const fn received_at(&self) -> std::time::Instant {
        self.observation.received_at()
    }

    pub(super) const fn connected(&self) -> bool {
        self.observation.connected()
    }

    pub(super) const fn topology_epoch(&self) -> u64 {
        self.observation.topology_epoch()
    }

    pub(super) fn source(&self) -> Option<std::net::SocketAddr> {
        self.observation.packet_source()
    }

    pub(super) fn bind_reject_before_classification<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> BoundPreClassificationReceiveRejectionV1<'pool, 'flow, 'stats> {
        BoundPreClassificationReceiveRejectionV1 {
            owner: Some(ManuallyDrop::new(self)),
            stats,
        }
    }

    pub(super) fn classify_owned_admitted(
        self,
        admitted: &OwnedAdmittedWirePacketV1,
        snapshot: &FlowAdmissionSnapshot,
    ) -> ClassifiedReceivedBufferObservationV1<'pool, 'flow> {
        let Self {
            finality,
            observation,
        } = self;
        let classified = {
            let admitted = admitted.borrow(finality.bytes(observation.packet_length()));
            observation.classify_admitted(&admitted, snapshot)
        };
        ClassifiedReceivedBufferObservationV1 {
            finality,
            observation: classified,
        }
    }

    pub(super) fn classify_unadmitted(self) -> ClassifiedReceivedBufferObservationV1<'pool, 'flow> {
        ClassifiedReceivedBufferObservationV1 {
            finality: self.finality,
            observation: self.observation.classify_unadmitted(),
        }
    }
}

impl<'pool, 'flow> ClassifiedReceivedBufferObservationV1<'pool, 'flow> {
    pub(super) const fn classification_failed(&self) -> bool {
        self.observation.classification_failed()
    }

    pub(super) fn bytes(&self) -> &[u8] {
        self.finality.bytes(self.observation.packet_length())
    }

    pub(super) fn bind_rejection<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> BoundClassifiedReceiveRejectionV1<'pool, 'flow, 'stats> {
        BoundClassifiedReceiveRejectionV1 {
            owner: Some(ManuallyDrop::new(self)),
            stats,
        }
    }

    pub(super) fn bind_classification_failure<'stats>(
        self,
        stats: &'stats mut StatsRecorder,
    ) -> BoundClassifiedReceiveRejectionV1<'pool, 'flow, 'stats> {
        self.bind_rejection(stats)
    }

    pub(super) fn transfer_to_admitted_packet(self) -> AdmittedReceiveTransferV1<'pool, 'flow> {
        AdmittedReceiveTransferV1 {
            finality: self.finality,
            control: self.observation.transfer_control_to_admitted_packet(),
        }
    }
}

impl BoundPreClassificationReceiveRejectionV1<'_, '_, '_> {
    pub(super) fn terminalize(mut self) -> std::io::Result<()> {
        let owner = ManuallyDrop::into_inner(self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound receive rejection lost its exact observation")
        }));
        let result = owner.observation.reject_before_classification();
        owner.finality.bind_no_send(self.stats).terminalize();
        result
    }
}

impl BoundClassifiedReceiveRejectionV1<'_, '_, '_> {
    pub(super) fn terminalize(mut self) -> std::io::Result<()> {
        let owner = ManuallyDrop::into_inner(self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "bound classified rejection lost its exact observation",
            )
        }));
        let result = if owner.observation.classification_failed() {
            Err(owner.observation.into_classification_failure())
        } else {
            owner.observation.reject_after_classification()
        };
        owner.finality.bind_no_send(self.stats).terminalize();
        result
    }
}

impl<'pool, 'flow> AdmittedReceiveTransferV1<'pool, 'flow> {
    pub(super) fn into_exact_parts(
        self,
    ) -> (
        ReceiveStatsFinalityV1<'pool>,
        Option<ControlObservationGuardV1<'flow>>,
    ) {
        (self.finality, self.control)
    }
}

impl Drop for BoundPreClassificationReceiveRejectionV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-boundpreclassificationreceiverejection-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            record_receive_no_send_abandonment_v1();
        }
    }
}

impl Drop for BoundClassifiedReceiveRejectionV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-boundclassifiedreceiverejection-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            record_receive_no_send_abandonment_v1();
        }
    }
}

impl ReceiveCadenceFinalityV1 {
    pub(crate) fn from_packet_stats_frontier(frontier: PacketStatsFrontierV1) -> Self {
        Self {
            stats_frontier: ManuallyDrop::new(Some(frontier)),
            armed: true,
        }
    }

    pub(crate) fn bind_exclusion(
        self,
        stats: &mut StatsRecorder,
    ) -> BoundCadenceStatsExclusionV1<'_> {
        BoundCadenceStatsExclusionV1 {
            finality: ManuallyDrop::new(Some(self)),
            stats,
        }
    }

    pub(crate) fn into_packet_stats_frontier(mut self) -> PacketStatsFrontierV1 {
        let frontier = self.stats_frontier.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("cadence packet lost its exact stats frontier")
        });
        self.armed = false;
        frontier
    }

    #[cfg(test)]
    pub(crate) fn is_tracked(&self) -> bool {
        self.stats_frontier
            .as_ref()
            .is_some_and(PacketStatsFrontierV1::is_tracked_for_test)
    }
}

#[must_use = "bound cadence exclusion must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct BoundCadenceStatsExclusionV1<'stats> {
    finality: ManuallyDrop<Option<ReceiveCadenceFinalityV1>>,
    stats: &'stats mut StatsRecorder,
}

impl BoundCadenceStatsExclusionV1<'_> {
    pub(crate) fn terminalize(mut self) {
        let mut finality = self.finality.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("bound cadence exclusion lost its packet frontier")
        });
        if let Some(frontier) = finality.stats_frontier.take() {
            frontier.terminalize(self.stats);
        }
        finality.armed = false;
    }
}

impl Drop for ReceiveCadenceFinalityV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-finality-receivecadencefinality-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_receive_composite_abandonment_v1();
        }
    }
}

impl Drop for BoundCadenceStatsExclusionV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-finality-boundcadencestatsexclusion-drop|drop"]
    fn drop(&mut self) {
        if self.finality.is_some() {
            record_receive_no_send_abandonment_v1();
        }
    }
}

impl Drop for ReceiveStatsFinalityV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-finality-receivestatsfinality-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            record_receive_composite_abandonment_v1();
        }
    }
}

impl<'pool> ReceiveNoSendFinalityV1<'pool, '_> {
    pub(super) fn terminalize(mut self) {
        let mut owner = self.owner.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("receive no-send finality lost its composite owner")
        });
        if let Some(frontier) = owner.stats_frontier.take() {
            frontier.terminalize(self.stats);
        }
        owner.armed = false;
        super::return_receive_buffer_v1(owner.take_storage());
    }
}

impl Drop for ReceiveNoSendFinalityV1<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-worker-support-receive-finality-receivenosendfinality-drop|drop"]
    fn drop(&mut self) {
        if self.owner.is_some() {
            record_receive_no_send_abandonment_v1();
        }
    }
}

impl super::ReceivedAdmittedPacketV1<'_, '_> {
    pub(crate) fn into_buffered_payload(
        self,
        stats: &mut StatsRecorder,
    ) -> std::io::Result<BufferedPayload> {
        let Self {
            admitted,
            admitted_identity,
            receive,
            received_at,
            packet_length: _,
            control_observation,
        } = self;
        if let Some(observation) = control_observation
            && let Err(error) = observation.release_unhandled()
        {
            receive.bind_no_send(stats).terminalize();
            return Err(error);
        }
        match admitted.into_buffer_kind() {
            AdmittedBufferUserPayload {
                dst_proto,
                bytes,
                icmp,
                trace,
            } => {
                let mut receive = receive;
                let storage = receive.take_storage();
                match storage.into_receive_backed(bytes) {
                    Ok(storage) => {
                        let stats_frontier = receive.stats_frontier.take();
                        receive.armed = false;
                        Ok(BufferedPayload::from_receive_owner(
                            BufferedPayloadReceiveOwnerV1UserPayload {
                                dst_proto,
                                bytes: ManuallyDrop::new(ReceiveBackedPayloadV1 {
                                    storage: ManuallyDrop::new(Some(storage)),
                                    stats_frontier: ManuallyDrop::new(stats_frontier),
                                }),
                                icmp,
                                trace,
                                received_at,
                                admitted_identity,
                            },
                        ))
                    }
                    Err((error, storage)) => {
                        receive.storage = Some(ManuallyDrop::new(storage));
                        receive.bind_no_send(stats).terminalize();
                        Err(error)
                    }
                }
            }
            AdmittedBufferCadence { icmp, trace } => Ok(BufferedPayload::from_receive_owner(
                BufferedPayloadReceiveOwnerV1Cadence {
                    icmp,
                    trace,
                    received_at,
                    admitted_identity,
                    finality: ManuallyDrop::new(receive.into_cadence_finality()),
                },
            )),
            SessionControl => {
                receive.bind_no_send(stats).terminalize();
                Err(std::io::Error::from(std::io::ErrorKind::InvalidData))
            }
        }
    }
}

#[cfg(test)]
std::thread_local! {
    static RECEIVE_COMPOSITE_ABANDONMENTS_V1: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

fn record_receive_composite_abandonment_v1() {
    #[cfg(test)]
    RECEIVE_COMPOSITE_ABANDONMENTS_V1.with(|count| count.set(count.get().saturating_add(1)));
    #[cfg(not(test))]
    latch_emergency_failure_code(stats_emergency_failure_code(30));
}

fn record_receive_no_send_abandonment_v1() {
    #[cfg(not(test))]
    latch_emergency_failure_code(stats_emergency_failure_code(31));
    #[cfg(test)]
    acknowledge_unavailable_target_input(true);
}

#[cfg(test)]
pub(super) fn reset_receive_composite_abandonments_v1() {
    RECEIVE_COMPOSITE_ABANDONMENTS_V1.with(|count| count.set(0));
}

#[cfg(test)]
pub(super) fn receive_composite_abandonments_v1() -> u64 {
    RECEIVE_COMPOSITE_ABANDONMENTS_V1.with(std::cell::Cell::get)
}
use std::mem::ManuallyDrop;

#[must_use = "a received buffer observation must classify or terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ReceivedBufferObservationV1<'pool> {
    pub(super) finality: ReceiveStatsFinalityV1<'pool>,
    pub(super) observation: ManagedReceiveObservationV1,
}

#[must_use = "a control-bound receive must classify or terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundReceivedBufferObservationV1<'pool, 'flow> {
    finality: ReceiveStatsFinalityV1<'pool>,
    observation: ManagedBoundReceiveObservationV1<'flow>,
}

#[must_use = "a classified receive must transfer or terminalize"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct ClassifiedReceivedBufferObservationV1<'pool, 'flow> {
    finality: ReceiveStatsFinalityV1<'pool>,
    observation: ManagedClassifiedReceiveObservationV1<'flow>,
}

#[must_use = "bound pre-classification rejection must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundPreClassificationReceiveRejectionV1<'pool, 'flow, 'stats> {
    owner: Option<ManuallyDrop<BoundReceivedBufferObservationV1<'pool, 'flow>>>,
    stats: &'stats mut StatsRecorder,
}

#[must_use = "bound classified rejection must terminalize exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundClassifiedReceiveRejectionV1<'pool, 'flow, 'stats> {
    owner: Option<ManuallyDrop<ClassifiedReceivedBufferObservationV1<'pool, 'flow>>>,
    stats: &'stats mut StatsRecorder,
}

#[must_use = "admitted receive transfer must move storage, stats, and control together"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct AdmittedReceiveTransferV1<'pool, 'flow> {
    finality: ReceiveStatsFinalityV1<'pool>,
    control: Option<ControlObservationGuardV1<'flow>>,
}
