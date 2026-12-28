use super::RuntimeWorkspacePlanV1;
use crate::flow_state::DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1;
use crate::flow_state::session_workspace_dimensions_v1;
use crate::flow_state::{FlowOwnershipIdV1, FlowRuntimeWorkspaceDimensionsV1};
use std::io;

/// A single physical flow's construction, distinct from the freely comparable
/// budget shape. Shared logical workers do not receive extra flow allocations.
#[derive(Debug, Eq, PartialEq)]
#[must_use = "one flow allocation dimension must be consumed by one physical constructor"]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct FlowRuntimeAllocationDimensionV1 {
    dimensions: FlowRuntimeWorkspaceDimensionsV1,
    ownership_id: FlowOwnershipIdV1,
    relay_keyed_capacity: usize,
}

impl FlowRuntimeAllocationDimensionV1 {
    pub(crate) fn into_dimensions(
        self,
    ) -> (
        FlowRuntimeWorkspaceDimensionsV1,
        FlowOwnershipIdV1,
        SessionPoolTxAllocationDimensionV1,
        SessionPoolRxAllocationDimensionV1,
        RelayReplyAllocationDimensionV1,
    ) {
        let (tx, rx) = session_pool_dimensions(self.dimensions.ready_session_target());
        let relay = RelayReplyAllocationDimensionV1 {
            keyed_capacity: self.relay_keyed_capacity,
        };
        (self.dimensions, self.ownership_id, tx, rx, relay)
    }

    #[cfg(test)]
    pub(crate) fn for_test(ready_session_target: usize, reader_lanes: usize) -> Self {
        Self {
            dimensions: FlowRuntimeWorkspaceDimensionsV1::new(ready_session_target, reader_lanes),
            ownership_id: FlowOwnershipIdV1::allocate_for_test(),
            relay_keyed_capacity: DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1,
        }
    }

    #[cfg(all(test, miri))]
    pub(crate) fn for_miri_single_owner() -> Self {
        // Custody tests exercise one session and reader, not pool saturation.
        // Keep the real allocations and state machines with their smallest shape.
        Self {
            dimensions: FlowRuntimeWorkspaceDimensionsV1::new(1, 1),
            ownership_id: FlowOwnershipIdV1::allocate_for_test(),
            relay_keyed_capacity: 1,
        }
    }
}

/// Keyed relay storage is charged once for each physical flow, independently
/// of how many logical workers share that flow.
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct RelayReplyAllocationDimensionV1 {
    keyed_capacity: usize,
}

impl RelayReplyAllocationDimensionV1 {
    pub(crate) fn into_keyed_capacity(self) -> usize {
        self.keyed_capacity
    }

    #[cfg(test)]
    pub(crate) fn for_test(keyed_capacity: usize) -> Self {
        Self { keyed_capacity }
    }
}

/// One directional physical pool's heap construction. These tokens cannot be
/// copied or reconstructed from the public budget shape outside this issuer.
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SessionPoolTxAllocationDimensionV1 {
    capacities: [usize; 4],
    bitmap_words: usize,
}

#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct SessionPoolRxAllocationDimensionV1 {
    capacities: [usize; 4],
}

impl SessionPoolTxAllocationDimensionV1 {
    pub(crate) fn into_dimensions(self) -> ([usize; 4], ControlSendAllocationInventoryV1) {
        (
            self.capacities,
            ControlSendAllocationInventoryV1 {
                remaining: self.capacities[0],
                bitmap_words: self.bitmap_words,
            },
        )
    }

    #[cfg(test)]
    pub(crate) fn for_test(ready_session_target: usize) -> Self {
        session_pool_dimensions(ready_session_target).0
    }
}

/// A bounded partition of the TX pool permit, not an independently sized pool.
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlSendAllocationInventoryV1 {
    remaining: usize,
    bitmap_words: usize,
}

impl Iterator for ControlSendAllocationInventoryV1 {
    type Item = ControlSendAllocationDimensionV1;

    fn next(&mut self) -> Option<Self::Item> {
        self.remaining = self.remaining.checked_sub(1)?;
        Some(ControlSendAllocationDimensionV1 {
            bitmap_words: self.bitmap_words,
        })
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for ControlSendAllocationInventoryV1 {}

#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlSendAllocationDimensionV1 {
    bitmap_words: usize,
}

impl ControlSendAllocationDimensionV1 {
    pub(crate) fn into_bitmaps(self) -> [ControlBitmapAllocationDimensionV1; 2] {
        [
            ControlBitmapAllocationDimensionV1 {
                words: self.bitmap_words,
            },
            ControlBitmapAllocationDimensionV1 {
                words: self.bitmap_words,
            },
        ]
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        Self {
            bitmap_words: session_workspace_dimensions_v1(0).control_bitmap_words_per_send,
        }
    }
}

#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct ControlBitmapAllocationDimensionV1 {
    words: usize,
}

impl ControlBitmapAllocationDimensionV1 {
    pub(crate) fn into_word_count(self) -> usize {
        self.words
    }
}

impl SessionPoolRxAllocationDimensionV1 {
    pub(crate) fn into_capacities(self) -> [usize; 4] {
        self.capacities
    }

    #[cfg(test)]
    pub(crate) fn for_test() -> Self {
        // RX bounds are protocol facts, independent of the TX ready target.
        session_pool_dimensions(0).1
    }
}

fn session_pool_dimensions(
    ready_session_target: usize,
) -> (
    SessionPoolTxAllocationDimensionV1,
    SessionPoolRxAllocationDimensionV1,
) {
    let shape = session_workspace_dimensions_v1(ready_session_target);
    (
        SessionPoolTxAllocationDimensionV1 {
            bitmap_words: shape.control_bitmap_words_per_send,
            capacities: [
                shape.control_send_count,
                shape.tx_ready_count,
                shape.tx_draining_count,
                shape.deferred_peer_control_count,
            ],
        },
        SessionPoolRxAllocationDimensionV1 {
            capacities: [
                shape.rx_ready_count,
                shape.rx_draining_count,
                shape.reset_challenge_count,
                shape.reset_budget_count,
            ],
        },
    )
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_flow_state(
        &mut self,
    ) -> io::Result<FlowRuntimeAllocationDimensionV1> {
        self.validate_internal()?;
        let ordinal = self.flow_count - self.unissued_flow_states;
        let remaining = self
            .unissued_flow_states
            .checked_sub(1)
            .ok_or(io::ErrorKind::AlreadyExists)?;
        let ownership_id = FlowOwnershipIdV1::from_plan_index(ordinal).map_err(io::Error::other)?;
        self.unissued_flow_states = remaining;
        Ok(FlowRuntimeAllocationDimensionV1 {
            dimensions: self.flow_runtime_dimensions,
            ownership_id,
            relay_keyed_capacity: DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1,
        })
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod tests {
    use super::RuntimeWorkspacePlanV1;
    use crate::allocation_test_support::count_allocation_bytes;
    use crate::cli::{WorkerFlowMode, default_icmp_ready_session_target};
    use crate::control_plane::sequence_control_inventory_bytes_v1;
    use crate::control_plane::workspace_bytes_v1 as control_workspace_bytes;
    use crate::flow_claim::workspace_dimensions_v1 as claim_dimensions;
    use crate::flow_state::DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1;
    use crate::flow_state::MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1;
    use crate::flow_state::relay_reply_workspace_bytes_v1;
    use crate::flow_state::session_workspace_dimensions_v1;
    use crate::flow_state::{FlowOwnershipIdV1, FlowRuntimeStateV1};
    use crate::net::params::MAX_RECEIVE_CAPTURE;
    use std::sync::Arc;
    use std::time::Duration;

    fn plan(workers: usize, mode: WorkerFlowMode, ready_target: usize) -> RuntimeWorkspacePlanV1 {
        RuntimeWorkspacePlanV1::resolve_dimensions(
            workers,
            mode,
            MAX_RECEIVE_CAPTURE * workers * 2,
            false,
            ready_target,
            0,
        )
        .unwrap()
    }

    #[test]
    fn flow_dimensions_are_unique_per_physical_flow_not_logical_worker() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            let mut workspace = plan(3, mode, default_icmp_ready_session_target());
            for ordinal in 0..workspace.flow_count {
                let (shape, owner, tx, rx, relay) =
                    workspace.issue_flow_state().unwrap().into_dimensions();
                assert_eq!(shape, workspace.flow_runtime_dimensions);
                assert_eq!(owner, FlowOwnershipIdV1::from_plan_index(ordinal).unwrap());
                let relay_capacity = relay.into_keyed_capacity();
                assert_eq!(relay_capacity, DEFAULT_RELAY_REPLY_KEYED_CAPACITY_V1);
                assert_eq!(
                    workspace.bytes.relay_reply_storage,
                    workspace.flow_count * relay_reply_workspace_bytes_v1(relay_capacity),
                );
                let expected = session_workspace_dimensions_v1(shape.ready_session_target());
                let (tx_capacities, mut controls) = tx.into_dimensions();
                assert_eq!(
                    tx_capacities,
                    [
                        expected.control_send_count,
                        expected.tx_ready_count,
                        expected.tx_draining_count,
                        expected.deferred_peer_control_count,
                    ]
                );
                for remaining in (1..=expected.control_send_count).rev() {
                    assert_eq!(controls.len(), remaining);
                    let [in_flight, sent] = controls.next().unwrap().into_bitmaps();
                    assert_eq!(
                        in_flight.into_word_count(),
                        expected.control_bitmap_words_per_send
                    );
                    assert_eq!(
                        sent.into_word_count(),
                        expected.control_bitmap_words_per_send
                    );
                }
                assert_eq!(controls.len(), 0);
                assert!(controls.next().is_none());
                assert!(controls.next().is_none());
                assert_eq!(
                    rx.into_capacities(),
                    [
                        expected.rx_ready_count,
                        expected.rx_draining_count,
                        expected.reset_challenge_count,
                        expected.reset_budget_count,
                    ]
                );
            }
            assert_eq!(workspace.unissued_flow_states, 0);
            let (result, allocated) = count_allocation_bytes(|| workspace.issue_flow_state());
            assert!(result.is_err());
            // An exhausted dimension uses an inline I/O error, not a heap error.
            assert_eq!(allocated, 0);
            assert_eq!(workspace.unissued_flow_states, 0);
            assert!(workspace.require_unissued_sequence_inventory().is_err());
        }
    }

    #[test]
    fn invalid_flow_inventory_or_budget_cannot_issue_dimensions() {
        let mut workspace = plan(
            1,
            WorkerFlowMode::SingleFlow,
            default_icmp_ready_session_target(),
        );
        workspace.unissued_flow_states += 1;
        assert!(workspace.issue_flow_state().is_err());
        workspace.unissued_flow_states = workspace.flow_count;
        workspace.bytes.checked_total -= 1;
        assert!(workspace.issue_flow_state().is_err());
        assert_eq!(workspace.unissued_flow_states, workspace.flow_count);
    }

    #[test]
    fn actual_physical_flow_heap_bytes_equal_whole_runtime_flow_budget() {
        for mode in [WorkerFlowMode::SharedFlow, WorkerFlowMode::SingleFlow] {
            for workers in [1, 3] {
                for ready_target in 1..=MAX_SESSION_POOL_TARGET_FROM_RETIREMENT_HEADROOM_V1 {
                    let mut workspace = plan(workers, mode, ready_target);
                    let mut allocated = 0;
                    for _ in 0..workspace.flow_count {
                        let dimension = workspace.issue_flow_state().unwrap();
                        let (flow, bytes) = count_allocation_bytes(|| {
                            Arc::new(FlowRuntimeStateV1::with_runtime_workspace_dimensions(
                                dimension,
                                Duration::from_secs(1),
                            ))
                        });
                        allocated += bytes;
                        drop(flow);
                    }
                    let unrelated_control =
                        control_workspace_bytes(workers, workspace.forwarding_threads)
                            + sequence_control_inventory_bytes_v1(
                                workspace.sequence_arena_count,
                                workers,
                            )
                            .unwrap();
                    let unrelated_claim = if mode == WorkerFlowMode::SingleFlow {
                        claim_dimensions().reserved_bytes
                    } else {
                        0
                    };
                    let expected = workspace.bytes.flow_state - unrelated_claim
                        + workspace.bytes.ready_session
                        + workspace.bytes.relay_reply_storage
                        + workspace.bytes.lane_and_control
                        - unrelated_control;
                    assert_eq!(
                        allocated, expected,
                        "{mode:?}, workers={workers}, ready_target={ready_target}"
                    );
                }
            }
        }
    }
}
