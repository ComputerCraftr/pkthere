use super::{
    IcmpPayloadMeta, IcmpSequenceRxArenaOwnerV1, IcmpSequenceRxLifecycleV1,
    IcmpSequenceTxArenaOwnerV1, IcmpSequenceTxLifecycleV1, MAX_SEQUENCE_GENERATION,
    ProductionReceiveReplayCore, RECEIVE_REPLAY_ACTIVE, ReceiveSequenceState,
    TransmitSequenceState, WorkerIcmpSequenceCapabilityV1, replay_core,
};
use crate::authority::AuthorityAtomic;
use crate::authority::clone_shared_owner;
use crate::authority::tags::ProtocolReceive;
use crate::authority::tags::ProtocolTransmit;
use crate::flow_state::ClientFlowTransactionV1;
use crate::flow_state::FlowOwnershipIdV1;
use std::io;
use std::mem::ManuallyDrop;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) struct SequenceResetDirectionV1<'a> {
    tx_arena: &'a IcmpSequenceTxArenaOwnerV1,
    rx_arena: &'a IcmpSequenceRxArenaOwnerV1,
    tx: &'a mut IcmpSequenceTxLifecycleV1,
    rx: &'a mut IcmpSequenceRxLifecycleV1,
}

impl<'a> SequenceResetDirectionV1<'a> {
    pub(crate) const fn new(
        tx_arena: &'a IcmpSequenceTxArenaOwnerV1,
        rx_arena: &'a IcmpSequenceRxArenaOwnerV1,
        tx: &'a mut IcmpSequenceTxLifecycleV1,
        rx: &'a mut IcmpSequenceRxLifecycleV1,
    ) -> Self {
        Self {
            tx_arena,
            rx_arena,
            tx,
            rx,
        }
    }

    fn flow_owner(&self) -> io::Result<FlowOwnershipIdV1> {
        if self.tx_arena.tx.flow_owner != self.rx_arena.rx.flow_owner {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ICMP reset direction mixes transmit and receive flow owners",
            ));
        }
        Ok(self.tx_arena.tx.flow_owner)
    }
}

#[inline]
pub(super) fn worker_capability_from_windows(
    tx: &std::sync::Arc<super::IcmpSequenceTxArenaV1>,
    rx: &std::sync::Arc<super::IcmpSequenceRxArenaV1>,
) -> WorkerIcmpSequenceCapabilityV1 {
    WorkerIcmpSequenceCapabilityV1 {
        tx: ManuallyDrop::new(clone_shared_owner(tx)),
        rx: ManuallyDrop::new(clone_shared_owner(rx)),
    }
}

pub(in crate::net) fn execute_sequence_pair_reset_v1(
    transition: &ClientFlowTransactionV1<'_>,
    client: SequenceResetDirectionV1<'_>,
    initial: Option<&IcmpPayloadMeta>,
    upstream: SequenceResetDirectionV1<'_>,
) -> io::Result<()> {
    let flow_owner = transition.ownership_id();
    if client.flow_owner()? != flow_owner || upstream.flow_owner()? != flow_owner {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ICMP sequence reset authorities do not belong to the reserved flow",
        ));
    }
    if std::sync::Arc::ptr_eq(&client.tx_arena.tx, &upstream.tx_arena.tx)
        || std::sync::Arc::ptr_eq(&client.rx_arena.rx, &upstream.rx_arena.rx)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "client and upstream ICMP sequence authorities must be distinct",
        ));
    }
    let client_response_session = initial
        .map(|meta| {
            meta.session_id().response_session_id().ok_or_else(|| {
                io::Error::other("client response-session identity exhausted during reset")
            })
        })
        .transpose()?;
    reset_locked_sequence_pair(
        transition,
        LockedSequenceDirection {
            transmit_windows: &client.tx_arena.tx.transmit_windows,
            receive_windows: &client.rx_arena.rx.receive_windows,
            transmit_generation: &client.tx_arena.tx.generation,
            receive_generation: &client.rx_arena.rx.generation,
            active_receive_session: &client.rx_arena.rx.active_session,
            transmit: &mut client.tx.state,
            receive: &mut client.rx.state,
        },
        initial,
        LockedSequenceDirection {
            transmit_windows: &upstream.tx_arena.tx.transmit_windows,
            receive_windows: &upstream.rx_arena.rx.receive_windows,
            transmit_generation: &upstream.tx_arena.tx.generation,
            receive_generation: &upstream.rx_arena.rx.generation,
            active_receive_session: &upstream.rx_arena.rx.active_session,
            transmit: &mut upstream.tx.state,
            receive: &mut upstream.rx.state,
        },
    )?;
    if let Some(response_session) = client_response_session {
        client
            .tx
            .prepare_control_send_session(client.tx_arena, response_session)
            .map_err(|_| {
                io::Error::other(
                    "client response-session transmit storage was not installed during reset",
                )
            })?;
    }
    Ok(())
}

pub(super) struct LockedSequenceDirection<'a> {
    pub(super) transmit_windows: &'a [super::TransmitSequenceWindow],
    pub(super) receive_windows: &'a [ProductionReceiveReplayCore],
    pub(super) transmit_generation: &'a AuthorityAtomic<ProtocolTransmit, AtomicU64>,
    pub(super) receive_generation: &'a AuthorityAtomic<ProtocolReceive, AtomicU64>,
    pub(super) active_receive_session: &'a AuthorityAtomic<ProtocolReceive, AtomicU64>,
    pub(super) transmit: &'a mut TransmitSequenceState,
    pub(super) receive: &'a mut ReceiveSequenceState,
}

fn reset_locked_sequence_pair(
    transition: &ClientFlowTransactionV1<'_>,
    client: LockedSequenceDirection<'_>,
    initial: Option<&IcmpPayloadMeta>,
    upstream: LockedSequenceDirection<'_>,
) -> io::Result<()> {
    preflight_sequence_generations([client.transmit.generation, upstream.transmit.generation])?;

    let client_active_receive_session = client.active_receive_session;
    let client_receive_windows = client.receive_windows;
    reset_sequence_windows(transition, client)?;
    seed_receive_window(
        transition,
        client_active_receive_session,
        client_receive_windows,
        initial,
    )?;
    reset_sequence_windows(transition, upstream)?;
    Ok(())
}

pub(super) fn preflight_sequence_generations(generations: [u64; 2]) -> io::Result<()> {
    for generation in generations {
        if generation
            .checked_add(1)
            .filter(|generation| *generation <= MAX_SEQUENCE_GENERATION)
            .is_none()
        {
            return Err(io::Error::other("ICMP sequence generation exhausted"));
        }
    }
    Ok(())
}

pub(super) fn seed_receive_window(
    transition: &ClientFlowTransactionV1<'_>,
    active_receive_session: &AuthorityAtomic<ProtocolReceive, AtomicU64>,
    receive_windows: &[ProductionReceiveReplayCore],
    initial: Option<&IcmpPayloadMeta>,
) -> io::Result<()> {
    let Some(initial) = initial else {
        return Ok(());
    };
    let index = receive_windows
        .iter()
        .position(|window| window.role() == super::RECEIVE_REPLAY_VACANT)
        .ok_or_else(|| io::Error::other("ICMP receive replay storage exhausted during seed"))?;
    let drain = replay_core::ReplayDrainPermitV1::from_flow_transaction(
        transition,
        &receive_windows[index].replay,
    )
    .map_err(|()| io::Error::from(io::ErrorKind::PermissionDenied))?;
    let bound = drain
        .bind_identity(initial.session_id())
        .execute()
        .map_err(|()| io::Error::other("ICMP receive replay seed storage was not vacant"))?;
    receive_windows[index].publish_role(RECEIVE_REPLAY_ACTIVE);
    active_receive_session.store(initial.session_id().get(), Ordering::Release);
    if !matches!(
        receive_windows[index].admit(initial.session_id(), initial.seq()),
        replay_core::ReplayAdmissionV1::Admitted
    ) {
        return Err(io::Error::other(
            "ICMP receive replay seed was not admitted",
        ));
    }
    bound.terminalize();
    Ok(())
}

pub(super) fn reset_sequence_windows(
    transition: &ClientFlowTransactionV1<'_>,
    direction: LockedSequenceDirection<'_>,
) -> io::Result<u64> {
    let LockedSequenceDirection {
        transmit_windows,
        receive_windows,
        transmit_generation,
        receive_generation,
        active_receive_session,
        transmit,
        receive,
    } = direction;
    let generation = transmit
        .generation
        .checked_add(1)
        .filter(|generation| *generation <= MAX_SEQUENCE_GENERATION)
        .ok_or_else(|| io::Error::other("ICMP sequence generation exhausted"))?;
    transmit.generation = generation;
    for session in transmit_windows {
        if session.session_id().is_some() {
            session.retire();
        }
    }
    receive.generation = generation;
    active_receive_session.store(0, Ordering::Release);
    for window in receive_windows {
        if let Some(session_id) = window.session_id() {
            window
                .retire_drained(transition, session_id)
                .map_err(|()| {
                    io::Error::other("ICMP receive replay retirement lost physical ownership")
                })?;
        }
    }
    // Both directional authorities are fully reset before the generation is
    // released to worker caches.
    receive_generation.store(generation, Ordering::Release);
    transmit_generation.store(generation, Ordering::Release);
    Ok(generation)
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod reset_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use crate::flow_state::FlowReaderLane;
    use crate::flow_state::FlowRuntimeStateV1;
    use crate::net::icmp_sequence::{
        IcmpPayloadMeta, IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1,
        IcmpSequenceTxLifecycleV1, SequenceResetDirectionV1, SessionId,
        validate_installed_outbound_session,
    };
    use crate::net::sock_mgr::SequencePairResetPublicationV1;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    const RESET_MODEL_STACK_BYTES: usize = 7 * 1024 * 1024;

    #[test]
    #[doc = "pkthere-evidence|sequence-pair-reset-publication|ICMP-SEQUENCE-DIRECTIONAL-OWNERSHIP-001|production-core|loom|net::flow_state::icmp_sequence::reset::reset_loom::production_sequence_pair_reset_is_all_old_or_all_new_under_flow_admission"]
    fn production_sequence_pair_reset_is_all_old_or_all_new_under_flow_admission() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(RESET_MODEL_STACK_BYTES)
                .spawn(|| {
                    let flow = Arc::new(FlowRuntimeStateV1::new());
                    let client = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
                    let upstream = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
                    let client_observation = client.observation();
                    let upstream_observation = upstream.observation();
                    let reader_flow = Arc::clone(&flow);
                    let reader = thread::Builder::new()
                        .stack_size(RESET_MODEL_STACK_BYTES)
                        .spawn(move || {
                            let Ok(permit) = reader_flow.try_topology_read(FlowReaderLane::new(0))
                            else {
                                return;
                            };
                            let client_generation = client_observation.generation_for_test();
                            thread::yield_now();
                            let upstream_generation = upstream_observation.generation_for_test();
                            assert_eq!(
                                client_generation, upstream_generation,
                                "an admitted reader observed a split directional reset"
                            );
                            drop(permit);
                        })
                        .expect("spawn modeled sequence-reset reader");

                    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
                    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
                    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
                    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
                    let (client_tx_arena, client_rx_arena) = client.directional_owners_for_test();
                    let (upstream_tx_arena, upstream_rx_arena) =
                        upstream.directional_owners_for_test();
                    let request = SessionId::new(81).expect("modeled request session");
                    let response = request
                        .response_session_id()
                        .expect("modeled response session");
                    let initial = IcmpPayloadMeta::new(1, 2, 0, request, None);
                    let transition = flow.reserve_client_flow();
                    SequencePairResetPublicationV1::new(
                        SequenceResetDirectionV1::new(
                            &client_tx_arena,
                            &client_rx_arena,
                            &mut client_tx,
                            &mut client_rx,
                        ),
                        Some(initial),
                        SequenceResetDirectionV1::new(
                            &upstream_tx_arena,
                            &upstream_rx_arena,
                            &mut upstream_tx,
                            &mut upstream_rx,
                        ),
                    )
                    .bind_transition(&transition)
                    .execute()
                    .expect("execute production directional sequence reset");
                    let capability = client.worker_capability();
                    validate_installed_outbound_session(&capability, response)
                        .expect("response-session storage precedes publication visibility");
                    transition
                        .cancel_unpublished()
                        .expect("release modeled flow publication gate");
                    reader.join().expect("join modeled admitted reader");
                })
                .expect("spawn sequence reset model owner")
                .join()
                .expect("sequence reset model owner must complete");
        });
    }

    #[test]
    #[doc = "pkthere-evidence|sequence-pair-reset-rejects-foreign-flow-owner|ICMP-SEQUENCE-DIRECTIONAL-OWNERSHIP-001|production-core|loom|net::flow_state::icmp_sequence::reset::reset_loom::production_sequence_pair_reset_rejects_foreign_flow_owner_without_mutation"]
    fn production_sequence_pair_reset_rejects_foreign_flow_owner_without_mutation() {
        loom::model(|| {
            thread::Builder::new()
                .stack_size(RESET_MODEL_STACK_BYTES)
                .spawn(|| {
                    let flow = FlowRuntimeStateV1::new();
                    let foreign_flow = FlowRuntimeStateV1::new();
                    let client = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow);
                    let upstream = IcmpSequenceArenaOwnerV1::new_bounded_for_model(&foreign_flow);
                    let client_observation = client.observation();
                    let upstream_observation = upstream.observation();
                    let mut client_tx = IcmpSequenceTxLifecycleV1::new();
                    let mut client_rx = IcmpSequenceRxLifecycleV1::new();
                    let mut upstream_tx = IcmpSequenceTxLifecycleV1::new();
                    let mut upstream_rx = IcmpSequenceRxLifecycleV1::new();
                    let (client_tx_arena, client_rx_arena) = client.directional_owners_for_test();
                    let (upstream_tx_arena, upstream_rx_arena) =
                        upstream.directional_owners_for_test();
                    let transition = flow.reserve_client_flow();

                    let result = SequencePairResetPublicationV1::new(
                        SequenceResetDirectionV1::new(
                            &client_tx_arena,
                            &client_rx_arena,
                            &mut client_tx,
                            &mut client_rx,
                        ),
                        None,
                        SequenceResetDirectionV1::new(
                            &upstream_tx_arena,
                            &upstream_rx_arena,
                            &mut upstream_tx,
                            &mut upstream_rx,
                        ),
                    )
                    .bind_transition(&transition)
                    .execute();

                    assert!(result.is_err());
                    assert_eq!(client_observation.generation_for_test(), 1);
                    assert_eq!(upstream_observation.generation_for_test(), 1);
                    transition
                        .cancel_unpublished()
                        .expect("release rejected foreign-flow reset transaction");
                })
                .expect("spawn foreign-flow reset owner")
                .join()
                .expect("foreign-flow reset owner must complete");
        });
    }

    #[test]
    #[should_panic(expected = "weakened directional reset exposed a split generation")]
    #[doc = "pkthere-evidence|sequence-pair-reset-publication-weakened|ICMP-SEQUENCE-DIRECTIONAL-OWNERSHIP-001|negative-control|loom|net::flow_state::icmp_sequence::reset::reset_loom::weakened_directional_reset_without_flow_gate_exposes_split_generations"]
    fn weakened_directional_reset_without_flow_gate_exposes_split_generations() {
        loom::model(|| {
            let client_generation = Arc::new(AtomicU64::new(1));
            let upstream_generation = Arc::new(AtomicU64::new(1));
            let client_writer = Arc::clone(&client_generation);
            let upstream_writer = Arc::clone(&upstream_generation);
            let writer = thread::spawn(move || {
                client_writer.store(2, Ordering::Release);
                thread::yield_now();
                // Weakened fact: no flow publication gate spans both
                // directional generation stores.
                upstream_writer.store(2, Ordering::Release);
            });
            let client_reader = Arc::clone(&client_generation);
            let upstream_reader = Arc::clone(&upstream_generation);
            let reader = thread::spawn(move || {
                let client = client_reader.load(Ordering::Acquire);
                thread::yield_now();
                let upstream = upstream_reader.load(Ordering::Acquire);
                (client, upstream)
            });
            writer.join().expect("weakened reset writer");
            let (client, upstream) = reader.join().expect("weakened reset reader");
            assert_eq!(
                client, upstream,
                "weakened directional reset exposed a split generation"
            );
        });
    }
}
