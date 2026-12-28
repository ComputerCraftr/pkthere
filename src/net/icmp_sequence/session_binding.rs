#[cfg(test)]
use super::{
    ArmedOutboundDataSequenceV1, DEFAULT_RECEIVE_REPLAY_WINDOW_CAPACITY_V1, IcmpReplayWindowPlanV1,
    IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1, IcmpSequenceTxLifecycleV1,
    SequenceAdmissionError, TransmitSequenceWindow, activate_receive_session_for_test,
    admit_inbound_sequence, bind_admitted_reply_sequence, reserve_outbound_reply_seq,
    reset_sequence_state, send_completion,
};
use crate::authority::AtomicProtocolId::TransmitSessionBinding;
use crate::authority::AuthorityAtomic;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::sequence_emergency_failure_code;
use crate::authority::tags::ProtocolTransmit;
#[cfg(test)]
use crate::net::icmp_sequence::session_binding;
const CLOSED_BIT: u64 = 1_u64 << 63;
const READER_BITS: u32 = 16;
const READER_MASK: u64 = (1_u64 << READER_BITS) - 1;
const GENERATION_MASK: u64 = !CLOSED_BIT & !READER_MASK;
const MAX_GENERATION: u64 = GENERATION_MASK >> READER_BITS;

#[path = "session_binding/incarnation.rs"]
mod incarnation;
pub(super) use incarnation::SessionBindingIncarnationV1;

pub(super) type ProductionSessionBindingAtomic =
    AuthorityAtomic<ProtocolTransmit, std::sync::atomic::AtomicU64>;

impl SessionBindingAtomicV1 for ProductionSessionBindingAtomic {
    fn new(value: u64) -> Self {
        Self::new_u64(value, TransmitSessionBinding)
    }

    fn load_acquire(&self) -> u64 {
        self.load(std::sync::atomic::Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.compare_exchange(
            current,
            next,
            std::sync::atomic::Ordering::AcqRel,
            std::sync::atomic::Ordering::Acquire,
        )
    }

    fn store_release(&self, value: u64) {
        self.store(value, std::sync::atomic::Ordering::Release);
    }
}

pub(super) trait SessionBindingAtomicV1: Sized {
    fn new(value: u64) -> Self;
    fn load_acquire(&self) -> u64;
    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64>;
    fn store_release(&self, value: u64);
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum SessionBindingErrorV1 {
    Closed,
    Busy,
    ReaderCapacityExhausted,
    GenerationExhausted,
    InvalidState,
}

/// One CAS-owned generational admission word for a reusable physical session
/// store. A lease prevents rebinding while an exact-session control accesses
/// sequence-indexed completion state.
#[doc = "pkthere-semantic-classification|atomic-authority-owner"]
pub(super) struct SessionBindingCoreV1<Atomic> {
    state: Atomic,
}

#[must_use = "session binding ownership must remain live through sequence access"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SessionBindingLeaseV1<'core, Atomic: SessionBindingAtomicV1> {
    core: &'core SessionBindingCoreV1<Atomic>,
    generation: u64,
    armed: bool,
}

#[must_use = "session rebind ownership must publish or cancel the new binding"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SessionRebindV1<'core, Atomic: SessionBindingAtomicV1> {
    core: &'core SessionBindingCoreV1<Atomic>,
    generation: u64,
    armed: bool,
}

#[must_use = "a bound session access request must acquire exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SessionBindingAcquireRequestV1<'core, Atomic: SessionBindingAtomicV1> {
    pub(in crate::net::flow_state::icmp_sequence) core: &'core SessionBindingCoreV1<Atomic>,
}

#[must_use = "a bound session rebind request must begin exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct SessionBindingRebindRequestV1<'core, Atomic: SessionBindingAtomicV1> {
    pub(in crate::net::flow_state::icmp_sequence) core: &'core SessionBindingCoreV1<Atomic>,
}

impl<Atomic: SessionBindingAtomicV1> SessionBindingCoreV1<Atomic> {
    pub(super) fn new_initially_bound() -> Self {
        Self {
            state: Atomic::new(encode_open(1)),
        }
    }

    pub(super) fn new_unbound() -> Self {
        Self {
            state: Atomic::new(CLOSED_BIT),
        }
    }

    pub(super) fn install_initial(&self) -> Result<(), SessionBindingErrorV1> {
        self.state
            .compare_acqrel(CLOSED_BIT, encode_open(1))
            .map(|_| ())
            .map_err(|_| SessionBindingErrorV1::InvalidState)
    }
}

impl<'core, Atomic: SessionBindingAtomicV1> SessionBindingAcquireRequestV1<'core, Atomic> {
    pub(super) fn acquire(
        self,
    ) -> Result<SessionBindingLeaseV1<'core, Atomic>, SessionBindingErrorV1> {
        loop {
            let observed = self.core.state.load_acquire();
            if observed & CLOSED_BIT != 0 {
                return Err(SessionBindingErrorV1::Closed);
            }
            let readers = observed & READER_MASK;
            if readers == READER_MASK {
                return Err(SessionBindingErrorV1::ReaderCapacityExhausted);
            }
            let generation = decode_generation(observed)?;
            if self
                .core
                .state
                .compare_acqrel(observed, observed + 1)
                .is_ok()
            {
                return Ok(SessionBindingLeaseV1 {
                    core: self.core,
                    generation,
                    armed: true,
                });
            }
        }
    }
}

impl<'core, Atomic: SessionBindingAtomicV1> SessionBindingRebindRequestV1<'core, Atomic> {
    pub(super) fn begin(self) -> Result<SessionRebindV1<'core, Atomic>, SessionBindingErrorV1> {
        loop {
            let observed = self.core.state.load_acquire();
            if observed & CLOSED_BIT != 0 {
                return Err(SessionBindingErrorV1::Closed);
            }
            if observed & READER_MASK != 0 {
                return Err(SessionBindingErrorV1::Busy);
            }
            let generation = decode_generation(observed)?;
            if generation >= MAX_GENERATION {
                return Err(SessionBindingErrorV1::GenerationExhausted);
            }
            if self
                .core
                .state
                .compare_acqrel(observed, observed | CLOSED_BIT)
                .is_ok()
            {
                return Ok(SessionRebindV1 {
                    core: self.core,
                    generation,
                    armed: true,
                });
            }
        }
    }
}

impl<Atomic: SessionBindingAtomicV1> SessionBindingCoreV1<Atomic> {
    #[cfg(test)]
    pub(super) fn acquire(
        &self,
    ) -> Result<SessionBindingLeaseV1<'_, Atomic>, SessionBindingErrorV1> {
        SessionBindingAcquireRequestV1 { core: self }.acquire()
    }

    #[cfg(test)]
    pub(super) fn begin_rebind(
        &self,
    ) -> Result<SessionRebindV1<'_, Atomic>, SessionBindingErrorV1> {
        SessionBindingRebindRequestV1 { core: self }.begin()
    }

    #[cfg(all(test, loom))]
    pub(super) fn generation_for_test(&self) -> Result<u64, SessionBindingErrorV1> {
        decode_generation(self.state.load_acquire())
    }
}

impl<Atomic: SessionBindingAtomicV1> SessionBindingLeaseV1<'_, Atomic> {
    pub(super) fn is_current(&self) -> bool {
        let observed = self.core.state.load_acquire();
        observed & CLOSED_BIT == 0
            && observed & READER_MASK != 0
            && decode_generation(observed) == Ok(self.generation)
            && self.armed
    }

    pub(super) fn terminal_release(mut self) {
        if !self.armed {
            return;
        }
        loop {
            let observed = self.core.state.load_acquire();
            if observed & CLOSED_BIT != 0
                || observed & READER_MASK == 0
                || decode_generation(observed) != Ok(self.generation)
            {
                self.armed = false;
                #[cfg(not(test))]
                latch_emergency_failure_code(sequence_emergency_failure_code(8));
                return;
            }
            if self
                .core
                .state
                .compare_acqrel(observed, observed - 1)
                .is_ok()
            {
                self.armed = false;
                return;
            }
        }
    }
}

impl<Atomic: SessionBindingAtomicV1> Drop for SessionBindingLeaseV1<'_, Atomic> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-session-binding-sessionbindinglease-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(8));
        }
    }
}

impl<Atomic: SessionBindingAtomicV1> SessionRebindV1<'_, Atomic> {
    pub(super) fn commit(mut self) -> Result<(), SessionBindingErrorV1> {
        let next = self
            .generation
            .checked_add(1)
            .filter(|generation| *generation <= MAX_GENERATION)
            .ok_or(SessionBindingErrorV1::GenerationExhausted)?;
        self.core.state.store_release(encode_open(next));
        self.armed = false;
        Ok(())
    }
}

impl<Atomic: SessionBindingAtomicV1> Drop for SessionRebindV1<'_, Atomic> {
    #[doc = "pkthere-allocation-owner|allocation-drop-net-icmp-sequence-session-binding-sessionrebind-drop|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(sequence_emergency_failure_code(9));
        }
    }
}

fn decode_generation(state: u64) -> Result<u64, SessionBindingErrorV1> {
    let generation = (state & GENERATION_MASK) >> READER_BITS;
    (generation <= MAX_GENERATION)
        .then_some(generation)
        .ok_or(SessionBindingErrorV1::InvalidState)
}

const fn encode_open(generation: u64) -> u64 {
    generation << READER_BITS
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod reply_sequence_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use crate::atomic_core::{
        acknowledge_epoch_lane_for_writer, acquire_epoch_lane, close_epoch_gate,
    };
    use crate::flow_state::{FlowOwnershipIdV1, FlowRuntimeStateV1};
    use crate::net::icmp_sequence::admission::{
        AdmittedReplySequenceV1, ReplySequenceBindingStateV1,
    };
    use crate::net::icmp_sequence::reset::{LockedSequenceDirection, reset_sequence_windows};
    use crate::net::icmp_sequence::{
        IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1, IcmpSequenceTxLifecycleV1,
        SequenceAdmissionError, SessionId, activate_receive_session_for_test,
        admit_inbound_sequence, bind_admitted_reply_sequence,
    };
    use crate::net::payload::IcmpPayloadMeta;
    use loom::sync::Arc;
    use loom::sync::atomic::{AtomicU64, Ordering};
    use loom::thread;

    struct ModeledReplyBindingV1 {
        flow_owner: FlowOwnershipIdV1,
        generation: AtomicU64,
        sessions: Box<[AtomicU64]>,
    }

    impl ModeledReplyBindingV1 {
        fn new(generation: u64, session: SessionId) -> Self {
            Self::new_for_owner(FlowOwnershipIdV1::modeled_for_test(1), generation, session)
        }

        fn new_for_owner(
            flow_owner: FlowOwnershipIdV1,
            generation: u64,
            session: SessionId,
        ) -> Self {
            Self {
                flow_owner,
                generation: AtomicU64::new(generation),
                sessions: vec![AtomicU64::new(session.get())].into_boxed_slice(),
            }
        }

        fn rebind(&self, generation: u64, session: SessionId) {
            self.sessions[0].store(0, Ordering::Release);
            self.sessions[0].store(session.get(), Ordering::Release);
            self.generation.store(generation, Ordering::Release);
        }
    }

    impl ReplySequenceBindingStateV1 for ModeledReplyBindingV1 {
        fn flow_owner(&self) -> u64 {
            self.flow_owner.get()
        }

        fn receive_generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }

        fn replay_session(&self, index: usize) -> Option<SessionId> {
            self.sessions
                .get(index)
                .and_then(|session| SessionId::new(session.load(Ordering::Acquire)))
        }

        fn replay_index(&self, session: SessionId) -> Option<usize> {
            self.sessions
                .iter()
                .position(|candidate| candidate.load(Ordering::Acquire) == session.get())
        }
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-reply-reset-rebind|ICMP-REPLY-SEQUENCE-EVIDENCE-001|primitive-only|loom|net::flow_state::icmp_sequence::session_binding::reply_sequence_loom::packet_bound_reply_evidence_cannot_alias_a_rebound_session"]
    fn packet_bound_reply_evidence_cannot_alias_a_rebound_session() {
        loom::model(|| {
            let old_session = SessionId::new(17).expect("old session");
            let new_session = SessionId::new(19).expect("new session");
            let state = Arc::new(ModeledReplyBindingV1::new(1, old_session));
            let admitted =
                AdmittedReplySequenceV1::bind(&*state, old_session, 23).expect("bind old packet");
            let foreign = ModeledReplyBindingV1::new_for_owner(
                FlowOwnershipIdV1::modeled_for_test(2),
                1,
                old_session,
            );
            assert!(matches!(
                admitted.consume(&foreign),
                Err(SequenceAdmissionError::WrongSession)
            ));
            let admitted =
                AdmittedReplySequenceV1::bind(&*state, old_session, 23).expect("rebind old packet");
            state.rebind(2, new_session);
            assert!(matches!(
                admitted.consume(&*state),
                Err(SequenceAdmissionError::WrongSession)
            ));
        });
    }

    #[test]
    #[should_panic(expected = "weakened reply evidence accepted a foreign flow owner")]
    #[doc = "pkthere-evidence|icmp-reply-flow-owner-weakened|ICMP-REPLY-SEQUENCE-EVIDENCE-001|negative-control|loom|net::flow_state::icmp_sequence::session_binding::reply_sequence_loom::weakened_reply_evidence_without_flow_owner_accepts_equal_foreign_state"]
    fn weakened_reply_evidence_without_flow_owner_accepts_equal_foreign_state() {
        #[must_use]
        struct WeakenedReplyEvidenceV1 {
            generation: u64,
            session: SessionId,
            sequence: u16,
        }

        impl WeakenedReplyEvidenceV1 {
            fn consume(self, state: &impl ReplySequenceBindingStateV1) -> Option<(SessionId, u16)> {
                (state.receive_generation() == self.generation
                    && state.replay_session(0) == Some(self.session))
                .then_some((self.session, self.sequence))
            }
        }

        loom::model(|| {
            let session = SessionId::new(23).expect("modeled session");
            let foreign = ModeledReplyBindingV1::new_for_owner(
                FlowOwnershipIdV1::modeled_for_test(2),
                1,
                session,
            );
            let weakened = WeakenedReplyEvidenceV1 {
                generation: 1,
                session,
                sequence: 7,
            };
            assert!(
                weakened.consume(&foreign).is_none(),
                "weakened reply evidence accepted a foreign flow owner"
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-reply-gate-drain|ICMP-REPLY-SEQUENCE-EVIDENCE-001|primitive-only|loom|net::flow_state::icmp_sequence::session_binding::reply_sequence_loom::reply_evidence_is_consumed_before_reset_reuses_physical_storage"]
    fn reply_evidence_is_consumed_before_reset_reuses_physical_storage() {
        loom::model(|| {
            let old_session = SessionId::new(29).expect("old session");
            let new_session = SessionId::new(31).expect("new session");
            let state = Arc::new(ModeledReplyBindingV1::new(1, old_session));
            let gate = Arc::new(AtomicU64::new(0));
            let lane = Arc::new(AtomicU64::new(0));
            let permit = acquire_epoch_lane(Arc::clone(&gate), Arc::clone(&lane))
                .expect("admit reply reader");
            let admitted =
                AdmittedReplySequenceV1::bind(&*state, old_session, 37).expect("bind packet");

            let writer_gate = Arc::clone(&gate);
            let writer_lane = Arc::clone(&lane);
            let writer_state = Arc::clone(&state);
            let writer = thread::spawn(move || {
                let transition =
                    close_epoch_gate(Arc::clone(&writer_gate)).expect("close reply admission");
                while !acknowledge_epoch_lane_for_writer(&*writer_lane, &transition)
                    .expect("inspect reply lane")
                {
                    thread::yield_now();
                }
                let transition = transition.finish().expect("drain reply readers");
                writer_state.rebind(2, new_session);
                transition.reopen().expect("reopen reply admission");
            });

            assert_eq!(
                admitted.consume(&*state).expect("consume admitted packet"),
                (old_session, 37)
            );
            permit.release().expect("release admitted reply reader");
            writer.join().expect("reset writer");
            assert_eq!(state.replay_session(0), Some(new_session));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-reply-actual-core-reset-race|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|loom|net::flow_state::icmp_sequence::session_binding::reply_sequence_loom::production_reply_evidence_is_exact_across_concurrent_actual_core_reset"]
    fn production_reply_evidence_is_exact_across_concurrent_actual_core_reset() {
        loom::model(|| {
            thread::Builder::new()
                .name("actual-reply-core-owner".to_owned())
                .stack_size(4 * 1024 * 1024)
                .spawn(run_actual_reply_core_reset_schedule)
                .expect("spawn actual reply core owner")
                .join()
                .expect("actual reply core owner");
        });
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn run_actual_reply_core_reset_schedule() {
        let old_session = SessionId::new(41).expect("old session");
        let new_session = SessionId::new(43).expect("new session");
        let flow = Arc::new(FlowRuntimeStateV1::new());
        let state = Arc::new(IcmpSequenceArenaOwnerV1::new_bounded_for_model(&flow));
        activate_receive_session_for_test(&state, old_session);
        let capability = state.worker_capability();
        let packet = IcmpPayloadMeta::new(1, 2, 53, old_session, None);
        admit_inbound_sequence(&capability, &packet, None).expect("admit old request");
        let admitted = bind_admitted_reply_sequence(&capability, &packet)
            .expect("bind actual-core reply evidence");
        capability.retire_control_plane();

        let reader_state = Arc::clone(&state);
        let reader = thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let capability = reader_state.worker_capability();
                let observed = admitted.consume_for_reply(&capability);
                capability.retire_control_plane();
                observed
            })
            .expect("spawn actual reply reader");
        let writer_state = Arc::clone(&state);
        let writer_flow = Arc::clone(&flow);
        let writer = thread::Builder::new()
            .stack_size(4 * 1024 * 1024)
            .spawn(move || {
                let mut tx = IcmpSequenceTxLifecycleV1::new();
                let mut rx = IcmpSequenceRxLifecycleV1::new();
                let transition = writer_flow.reserve_client_flow();
                reset_sequence_windows(
                    &transition,
                    LockedSequenceDirection {
                        transmit_generation: &writer_state.tx.generation,
                        receive_generation: &writer_state.rx.generation,
                        active_receive_session: &writer_state.rx.active_session,
                        transmit_windows: &writer_state.tx.transmit_windows,
                        receive_windows: &writer_state.rx.receive_windows,
                        transmit: &mut tx.state,
                        receive: &mut rx.state,
                    },
                )
                .expect("actual-core receive generation reset");
                transition
                    .cancel_unpublished()
                    .expect("release reset receive publication");
                activate_receive_session_for_test(&writer_state, new_session);
            })
            .expect("spawn actual reply reset writer");

        let observed = reader.join().expect("reply reader");
        writer.join().expect("reset writer");
        match observed {
            Ok((session, sequence)) => assert_eq!((session, sequence), (old_session, 53)),
            Err(SequenceAdmissionError::WrongSession) => {}
            Err(error) => panic!("unexpected actual-core reply result: {error:?}"),
        }
        assert_eq!(state.receive_session_id_for_tests(), Some(new_session));
    }
}
#[cfg(test)]
mod reply_sequence_tests {
    use crate::net::icmp_sequence::session_binding::IcmpReplayWindowPlanV1;

    use super::{
        IcmpSequenceArenaOwnerV1, IcmpSequenceRxLifecycleV1, IcmpSequenceTxLifecycleV1,
        SequenceAdmissionError, activate_receive_session_for_test, admit_inbound_sequence,
        bind_admitted_reply_sequence, reserve_outbound_reply_seq, reset_sequence_state,
    };
    use crate::net::framing_shim::SessionId;
    use crate::net::payload::IcmpPayloadMeta;

    #[test]
    #[doc = "pkthere-evidence|icmp-reply-packet-bound-cross-worker|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::flow_state::icmp_sequence::session_binding::reply_sequence_tests::delayed_reply_uses_its_admitted_packet_sequence_across_worker_capabilities"]
    fn delayed_reply_uses_its_admitted_packet_sequence_across_worker_capabilities() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let first_worker = state.worker_capability();
        let second_worker = state.worker_capability();
        let session = SessionId::new(73).expect("reply session");
        activate_receive_session_for_test(&state, session);

        let earlier = IcmpPayloadMeta::new(1, 2, 17, session, None);
        admit_inbound_sequence(&first_worker, &earlier, None).expect("admit earlier packet");
        let earlier = bind_admitted_reply_sequence(&first_worker, &earlier)
            .expect("bind earlier packet evidence");
        let later = IcmpPayloadMeta::new(1, 2, 18, session, None);
        admit_inbound_sequence(&second_worker, &later, None).expect("admit later packet");
        let later = bind_admitted_reply_sequence(&second_worker, &later)
            .expect("bind later packet evidence");

        let delayed_reply = reserve_outbound_reply_seq(&second_worker, earlier)
            .expect("consume earlier evidence on another worker capability");
        assert_eq!(delayed_reply.framing_sequence(), 17);
        delayed_reply.terminal_release();
        let later_reply = reserve_outbound_reply_seq(&first_worker, later)
            .expect("consume later packet evidence");
        assert_eq!(later_reply.framing_sequence(), 18);
        later_reply.terminal_release();
    }

    #[test]
    #[doc = "pkthere-evidence|icmp-reply-stale-generation|ICMP-REPLY-SEQUENCE-EVIDENCE-001|production-core|native|net::flow_state::icmp_sequence::session_binding::reply_sequence_tests::reset_rejects_old_packet_reply_evidence_before_same_sequence_is_reused"]
    fn reset_rejects_old_packet_reply_evidence_before_same_sequence_is_reused() {
        let state = IcmpSequenceArenaOwnerV1::new();
        let capability = state.worker_capability();
        let session = SessionId::new(74).expect("reply session");
        activate_receive_session_for_test(&state, session);
        let old = IcmpPayloadMeta::new(1, 2, 17, session, None);
        admit_inbound_sequence(&capability, &old, None).expect("admit old packet");
        let old = bind_admitted_reply_sequence(&capability, &old).expect("bind old evidence");

        let mut tx = IcmpSequenceTxLifecycleV1::new();
        let mut rx = IcmpSequenceRxLifecycleV1::new();
        reset_sequence_state(&state, &mut tx, &mut rx).expect("advance receive generation");
        activate_receive_session_for_test(&state, session);
        let current = IcmpPayloadMeta::new(1, 2, 17, session, None);
        admit_inbound_sequence(&capability, &current, None).expect("admit reused sequence");
        let current =
            bind_admitted_reply_sequence(&capability, &current).expect("bind current evidence");

        assert!(matches!(
            reserve_outbound_reply_seq(&capability, old),
            Err(SequenceAdmissionError::WrongSession)
        ));
        let current = reserve_outbound_reply_seq(&capability, current)
            .expect("current packet evidence remains valid");
        assert_eq!(current.framing_sequence(), 17);
        current.terminal_release();
    }

    #[test]
    fn replay_window_capacity_is_independent_of_ready_pool_and_sync_rate() {
        let baseline =
            IcmpReplayWindowPlanV1::default_receive_capacity().expect("default replay capacity");
        let larger =
            IcmpReplayWindowPlanV1::for_receive_capacity(8_000).expect("larger replay capacity");
        assert_eq!(
            baseline.required_sequences(),
            super::DEFAULT_RECEIVE_REPLAY_WINDOW_CAPACITY_V1
        );
        assert!(baseline.represented_sequences() >= baseline.required_sequences());
        assert!(larger.required_sequences() > baseline.required_sequences());
        assert!(larger.represented_sequences() <= usize::from(u16::MAX) + 1);
        assert!(super::IcmpReplayWindowPlanV1::for_receive_capacity(0).is_err());
        assert!(
            super::IcmpReplayWindowPlanV1::for_receive_capacity(usize::from(u16::MAX) + 2).is_err()
        );
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod session_binding_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use crate::atomic_core::loom_backend::LoomAtomicU64;
    use crate::atomic_core::{AtomicU64Authority, AtomicU64Value};
    use crate::net::icmp_sequence::session_binding::session_binding::{
        SessionBindingAtomicV1, SessionBindingCoreV1, SessionBindingErrorV1,
    };
    use loom::sync::Arc;
    use loom::sync::mpsc;
    use loom::thread;

    fn check_model(model: impl Fn() + Send + Sync + 'static) {
        loom::model(model);
    }

    fn check_bounded_model(model: impl Fn() + Send + Sync + 'static) {
        let mut builder = loom::model::Builder::new();
        builder.max_threads = 3;
        builder.preemption_bound = Some(2);
        builder.check(model);
    }

    impl SessionBindingAtomicV1 for LoomAtomicU64 {
        fn new(value: u64) -> Self {
            LoomAtomicU64::new(value)
        }

        fn load_acquire(&self) -> u64 {
            AtomicU64Authority::load_acquire(self)
        }

        fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
            AtomicU64Authority::compare_acqrel(self, current, next)
        }

        fn store_release(&self, value: u64) {
            AtomicU64Value::store_release(self, value);
        }
    }

    #[test]
    #[doc = "pkthere-evidence|session-binding-owned-control|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::production_session_binding_prevents_rebind_while_control_owns_old_session"]
    fn production_session_binding_prevents_rebind_while_control_owns_old_session() {
        check_model(|| {
            let binding = Arc::new(SessionBindingCoreV1::<LoomAtomicU64>::new_unbound());
            binding.install_initial().unwrap();
            let lease = binding.acquire().unwrap();
            assert_eq!(
                binding.begin_rebind().err(),
                Some(SessionBindingErrorV1::Busy)
            );
            lease.terminal_release();
            binding.begin_rebind().unwrap().commit().unwrap();
            assert_eq!(binding.generation_for_test(), Ok(2));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|session-binding-cross-session-aba|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::production_session_binding_rejects_delayed_a_control_after_b_publication"]
    fn production_session_binding_rejects_delayed_a_control_after_b_publication() {
        const SESSION_A: u64 = 11;
        const SESSION_B: u64 = 22;
        check_model(|| {
            let binding = Arc::new(SessionBindingCoreV1::<LoomAtomicU64>::new_unbound());
            let identity = Arc::new(LoomAtomicU64::new(SESSION_A));
            let mutated_identity = Arc::new(LoomAtomicU64::new(0));
            binding.install_initial().unwrap();

            let control_binding = Arc::clone(&binding);
            let control_identity = Arc::clone(&identity);
            let control_mutation = Arc::clone(&mutated_identity);
            let control = thread::spawn(move || {
                let Ok(lease) = control_binding.acquire() else {
                    return;
                };
                let observed = AtomicU64Authority::load_acquire(&*control_identity);
                if observed == SESSION_A {
                    AtomicU64Value::store_release(&*control_mutation, observed);
                }
                lease.terminal_release();
            });

            let writer_binding = Arc::clone(&binding);
            let writer_identity = Arc::clone(&identity);
            let writer = thread::spawn(move || {
                if let Ok(rebind) = writer_binding.begin_rebind() {
                    AtomicU64Value::store_release(&*writer_identity, SESSION_B);
                    rebind.commit().unwrap();
                }
            });

            control.join().unwrap();
            writer.join().unwrap();
            assert_ne!(
                AtomicU64Authority::load_acquire(&*mutated_identity),
                SESSION_B,
                "a delayed session-A control must never mutate session-B storage"
            );
        });
    }

    fn check_observation_finality(explicit_terminal: bool) {
        check_model(move || {
            let binding = Arc::new(SessionBindingCoreV1::<LoomAtomicU64>::new_unbound());
            binding.install_initial().unwrap();
            let observer_binding = Arc::clone(&binding);
            let (held_tx, held_rx) = mpsc::channel();
            let (finish_tx, finish_rx) = mpsc::channel();
            let observer = thread::spawn(move || {
                let lease = observer_binding.acquire().unwrap();
                held_tx.send(()).unwrap();
                finish_rx.recv().unwrap();
                if explicit_terminal {
                    lease.terminal_release();
                } else {
                    // Exact old caller behavior: normal observation returned
                    // through an abandonment-only Drop instead of its terminal.
                    drop(lease);
                }
            });
            held_rx.recv().unwrap();
            assert_eq!(
                binding.begin_rebind().err(),
                Some(SessionBindingErrorV1::Busy)
            );
            finish_tx.send(()).unwrap();
            observer.join().unwrap();
            let rebind = binding.begin_rebind();
            assert!(
                rebind.is_ok(),
                "normal observation stranded its binding reader"
            );
            rebind.unwrap().commit().unwrap();
            assert_eq!(binding.generation_for_test(), Ok(2));
        });
    }

    #[test]
    #[doc = "pkthere-evidence|sequence-observation-explicit-terminal-loom|SEND-COMPLETION-NO-OVERWRITE-001|production-core|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::normal_observation_terminal_allows_waiting_generation_reuse"]
    fn normal_observation_terminal_allows_waiting_generation_reuse() {
        check_observation_finality(true);
    }

    #[test]
    #[should_panic(expected = "normal observation stranded its binding reader")]
    #[doc = "pkthere-evidence|sequence-observation-abandonment-weakened|SEND-COMPLETION-NO-OVERWRITE-001|negative-control|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::weakened_normal_observation_drop_strands_generation_reuse"]
    fn weakened_normal_observation_drop_strands_generation_reuse() {
        check_observation_finality(false);
    }

    #[test]
    #[doc = "pkthere-evidence|session-binding-rebind-contenders|SEND-COMPLETION-CORE-001|production-core|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::production_session_binding_has_one_generation_owner_across_contenders"]
    fn production_session_binding_has_one_generation_owner_across_contenders() {
        check_model(|| {
            let binding = Arc::new(SessionBindingCoreV1::<LoomAtomicU64>::new_unbound());
            binding.install_initial().unwrap();
            let first = Arc::clone(&binding);
            let second = Arc::clone(&binding);
            let first_writer = thread::spawn(move || {
                first
                    .begin_rebind()
                    .map(|transaction| transaction.commit().unwrap())
                    .is_ok()
            });
            let second_writer = thread::spawn(move || {
                second
                    .begin_rebind()
                    .map(|transaction| transaction.commit().unwrap())
                    .is_ok()
            });
            let committed = usize::from(first_writer.join().unwrap())
                + usize::from(second_writer.join().unwrap());
            assert!(committed >= 1);
            assert_eq!(binding.generation_for_test(), Ok(1 + committed as u64));
        });
    }

    #[test]
    #[should_panic(expected = "weakened session reuse let an A control mutate B storage")]
    #[doc = "pkthere-evidence|session-binding-weakened-cross-session-aba|LOOM-NEGATIVE-SMOKE-001|negative-control|loom|net::flow_state::icmp_sequence::session_binding::session_binding_loom::weakened_session_reuse_without_binding_aliases_a_delayed_control"]
    fn weakened_session_reuse_without_binding_aliases_a_delayed_control() {
        check_bounded_model(|| {
            const SESSION_A: u64 = 31;
            const SESSION_B: u64 = 41;
            let identity = Arc::new(LoomAtomicU64::new(SESSION_A));
            let mutation = Arc::new(LoomAtomicU64::new(0));
            let (observed_tx, observed_rx) = mpsc::channel();
            let (rebound_tx, rebound_rx) = mpsc::channel();

            let control_identity = Arc::clone(&identity);
            let control_mutation = Arc::clone(&mutation);
            let control = thread::spawn(move || {
                let observed = AtomicU64Authority::load_acquire(&*control_identity);
                observed_tx.send(()).unwrap();
                rebound_rx.recv().unwrap();
                if observed == SESSION_A {
                    let aliased = AtomicU64Authority::load_acquire(&*control_identity);
                    AtomicU64Value::store_release(&*control_mutation, aliased);
                }
            });
            let writer_identity = Arc::clone(&identity);
            let writer = thread::spawn(move || {
                observed_rx.recv().unwrap();
                AtomicU64Value::store_release(&*writer_identity, SESSION_B);
                rebound_tx.send(()).unwrap();
            });
            control.join().unwrap();
            writer.join().unwrap();
            assert_ne!(
                AtomicU64Authority::load_acquire(&*mutation),
                SESSION_B,
                "weakened session reuse let an A control mutate B storage"
            );
        });
    }
}
#[cfg(test)]
#[path = "session_binding_tests.rs"]
mod session_binding_tests;
