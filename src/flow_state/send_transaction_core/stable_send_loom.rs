#![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

use super::{
    BoundStableSendExecutionV1, StableFlowTerminalV1, StableSendOperation, StableSocketTerminalV1,
};

use super::{ClosedStableSendTransactionV1, StableProtocolReservationV1, StableSendV1};
use crate::atomic_core::{
    AtomicU64Authority, AtomicU64Value, EpochLanePermit, PreparedSessionGeneration,
    acknowledge_epoch_lane_for_writer, acquire_epoch_lane, close_epoch_gate,
};
use loom::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use loom::sync::{Arc, mpsc};
use loom::thread;

#[must_use]
struct ModeledAuthority {
    active: Arc<AtomicBool>,
}

struct ModeledReservation {
    active: Arc<AtomicBool>,
    fail: bool,
}

impl StableProtocolReservationV1 for ModeledReservation {
    type Protocol = ModeledAuthority;
    type Error = ();

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        if self.fail {
            return Err(());
        }
        Ok(ModeledAuthority {
            active: self.active,
        })
    }
}

pub(super) struct LoomU64(pub(super) AtomicU64);

impl AtomicU64Authority for LoomU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn compare_acqrel(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }

    fn compare_release(&self, current: u64, next: u64) -> Result<u64, u64> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

impl AtomicU64Value for LoomU64 {
    fn load_acquire(&self) -> u64 {
        self.0.load(Ordering::Acquire)
    }

    fn store_release(&self, value: u64) {
        self.0.store(value, Ordering::Release);
    }
}

struct PreparedGenerationReservation {
    generation: PreparedSessionGeneration,
    published: Arc<LoomU64>,
    active: Arc<AtomicBool>,
}

impl StableProtocolReservationV1 for PreparedGenerationReservation {
    type Protocol = ModeledAuthority;
    type Error = ();

    fn acquire_protocol(self) -> Result<Self::Protocol, Self::Error> {
        if !self.generation.is_current(self.published.as_ref()) {
            return Err(());
        }
        Ok(ModeledAuthority {
            active: self.active,
        })
    }
}

struct LoomFlowAuthority {
    _permit: EpochLanePermit<Arc<LoomU64>, Arc<LoomU64>>,
}

impl StableFlowTerminalV1 for LoomFlowAuthority {
    fn finish(self) {
        self._permit.release().expect("release modeled flow lane");
    }
}

struct LoomStableSend {
    sent: Arc<AtomicBool>,
    identity: Arc<AtomicU64>,
}

impl StableSendOperation for LoomStableSend {}

impl ClosedStableSendTransactionV1<LoomFlowAuthority, ModeledAuthority, ModeledAuthority>
    for LoomStableSend
{
    type Output = ();

    fn execute_bound(
        mut bound: BoundStableSendExecutionV1<
            Self,
            LoomFlowAuthority,
            ModeledAuthority,
            ModeledAuthority,
        >,
    ) -> Self::Output {
        let transaction = bound.transaction.take().expect("modeled transaction");
        let flow = bound.flow.take().expect("modeled flow authority");
        let socket = bound.socket.take().expect("modeled socket authority");
        let protocol = bound.protocol.take().expect("modeled protocol authority");
        assert!(socket.active.load(Ordering::Acquire));
        assert!(protocol.active.load(Ordering::Acquire));
        assert_eq!(transaction.identity.load(Ordering::Acquire), 1);
        transaction.sent.store(true, Ordering::Release);
        StableFlowTerminalV1::finish(flow);
    }
}

impl Drop for ModeledAuthority {
    fn drop(&mut self) {
        self.active.store(false, Ordering::Release);
    }
}

impl StableSocketTerminalV1 for ModeledAuthority {
    fn finish(self) {
        self.active.store(false, Ordering::Release);
    }
}

#[test]
#[doc = "pkthere-evidence|stable-send-reset|STALE-SEND-001|production-core|loom|net::flow_state::send_transaction_core::stable_send_loom::production_stable_send_core_releases_protocol_socket_then_flow"]
fn production_stable_send_core_releases_protocol_socket_then_flow() {
    loom::model(|| {
        let gate = Arc::new(LoomU64(AtomicU64::new(1)));
        let lane = Arc::new(LoomU64(AtomicU64::new(1)));
        let socket_active = Arc::new(AtomicBool::new(true));
        let protocol_active = Arc::new(AtomicBool::new(true));
        let sent = Arc::new(AtomicBool::new(false));
        let reset_identity = Arc::new(AtomicU64::new(1));
        let (admitted_tx, admitted_rx) = mpsc::channel();

        let sender_gate = Arc::clone(&gate);
        let sender_lane = Arc::clone(&lane);
        let sender_socket = Arc::clone(&socket_active);
        let sender_protocol = Arc::clone(&protocol_active);
        let sender_sent = Arc::clone(&sent);
        let sender_identity = Arc::clone(&reset_identity);
        let sender = thread::spawn(move || {
            let permit = acquire_epoch_lane(Arc::clone(&sender_gate), Arc::clone(&sender_lane))
                .expect("acquire stable flow lane");
            admitted_tx.send(()).expect("publish stable admission");
            StableSendV1::new(LoomFlowAuthority { _permit: permit })
                .acquire_socket(ModeledAuthority {
                    active: sender_socket,
                })
                .reserve_protocol(ModeledReservation {
                    active: sender_protocol,
                    fail: false,
                })
                .expect("reserve modeled protocol")
                .perform(LoomStableSend {
                    sent: sender_sent,
                    identity: sender_identity,
                });
        });

        let reset_gate = Arc::clone(&gate);
        let reset_lane = Arc::clone(&lane);
        let reset_value = Arc::clone(&reset_identity);
        let reset = thread::spawn(move || {
            admitted_rx.recv().expect("stable sender admission");
            let transition = close_epoch_gate(Arc::clone(&reset_gate)).expect("close flow gate");
            while !acknowledge_epoch_lane_for_writer(&*reset_lane, &transition)
                .expect("drain stable sender")
            {
                thread::yield_now();
            }
            let transition = transition.finish().expect("finish flow gate closure");
            reset_value.store(2, Ordering::Release);
            transition.reopen().expect("reopen flow gate");
        });

        sender.join().expect("sender");
        reset.join().expect("reset");
        assert!(!socket_active.load(Ordering::Acquire));
        assert!(!protocol_active.load(Ordering::Acquire));
        assert!(sent.load(Ordering::Acquire));
        assert_eq!(reset_identity.load(Ordering::Acquire), 2);
    });
}

#[test]
#[doc = "pkthere-evidence|stable-send-reservation-failure|STALE-SEND-001|production-core|loom|net::flow_state::send_transaction_core::stable_send_loom::production_stable_send_reservation_failure_releases_socket_and_unblocks_writer"]
fn production_stable_send_reservation_failure_releases_socket_and_unblocks_writer() {
    loom::model(|| {
        let gate = Arc::new(LoomU64(AtomicU64::new(1)));
        let lane = Arc::new(LoomU64(AtomicU64::new(1)));
        let socket_active = Arc::new(AtomicBool::new(true));
        let protocol_active = Arc::new(AtomicBool::new(false));
        let (admitted_tx, admitted_rx) = mpsc::channel();

        let sender_gate = Arc::clone(&gate);
        let sender_lane = Arc::clone(&lane);
        let sender_socket = Arc::clone(&socket_active);
        let sender_protocol = Arc::clone(&protocol_active);
        let sender = thread::spawn(move || {
            let permit =
                acquire_epoch_lane(sender_gate, sender_lane).expect("acquire stable flow lane");
            admitted_tx.send(()).expect("publish stable admission");
            let failed = StableSendV1::new(LoomFlowAuthority { _permit: permit })
                .acquire_socket(ModeledAuthority {
                    active: sender_socket,
                })
                .reserve_protocol(ModeledReservation {
                    active: sender_protocol,
                    fail: true,
                });
            assert!(failed.is_err());
        });

        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer = thread::spawn(move || {
            admitted_rx.recv().expect("stable sender admission");
            let transition = close_epoch_gate(Arc::clone(&writer_gate)).expect("close flow gate");
            while !acknowledge_epoch_lane_for_writer(writer_lane.as_ref(), &transition)
                .expect("drain failed stable reservation")
            {
                thread::yield_now();
            }
            transition
                .finish()
                .expect("finish flow closure")
                .retain_closed()
                .expect("retain flow closure");
        });

        sender.join().expect("failed reservation actor");
        writer.join().expect("flow writer");
        assert!(!socket_active.load(Ordering::Acquire));
        assert!(!protocol_active.load(Ordering::Acquire));
    });
}

#[test]
#[doc = "pkthere-evidence|stable-send-prepared-session|STALE-SEND-001|production-core|loom|net::flow_state::send_transaction_core::stable_send_loom::production_prepared_session_reservation_cannot_cross_flow_publication"]
fn production_prepared_session_reservation_cannot_cross_flow_publication() {
    loom::model(|| {
        let gate = Arc::new(LoomU64(AtomicU64::new(1)));
        let lane = Arc::new(LoomU64(AtomicU64::new(1)));
        let generation = Arc::new(LoomU64(AtomicU64::new(7)));
        let socket_active = Arc::new(AtomicBool::new(true));
        let protocol_active = Arc::new(AtomicBool::new(true));
        let sent = Arc::new(AtomicBool::new(false));
        let (admitted_tx, admitted_rx) = mpsc::channel();

        let sender_gate = Arc::clone(&gate);
        let sender_lane = Arc::clone(&lane);
        let sender_generation = Arc::clone(&generation);
        let sender_socket = Arc::clone(&socket_active);
        let sender_protocol = Arc::clone(&protocol_active);
        let sender_sent = Arc::clone(&sent);
        let sender = thread::spawn(move || {
            let permit = acquire_epoch_lane(Arc::clone(&sender_gate), Arc::clone(&sender_lane))
                .expect("acquire stable flow lane");
            let prepared = PreparedSessionGeneration::claim(sender_generation.as_ref(), 7, true)
                .expect("claim exact prepared generation");
            admitted_tx.send(()).expect("publish stable admission");
            StableSendV1::new(LoomFlowAuthority { _permit: permit })
                .acquire_socket(ModeledAuthority {
                    active: sender_socket,
                })
                .reserve_protocol(PreparedGenerationReservation {
                    generation: prepared,
                    published: sender_generation,
                    active: sender_protocol,
                })
                .expect("reserve before publication")
                .perform(LoomStableSend {
                    sent: sender_sent,
                    identity: Arc::new(AtomicU64::new(1)),
                });
        });

        let writer_gate = Arc::clone(&gate);
        let writer_lane = Arc::clone(&lane);
        let writer_generation = Arc::clone(&generation);
        let writer = thread::spawn(move || {
            admitted_rx.recv().expect("stable sender admission");
            let transition = close_epoch_gate(Arc::clone(&writer_gate)).expect("close flow gate");
            while !acknowledge_epoch_lane_for_writer(writer_lane.as_ref(), &transition)
                .expect("drain stable sender")
            {
                thread::yield_now();
            }
            let transition = transition.finish().expect("finish flow gate closure");
            writer_generation.store_release(8);
            transition.reopen().expect("publish changed generation");
        });

        sender.join().expect("sender");
        writer.join().expect("writer");
        assert!(sent.load(Ordering::Acquire));
        assert_eq!(AtomicU64Value::load_acquire(generation.as_ref()), 8);
        assert!(!socket_active.load(Ordering::Acquire));
        assert!(!protocol_active.load(Ordering::Acquire));
    });
}

#[test]
#[should_panic(expected = "weakened prepared send crossed a changed flow generation")]
#[doc = "pkthere-evidence|stable-send-prepared-session-weakened|STALE-SEND-001|negative-control|loom|net::flow_state::send_transaction_core::stable_send_loom::weakened_prepared_send_omits_generation_revalidation"]
fn weakened_prepared_send_omits_generation_revalidation() {
    loom::model(|| {
        let generation = Arc::new(AtomicU64::new(7));
        let sent = Arc::new(AtomicBool::new(false));
        let (prepared_tx, prepared_rx) = mpsc::channel();
        let (published_tx, published_rx) = mpsc::channel();
        let sender_generation = Arc::clone(&generation);
        let sender_sent = Arc::clone(&sent);
        let sender = thread::spawn(move || {
            let prepared = sender_generation.load(Ordering::Acquire);
            prepared_tx.send(()).expect("publish prepared send");
            published_rx
                .recv()
                .expect("observe replacement publication");
            // Weakened fact: use the cached generation without the production
            // PreparedSessionGeneration revalidation performed at reservation.
            assert_eq!(prepared, 7);
            sender_sent.store(true, Ordering::Release);
        });
        let writer_generation = Arc::clone(&generation);
        let writer = thread::spawn(move || {
            prepared_rx.recv().expect("observe prepared send");
            writer_generation.store(8, Ordering::Release);
            published_tx.send(()).expect("publish replacement");
        });
        sender.join().expect("weakened sender");
        writer.join().expect("replacement writer");
        assert!(
            !sent.load(Ordering::Acquire),
            "weakened prepared send crossed a changed flow generation"
        );
    });
}
