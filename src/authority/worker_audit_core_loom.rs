use super::worker_audit_core::{AUDIT_TERMINAL, AuditSlotPayload, AuditSlotPublicationCore};
use crate::atomic_core::AtomicU8Authority;
use loom::sync::Arc;
use loom::sync::atomic::{AtomicU8, Ordering};
use loom::thread;

struct LoomState(AtomicU8);

impl AtomicU8Authority for LoomState {
    fn load_acquire(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }
    fn store_release(&self, value: u8) {
        self.0.store(value, Ordering::Release);
    }
    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::AcqRel, Ordering::Acquire)
    }
    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::Release, Ordering::Acquire)
    }
}

// Both models rely on the state transition alone for cross-thread visibility.
// Zero represents an empty field in this fixed nonzero fixture.
struct RecordPayload {
    identity: AtomicU8,
    record: AtomicU8,
}

impl AuditSlotPayload<u8, u8> for RecordPayload {
    fn install_identity(&self, identity: u8) -> Result<(), &'static str> {
        self.identity
            .compare_exchange(0, identity, Ordering::Relaxed, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|_| "duplicate identity")
    }
    fn clear_identity(&self) {
        self.identity.store(0, Ordering::Relaxed);
    }
    fn identity_matches(&self, identity: u8) -> Result<bool, &'static str> {
        Ok(self.identity.load(Ordering::Relaxed) == identity)
    }
    fn install_record(&self, record: u8) -> Result<(), &'static str> {
        self.record
            .compare_exchange(0, record, Ordering::Relaxed, Ordering::Relaxed)
            .map(|_| ())
            .map_err(|_| "duplicate record")
    }
    fn terminal_record(&self) -> Result<Option<u8>, &'static str> {
        let record = self.record.load(Ordering::Relaxed);
        Ok((record != 0).then_some(record))
    }
}

struct WeakState(AtomicU8);

impl AtomicU8Authority for WeakState {
    fn load_acquire(&self) -> u8 {
        self.0.load(Ordering::Relaxed)
    }
    fn store_release(&self, value: u8) {
        self.0.store(value, Ordering::Relaxed);
    }
    fn compare_acqrel(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
    }
    fn compare_release(&self, current: u8, next: u8) -> Result<u8, u8> {
        self.0
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
    }
}

type Core = AuditSlotPublicationCore<LoomState, RecordPayload, u8, u8>;

#[test]
fn audit_slot_publication_never_exposes_terminal_without_its_record() {
    loom::model(|| {
        let core = Arc::new(Core::new(
            LoomState(AtomicU8::new(0)),
            RecordPayload {
                identity: AtomicU8::new(0),
                record: AtomicU8::new(0),
            },
        ));
        core.register(7).expect("register");
        core.begin(7).expect("begin");
        let publisher = Arc::clone(&core);
        let publish = thread::spawn(move || publisher.seal(9));
        let observer = Arc::clone(&core);
        let observe = thread::spawn(move || {
            (observer.state() == AUDIT_TERMINAL)
                .then(|| observer.terminal_record().expect("record"))
        });
        assert_eq!(publish.join().expect("publisher"), Ok(()));
        if let Some(record) = observe.join().expect("observer") {
            assert_eq!(record, Some(9));
        }
        assert_eq!(core.terminal_record().expect("final record"), Some(9));
    });
}

#[doc = "evidence: audit-slot-terminal-record-weakened"]
#[test]
#[should_panic(expected = "weakened terminal publication exposed no audit record")]
fn weakened_audit_slot_relaxed_terminal_publication_exposes_no_record() {
    loom::model(|| {
        let core = Arc::new(AuditSlotPublicationCore::new(
            WeakState(AtomicU8::new(0)),
            RecordPayload {
                identity: AtomicU8::new(0),
                record: AtomicU8::new(0),
            },
        ));
        core.register(7).expect("register");
        core.begin(7).expect("begin");
        let publisher = Arc::clone(&core);
        let publish = thread::spawn(move || publisher.seal(9));
        // Capture the racing observation before joining the publisher. The
        // assertion belongs to the model root after both coroutines retire:
        // a child panic can otherwise unwind a live Loom Arc after teardown.
        let observe = thread::spawn(move || {
            (core.state() == AUDIT_TERMINAL).then(|| core.terminal_record().expect("record"))
        });
        assert_eq!(publish.join().expect("publisher"), Ok(()));
        if let Some(record) = observe.join().expect("observer") {
            assert_eq!(
                record,
                Some(9),
                "weakened terminal publication exposed no audit record"
            );
        }
    });
}
