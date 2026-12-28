use super::{AuthorityId, AuthorityInstance, OperationId, WaitId};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::AtomicBoolAuthority;
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::LoomAtomicBool;
use crate::authority::audit_enabled::mark_failed;
use crate::authority::audit_enabled::runtime_active_operation_mask;
use crate::authority::audit_enabled::runtime_held_authority_mask;
use crate::authority::audit_enabled::runtime_socket_io_instance;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::mem::ManuallyDrop;
use std::ops::Deref;
use std::sync::atomic::{
    AtomicBool as RawAtomicBool, AtomicU8 as RawAtomicU8, AtomicU32 as RawAtomicU32,
    AtomicU64 as RawAtomicU64, Ordering,
};

pub(super) const MAX_AUDITED_THREADS: usize = 1_024;
const RUNTIME_SNAPSHOT_RETRY_LIMIT: usize = 1_024;
static RUNTIME_WAIT_REGISTRY: RuntimeWaitRegistryV1 = RuntimeWaitRegistryV1::new();

/// Closed-world backend for the audit-only runtime wait graph. The generated
/// atomic catalog owns this wrapper; raw standard atomics do not escape it.
struct RuntimeWaitAuditAtomicV1<Atomic> {
    inner: Atomic,
}

impl RuntimeWaitAuditAtomicV1<RawAtomicBool> {
    const fn new(value: bool) -> Self {
        Self {
            inner: RawAtomicBool::new(value),
        }
    }
}

impl RuntimeWaitAuditAtomicV1<RawAtomicU8> {
    const fn new(value: u8) -> Self {
        Self {
            inner: RawAtomicU8::new(value),
        }
    }
}

impl RuntimeWaitAuditAtomicV1<RawAtomicU32> {
    const fn new(value: u32) -> Self {
        Self {
            inner: RawAtomicU32::new(value),
        }
    }
}

impl RuntimeWaitAuditAtomicV1<RawAtomicU64> {
    const fn new(value: u64) -> Self {
        Self {
            inner: RawAtomicU64::new(value),
        }
    }
}

impl<Atomic> Deref for RuntimeWaitAuditAtomicV1<Atomic> {
    type Target = Atomic;

    fn deref(&self) -> &Self::Target {
        &self.inner
    }
}

impl<Atomic> super::ReviewedSynchronizationOwnerV1 for RuntimeWaitAuditAtomicV1<Atomic> {}

type AtomicBool = RuntimeWaitAuditAtomicV1<RawAtomicBool>;
type AtomicU8 = RuntimeWaitAuditAtomicV1<RawAtomicU8>;
type AtomicU32 = RuntimeWaitAuditAtomicV1<RawAtomicU32>;
type AtomicU64 = RuntimeWaitAuditAtomicV1<RawAtomicU64>;

fn checked_increment(value: u64) -> Option<u64> {
    value.checked_add(1)
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
fn runtime_wait_yield_now() {
    loom::thread::yield_now();
}

#[cfg(not(all(test, loom, not(miri), not(target_env = "musl"))))]
fn runtime_wait_yield_now() {
    std::thread::yield_now();
}

#[cfg(all(test, loom))]
loom::thread_local! {
    static AUDIT_THREAD_REGISTRATION: RefCell<AuditThreadRegistration> =
        RefCell::new(AuditThreadRegistration::new());
}

#[cfg(not(all(test, loom)))]
std::thread_local! {
    static AUDIT_THREAD_REGISTRATION: RefCell<AuditThreadRegistration> =
        RefCell::new(AuditThreadRegistration::new());
}

pub(super) struct MutexAuditState {
    owner: AtomicU64,
}

impl super::ReviewedSynchronizationOwnerV1 for MutexAuditState {}

impl MutexAuditState {
    pub(super) const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub(crate) enum RuntimeWaitKind {
    Mutex = 1,
    Poll = 4,
}

struct RuntimeWaitSlot {
    registered_thread: AtomicU64,
    sequence: AtomicU64,
    active: AtomicBool,
    thread: AtomicU64,
    owner_or_producer: AtomicU64,
    authority: AtomicU8,
    flow: AtomicU64,
    direction: AtomicU8,
    kind: AtomicU8,
    session: AtomicU64,
    wait_kind: AtomicU8,
    wait_id: AtomicU8,
    source_line: AtomicU32,
    held_mask: AtomicU64,
    operation_mask: AtomicU64,
    wait_sequence: AtomicU64,
    notification_sequence: AtomicU64,
    condition_token: AtomicU64,
}

impl super::ReviewedSynchronizationOwnerV1 for RuntimeWaitSlot {}

impl RuntimeWaitSlot {
    const fn new() -> Self {
        Self {
            registered_thread: AtomicU64::new(0),
            sequence: AtomicU64::new(0),
            active: AtomicBool::new(false),
            thread: AtomicU64::new(0),
            owner_or_producer: AtomicU64::new(0),
            authority: AtomicU8::new(0),
            flow: AtomicU64::new(0),
            direction: AtomicU8::new(0),
            kind: AtomicU8::new(0),
            session: AtomicU64::new(0),
            wait_kind: AtomicU8::new(0),
            wait_id: AtomicU8::new(0),
            source_line: AtomicU32::new(0),
            held_mask: AtomicU64::new(0),
            operation_mask: AtomicU64::new(0),
            wait_sequence: AtomicU64::new(0),
            notification_sequence: AtomicU64::new(0),
            condition_token: AtomicU64::new(0),
        }
    }
}

struct RuntimeWaitRegistryV1 {
    next_audit_thread_token: AtomicU64,
    next_runtime_wait_sequence: AtomicU64,
    graph_generation: AtomicU64,
    graph_mutations: AtomicU32,
    registration_failure: AtomicBool,
    slots: [RuntimeWaitSlot; MAX_AUDITED_THREADS],
}

impl super::ReviewedSynchronizationOwnerV1 for RuntimeWaitRegistryV1 {}

impl RuntimeWaitRegistryV1 {
    const fn new() -> Self {
        Self {
            next_audit_thread_token: AtomicU64::new(1),
            next_runtime_wait_sequence: AtomicU64::new(1),
            graph_generation: AtomicU64::new(0),
            graph_mutations: AtomicU32::new(0),
            registration_failure: AtomicBool::new(false),
            slots: [const { RuntimeWaitSlot::new() }; MAX_AUDITED_THREADS],
        }
    }
}

#[must_use]
struct AuditThreadRegistration {
    token: u64,
    slot: Option<usize>,
    active: bool,
}

impl AuditThreadRegistration {
    fn new() -> Self {
        let token = RUNTIME_WAIT_REGISTRY
            .next_audit_thread_token
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .ok()
            .filter(|token| *token != 0);
        let slot = token.and_then(|token| {
            RUNTIME_WAIT_REGISTRY.slots.iter().position(|candidate| {
                candidate
                    .registered_thread
                    .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            })
        });
        if token.is_none() || slot.is_none() {
            RUNTIME_WAIT_REGISTRY
                .registration_failure
                .store(true, Ordering::Release);
        }
        Self {
            token: token.unwrap_or(0),
            slot,
            active: slot.is_some(),
        }
    }

    fn terminal_release(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let Some(index) = self.slot else {
            return;
        };
        let slot = &RUNTIME_WAIT_REGISTRY.slots[index];
        if slot.active.swap(false, Ordering::AcqRel) {
            RUNTIME_WAIT_REGISTRY
                .registration_failure
                .store(true, Ordering::Release);
        }
        if slot
            .registered_thread
            .compare_exchange(self.token, 0, Ordering::Release, Ordering::Acquire)
            .is_err()
        {
            RUNTIME_WAIT_REGISTRY
                .registration_failure
                .store(true, Ordering::Release);
        }
    }
}

impl Drop for AuditThreadRegistration {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-runtime-wait-auditthreadregistration-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            // TLS abandonment retains the registered slot so a successor can
            // never mistake an unfinished thread for a cleanly retired one.
            mark_failed();
        }
    }
}

#[must_use]
struct RuntimeGraphMutation {
    active: bool,
}

impl RuntimeGraphMutation {
    fn begin() -> Self {
        let active = RUNTIME_WAIT_REGISTRY
            .graph_mutations
            .try_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_ok();
        if !active {
            mark_failed();
        }
        Self { active }
    }

    fn terminal_finish(mut self) {
        if !self.active {
            return;
        }
        if RUNTIME_WAIT_REGISTRY
            .graph_generation
            .try_update(Ordering::Release, Ordering::Acquire, |value| {
                value.checked_add(1)
            })
            .is_err()
        {
            mark_failed();
        }
        if RUNTIME_WAIT_REGISTRY
            .graph_mutations
            .try_update(Ordering::Release, Ordering::Acquire, |value| {
                value.checked_sub(1)
            })
            .is_err()
        {
            mark_failed();
        }
        self.active = false;
    }
}

impl Drop for RuntimeGraphMutation {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-runtime-wait-runtimegraphmutation-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            // An unfinished graph mutation is retained. Repairing the graph
            // from Drop could publish a coherent generation for partial data.
            mark_failed();
        }
    }
}

fn audit_thread_token() -> Option<u64> {
    AUDIT_THREAD_REGISTRATION.with(|registration| {
        let registration = registration.borrow();
        registration.slot.map(|_| registration.token)
    })
}

fn current_wait_slot() -> Option<&'static RuntimeWaitSlot> {
    AUDIT_THREAD_REGISTRATION.with(|registration| {
        let registration = registration.borrow();
        registration
            .slot
            .and_then(|index| RUNTIME_WAIT_REGISTRY.slots.get(index))
    })
}

pub(super) fn initialize_current_thread() -> bool {
    let registered = current_wait_slot().is_some();
    if RUNTIME_WAIT_REGISTRY
        .registration_failure
        .load(Ordering::Acquire)
    {
        mark_failed();
    }
    registered
}

pub(super) fn finalize_current_thread() {
    AUDIT_THREAD_REGISTRATION.with(|registration| registration.borrow_mut().terminal_release());
}

fn held_authority_mask() -> u64 {
    runtime_held_authority_mask()
}

fn active_operation_mask() -> u64 {
    runtime_active_operation_mask()
}

#[must_use]
struct WaitSlotMutation {
    slot: &'static RuntimeWaitSlot,
    graph: Option<ManuallyDrop<RuntimeGraphMutation>>,
    active: bool,
}

impl WaitSlotMutation {
    fn begin() -> Option<Self> {
        let slot = current_wait_slot().or_else(|| {
            mark_failed();
            None
        })?;
        let graph = RuntimeGraphMutation::begin();
        slot.sequence
            .try_update(Ordering::AcqRel, Ordering::Acquire, checked_increment)
            .map_err(|_| mark_failed())
            .ok()?;
        Some(Self {
            slot,
            graph: Some(ManuallyDrop::new(graph)),
            active: true,
        })
    }

    fn terminal_finish(mut self) {
        if self
            .slot
            .sequence
            .try_update(Ordering::Release, Ordering::Acquire, checked_increment)
            .is_err()
        {
            mark_failed();
        }
        self.active = false;
        if let Some(graph) = self.graph.take() {
            ManuallyDrop::into_inner(graph).terminal_finish();
        }
    }
}

impl Drop for WaitSlotMutation {
    #[doc = "pkthere-allocation-owner|allocation-drop-authority-runtime-wait-waitslotmutation-drop|drop"]
    fn drop(&mut self) {
        if self.active {
            mark_failed();
        }
    }
}

fn begin_runtime_wait(
    wait_kind: RuntimeWaitKind,
    instance: AuthorityInstance,
    owner_or_producer: u64,
    wait_id: Option<WaitId>,
    notification_sequence: u64,
    condition_token: u64,
    source_line: u32,
) {
    let wait_sequence = match RUNTIME_WAIT_REGISTRY.next_runtime_wait_sequence.try_update(
        Ordering::AcqRel,
        Ordering::Acquire,
        |value| value.checked_add(1),
    ) {
        Ok(sequence) => sequence,
        Err(_) => {
            mark_failed();
            return;
        }
    };
    let Some(mutation) = WaitSlotMutation::begin() else {
        return;
    };
    let slot = mutation.slot;
    if slot.active.load(Ordering::Acquire) {
        mark_failed();
        mutation.terminal_finish();
        return;
    }
    slot.thread
        .store(audit_thread_token().unwrap_or(0), Ordering::Relaxed);
    slot.owner_or_producer
        .store(owner_or_producer, Ordering::Relaxed);
    slot.authority.store(instance.id as u8, Ordering::Relaxed);
    slot.flow.store(instance.flow, Ordering::Relaxed);
    slot.direction.store(instance.direction, Ordering::Relaxed);
    slot.kind.store(instance.kind, Ordering::Relaxed);
    slot.session.store(instance.session, Ordering::Relaxed);
    slot.wait_kind.store(wait_kind as u8, Ordering::Relaxed);
    slot.wait_id
        .store(wait_id.map_or(u8::MAX, |id| id as u8), Ordering::Relaxed);
    slot.source_line.store(source_line, Ordering::Relaxed);
    slot.held_mask
        .store(held_authority_mask(), Ordering::Relaxed);
    slot.operation_mask
        .store(active_operation_mask(), Ordering::Relaxed);
    slot.wait_sequence.store(wait_sequence, Ordering::Relaxed);
    slot.notification_sequence
        .store(notification_sequence, Ordering::Relaxed);
    slot.condition_token
        .store(condition_token, Ordering::Relaxed);
    slot.active.store(true, Ordering::Release);
    mutation.terminal_finish();
}

fn finish_runtime_wait() {
    let Some(mutation) = WaitSlotMutation::begin() else {
        return;
    };
    mutation.slot.active.store(false, Ordering::Release);
    mutation.slot.owner_or_producer.store(0, Ordering::Relaxed);
    mutation.terminal_finish();
}

fn slot_matches_instance(slot: &RuntimeWaitSlot, instance: AuthorityInstance) -> bool {
    slot.authority.load(Ordering::Relaxed) == instance.id as u8
        && slot.flow.load(Ordering::Relaxed) == instance.flow
        && slot.direction.load(Ordering::Relaxed) == instance.direction
        && slot.kind.load(Ordering::Relaxed) == instance.kind
        && slot.session.load(Ordering::Relaxed) == instance.session
}

fn publish_runtime_owner(instance: AuthorityInstance, owner: u64) {
    let graph_mutation = RuntimeGraphMutation::begin();
    for slot in &RUNTIME_WAIT_REGISTRY.slots {
        if slot.active.load(Ordering::Acquire)
            && slot.wait_kind.load(Ordering::Relaxed) == RuntimeWaitKind::Mutex as u8
            && slot_matches_instance(slot, instance)
        {
            slot.owner_or_producer.store(owner, Ordering::Release);
        }
    }
    graph_mutation.terminal_finish();
}

pub(super) fn begin_mutex_wait(
    state: &MutexAuditState,
    instance: AuthorityInstance,
    source_line: u32,
) {
    begin_runtime_wait(
        RuntimeWaitKind::Mutex,
        instance,
        state.owner.load(Ordering::Acquire),
        None,
        0,
        0,
        source_line,
    );
}

pub(super) fn finish_mutex_wait() {
    finish_runtime_wait();
}

pub(super) fn mark_mutex_acquired(state: &MutexAuditState, instance: AuthorityInstance) {
    let Some(owner) = audit_thread_token() else {
        mark_failed();
        return;
    };
    if state
        .owner
        .compare_exchange(0, owner, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        mark_failed();
        return;
    }
    publish_runtime_owner(instance, owner);
}

pub(super) fn mark_mutex_released(state: &MutexAuditState, instance: AuthorityInstance) {
    let Some(owner) = audit_thread_token() else {
        mark_failed();
        return;
    };
    if state
        .owner
        .compare_exchange(owner, 0, Ordering::Release, Ordering::Acquire)
        .is_err()
    {
        mark_failed();
        return;
    }
    publish_runtime_owner(instance, 0);
}

pub(super) fn begin_poll_wait(operation: OperationId, source_line: u32) {
    let instance = match operation {
        OperationId::AllowedIngressWait => runtime_socket_io_instance().unwrap_or_else(|| {
            mark_failed();
            AuthorityInstance::singleton(AuthorityId::SocketIo)
        }),
        OperationId::AllowedReadinessWait | OperationId::AllowedShutdownWait => {
            AuthorityInstance::singleton(AuthorityId::WaitCoordination)
        }
        _ => {
            mark_failed();
            AuthorityInstance::singleton(AuthorityId::WaitCoordination)
        }
    };
    begin_runtime_wait(RuntimeWaitKind::Poll, instance, 0, None, 0, 0, source_line);
}

pub(super) fn finish_poll_wait() {
    finish_runtime_wait();
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RuntimeWaitSnapshot {
    pub(crate) thread: u64,
    pub(crate) owner_or_producer: u64,
    pub(crate) resource: AuthorityInstance,
    pub(crate) wait_kind: RuntimeWaitKind,
    pub(crate) wait: Option<WaitId>,
    pub(crate) source_line: u32,
    pub(crate) held_mask: u64,
    pub(crate) operation_mask: u64,
    pub(crate) wait_sequence: u64,
    pub(crate) notification_sequence: u64,
}

pub(crate) fn runtime_wait_snapshots() -> Vec<RuntimeWaitSnapshot> {
    if RUNTIME_WAIT_REGISTRY
        .registration_failure
        .load(Ordering::Acquire)
    {
        mark_failed();
    }
    for _attempt in 0..RUNTIME_SNAPSHOT_RETRY_LIMIT {
        if RUNTIME_WAIT_REGISTRY
            .graph_mutations
            .load(Ordering::Acquire)
            != 0
        {
            runtime_wait_yield_now();
            continue;
        }
        let generation = RUNTIME_WAIT_REGISTRY
            .graph_generation
            .load(Ordering::Acquire);
        let snapshots = collect_runtime_wait_snapshots();
        if RUNTIME_WAIT_REGISTRY
            .graph_generation
            .load(Ordering::Acquire)
            == generation
            && RUNTIME_WAIT_REGISTRY
                .graph_mutations
                .load(Ordering::Acquire)
                == 0
        {
            return snapshots;
        }
    }
    mark_failed();
    Vec::new()
}

fn collect_runtime_wait_snapshots() -> Vec<RuntimeWaitSnapshot> {
    let mut snapshots = Vec::new();
    for slot in &RUNTIME_WAIT_REGISTRY.slots {
        loop {
            let first = slot.sequence.load(Ordering::Acquire);
            if first & 1 != 0 {
                std::hint::spin_loop();
                continue;
            }
            if !slot.active.load(Ordering::Acquire) {
                break;
            }
            let authority_index = usize::from(slot.authority.load(Ordering::Relaxed));
            let Some(authority) = AuthorityId::from_index(authority_index) else {
                mark_failed();
                break;
            };
            let wait_kind = match slot.wait_kind.load(Ordering::Relaxed) {
                value if value == RuntimeWaitKind::Mutex as u8 => RuntimeWaitKind::Mutex,
                value if value == RuntimeWaitKind::Poll as u8 => RuntimeWaitKind::Poll,
                _ => {
                    mark_failed();
                    break;
                }
            };
            let wait_index = slot.wait_id.load(Ordering::Relaxed);
            let wait = (wait_index != u8::MAX)
                .then(|| WaitId::from_index(usize::from(wait_index)))
                .flatten();
            let notification_sequence = slot.notification_sequence.load(Ordering::Acquire);
            let owner_or_producer = slot.owner_or_producer.load(Ordering::Relaxed);
            let snapshot = RuntimeWaitSnapshot {
                thread: slot.thread.load(Ordering::Relaxed),
                owner_or_producer,
                resource: AuthorityInstance {
                    id: authority,
                    flow: slot.flow.load(Ordering::Relaxed),
                    direction: slot.direction.load(Ordering::Relaxed),
                    kind: slot.kind.load(Ordering::Relaxed),
                    session: slot.session.load(Ordering::Relaxed),
                },
                wait_kind,
                wait,
                source_line: slot.source_line.load(Ordering::Relaxed),
                held_mask: slot.held_mask.load(Ordering::Relaxed),
                operation_mask: slot.operation_mask.load(Ordering::Relaxed),
                wait_sequence: slot.wait_sequence.load(Ordering::Relaxed),
                notification_sequence,
            };
            let second = slot.sequence.load(Ordering::Acquire);
            if first == second && second & 1 == 0 {
                snapshots.push(snapshot);
                break;
            }
        }
    }
    snapshots
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) enum RuntimeWaitNode {
    Thread(u64),
    Resource {
        instance: AuthorityInstance,
        kind: RuntimeWaitKind,
        wait: Option<WaitId>,
    },
}

pub(crate) fn runtime_wait_cycles() -> Vec<Vec<RuntimeWaitNode>> {
    let mut edges = BTreeMap::new();
    for wait in runtime_wait_snapshots() {
        let thread = RuntimeWaitNode::Thread(wait.thread);
        let resource = RuntimeWaitNode::Resource {
            instance: wait.resource,
            kind: wait.wait_kind,
            wait: wait.wait,
        };
        edges.insert(thread, resource);
        if wait.owner_or_producer != 0 {
            edges.insert(resource, RuntimeWaitNode::Thread(wait.owner_or_producer));
        }
    }
    let mut cycles = BTreeSet::<Vec<RuntimeWaitNode>>::new();
    for start in edges.keys().copied() {
        let mut path = Vec::new();
        let mut positions = BTreeMap::new();
        let mut current = start;
        while let Some(next) = edges.get(&current).copied() {
            if let Some(index) = positions.get(&current).copied() {
                let mut cycle = path[index..].to_vec();
                if let Some((minimum_index, _)) = cycle.iter().enumerate().min_by_key(|(_, id)| *id)
                {
                    cycle.rotate_left(minimum_index);
                    cycles.insert(cycle);
                }
                break;
            }
            positions.insert(current, path.len());
            path.push(current);
            current = next;
        }
    }
    cycles.into_iter().collect()
}

#[cfg(all(test, not(loom)))]
mod allocation_tests;

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|runtime-wait-modeled-registration|WAIT-PROTOCOL-CORE-001|primitive-only|loom|authority::runtime_wait::modeled_runtime_wait_registration_is_distinct_for_each_loom_actor"]
fn modeled_runtime_wait_registration_is_distinct_for_each_loom_actor() {
    loom::model(|| {
        let register = || {
            assert!(initialize_current_thread());
            let token = audit_thread_token().expect("modeled audit-thread registration");
            finalize_current_thread();
            token
        };
        let first = loom::thread::spawn(register);
        let second = loom::thread::spawn(register);
        let first = first.join().expect("first modeled wait-registration actor");
        let second = second
            .join()
            .expect("second modeled wait-registration actor");
        assert_ne!(first, second, "modeled actors must not share audit TLS");
    });
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[test]
#[doc = "pkthere-evidence|runtime-wait-mutation-publication|WAIT-PROTOCOL-CORE-001|production-core|loom|authority::runtime_wait::production_wait_slot_mutation_blocks_stable_snapshot_until_exact_terminal"]
fn production_wait_slot_mutation_blocks_stable_snapshot_until_exact_terminal() {
    loom::model(|| {
        let mutation_started = loom::sync::Arc::new(LoomAtomicBool::new(false));
        let reader_started = loom::sync::Arc::new(LoomAtomicBool::new(false));
        let reader_finished = loom::sync::Arc::new(LoomAtomicBool::new(false));

        let writer_mutation_started = loom::sync::Arc::clone(&mutation_started);
        let writer_reader_started = loom::sync::Arc::clone(&reader_started);
        let writer_reader_finished = loom::sync::Arc::clone(&reader_finished);
        let writer = loom::thread::spawn(move || {
            assert!(initialize_current_thread());
            let slot = current_wait_slot().expect("registered runtime wait slot");
            let mutation = WaitSlotMutation::begin().expect("begin exact wait-slot mutation");
            assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 1);
            assert_eq!(
                RUNTIME_WAIT_REGISTRY
                    .graph_mutations
                    .load(Ordering::Acquire),
                1
            );
            writer_mutation_started.store_release(true);
            while !writer_reader_started.load_acquire() {
                loom::thread::yield_now();
            }
            assert!(
                !writer_reader_finished.load_acquire(),
                "snapshot completed while exact graph mutation was live"
            );
            mutation.terminal_finish();
            assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 0);
            finalize_current_thread();
        });

        let reader_mutation_started = loom::sync::Arc::clone(&mutation_started);
        let reader_started_owner = loom::sync::Arc::clone(&reader_started);
        let reader_finished_owner = loom::sync::Arc::clone(&reader_finished);
        let reader = loom::thread::spawn(move || {
            while !reader_mutation_started.load_acquire() {
                loom::thread::yield_now();
            }
            reader_started_owner.store_release(true);
            assert!(runtime_wait_snapshots().is_empty());
            reader_finished_owner.store_release(true);
        });

        writer.join().expect("exact wait-slot mutation writer");
        reader.join().expect("exact wait-slot mutation reader");
        assert!(reader_finished.load_acquire());
    });
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[test]
#[should_panic(expected = "weakened wait-slot publication exposed incomplete owner evidence")]
#[doc = "pkthere-evidence|runtime-wait-mutation-split-publication-weakened|WAIT-PROTOCOL-CORE-001|negative-control|loom|authority::runtime_wait::weakened_wait_slot_releases_graph_before_completing_exact_evidence"]
fn weakened_wait_slot_releases_graph_before_completing_exact_evidence() {
    let exposed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let observed = std::sync::Arc::clone(&exposed);
    loom::model(move || {
        let observed = std::sync::Arc::clone(&observed);
        let published = loom::sync::Arc::new(LoomAtomicBool::new(false));
        let reader_started = loom::sync::Arc::new(LoomAtomicBool::new(false));

        let writer_published = loom::sync::Arc::clone(&published);
        let writer_reader_started = loom::sync::Arc::clone(&reader_started);
        let writer = loom::thread::spawn(move || {
            assert!(initialize_current_thread());
            let mut mutation = WaitSlotMutation::begin().expect("begin weakened mutation");
            let slot = mutation.slot;
            slot.thread
                .store(audit_thread_token().unwrap_or(0), Ordering::Relaxed);
            slot.authority
                .store(AuthorityId::Diagnostic as u8, Ordering::Relaxed);
            slot.wait_kind
                .store(RuntimeWaitKind::Mutex as u8, Ordering::Relaxed);
            slot.active.store(true, Ordering::Release);

            // Exact weakened behavior: make the sequence and graph look
            // stable before the packet-bound owner evidence is published.
            slot.sequence
                .try_update(Ordering::Release, Ordering::Acquire, checked_increment)
                .expect("weakened even sequence publication");
            mutation.active = false;
            let graph = mutation.graph.take().expect("weakened graph owner");
            ManuallyDrop::into_inner(graph).terminal_finish();
            writer_published.store_release(true);
            while !writer_reader_started.load_acquire() {
                loom::thread::yield_now();
            }
            loom::thread::yield_now();
            slot.owner_or_producer.store(41, Ordering::Release);
            slot.active.store(false, Ordering::Release);
            slot.owner_or_producer.store(0, Ordering::Relaxed);
            finalize_current_thread();
        });

        let reader_published = loom::sync::Arc::clone(&published);
        let reader_started_owner = loom::sync::Arc::clone(&reader_started);
        let reader = loom::thread::spawn(move || {
            while !reader_published.load_acquire() {
                loom::thread::yield_now();
            }
            reader_started_owner.store_release(true);
            if runtime_wait_snapshots()
                .iter()
                .any(|snapshot| snapshot.owner_or_producer == 0)
            {
                observed.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });

        writer.join().expect("weakened wait-slot writer");
        reader.join().expect("weakened wait-slot reader");
    });
    assert!(
        !exposed.load(std::sync::atomic::Ordering::Relaxed),
        "weakened wait-slot publication exposed incomplete owner evidence"
    );
}

#[cfg(all(test, miri))]
#[test]
#[doc = "pkthere-miri|Runtime wait ManuallyDrop graph custody transfers exactly once|pkthere|--bin|pkthere|authority::runtime_wait::wait_slot_mutation_normal_terminal_releases_exact_graph_owner_once"]
fn wait_slot_mutation_normal_terminal_releases_exact_graph_owner_once() {
    assert!(initialize_current_thread());
    let slot = current_wait_slot().expect("registered runtime wait slot");
    let mutation = WaitSlotMutation::begin().expect("begin Miri wait-slot mutation");
    assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 1);
    assert_eq!(
        RUNTIME_WAIT_REGISTRY
            .graph_mutations
            .load(Ordering::Acquire),
        1
    );
    mutation.terminal_finish();
    assert_eq!(slot.sequence.load(Ordering::Acquire) & 1, 0);
    assert_eq!(
        RUNTIME_WAIT_REGISTRY
            .graph_mutations
            .load(Ordering::Acquire),
        0
    );
    finalize_current_thread();
}
