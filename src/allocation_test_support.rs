#[cfg(test)]
use crate::authority::acquisition_count_for_test;
use crate::authority::audit_allocator_boundary;
#[cfg(test)]
use crate::authority::record_payload_copy as record_authority_payload_copy;
#[cfg(test)]
use crate::authority::shared_rmw_count_for_test;
#[cfg(test)]
use crate::authority::{AuthorityId, RECORDS};
#[cfg(not(test))]
use crate::runtime_support::acknowledge_unavailable_target_input;
#[cfg(test)]
use crate::runtime_support::fatal_invariant_or_shutdown;
#[cfg(any(test, feature = "authority-audit"))]
use std::alloc::{GlobalAlloc, Layout, System};
#[cfg(test)]
use std::cell::Cell;

#[cfg(any(test, feature = "authority-audit"))]
#[global_allocator]
static TEST_ALLOCATOR: CountingAllocator = CountingAllocator;

#[cfg(test)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct StableForwardAuthoritySnapshot {
    counts: Vec<(AuthorityId, u64, u64)>,
}

#[cfg(test)]
impl StableForwardAuthoritySnapshot {
    pub(crate) fn capture() -> Self {
        Self {
            counts: RECORDS
                .iter()
                .filter(|record| !record.hot_path)
                .map(|record| {
                    (
                        record.id,
                        acquisition_count_for_test(record.id),
                        shared_rmw_count_for_test(record.id),
                    )
                })
                .collect(),
        }
    }

    pub(crate) fn assert_unchanged(self) {
        let after = Self::capture();
        if self != after {
            let changes = self
                .counts
                .into_iter()
                .zip(after.counts)
                .filter_map(|((authority, before_acquisitions, before_rmws), after)| {
                    ((before_acquisitions, before_rmws) != (after.1, after.2)).then_some((
                        authority,
                        (before_acquisitions, before_rmws),
                        (after.1, after.2),
                    ))
                })
                .collect::<Vec<_>>();
            fatal_invariant_or_shutdown(format_args!(
                "stable forwarding acquired a transition/global authority or performed its shared RMW: {changes:?}"
            ));
        }
    }
}

#[cfg(test)]
thread_local! {
    static TRACKING: Cell<bool> = const { Cell::new(false) };
    static ALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static ALLOCATION_EXIT_PROBE: Cell<bool> = const { Cell::new(false) };
    static TRACKING_DEALLOCATIONS: Cell<bool> = const { Cell::new(false) };
    static DEALLOCATIONS: Cell<usize> = const { Cell::new(0) };
    static TRACKING_BYTES: Cell<bool> = const { Cell::new(false) };
    static ALLOCATION_BYTES: Cell<usize> = const { Cell::new(0) };
    static TRACKING_PAYLOAD_COPIES: Cell<bool> = const { Cell::new(false) };
    static PAYLOAD_COPIES: Cell<usize> = const { Cell::new(0) };
    static TRACKING_ENDPOINT_NORMALIZATIONS: Cell<bool> = const { Cell::new(false) };
    static ENDPOINT_NORMALIZATIONS: Cell<usize> = const { Cell::new(0) };
    static TRACKING_LOCK_CANDIDATES: Cell<bool> = const { Cell::new(false) };
    static LOCK_CANDIDATES: Cell<usize> = const { Cell::new(0) };
}

#[cfg(test)]
#[must_use]
struct CounterScope {
    kind: CounterKind,
    previous_tracking: bool,
    previous_count: usize,
}

#[cfg(test)]
impl CounterScope {
    fn enter(kind: CounterKind) -> Self {
        let previous_tracking = kind.replace_tracking(true);
        let previous_count = kind.replace_count(0);
        Self {
            kind,
            previous_tracking,
            previous_count,
        }
    }

    fn current(&self) -> usize {
        self.kind.count()
    }
}

#[cfg(test)]
impl Drop for CounterScope {
    fn drop(&mut self) {
        let nested_count = self.kind.count();
        let restored_count = if self.previous_tracking {
            self.previous_count.saturating_add(nested_count)
        } else {
            self.previous_count
        };
        self.kind.replace_count(restored_count);
        self.kind.replace_tracking(self.previous_tracking);
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
enum CounterKind {
    Allocation,
    Deallocation,
    AllocationBytes,
    PayloadCopy,
    EndpointNormalization,
    LockCandidate,
}

#[cfg(test)]
impl CounterKind {
    fn replace_tracking(self, value: bool) -> bool {
        match self {
            Self::Allocation => TRACKING.with(|cell| cell.replace(value)),
            Self::Deallocation => TRACKING_DEALLOCATIONS.with(|cell| cell.replace(value)),
            Self::AllocationBytes => TRACKING_BYTES.with(|cell| cell.replace(value)),
            Self::PayloadCopy => TRACKING_PAYLOAD_COPIES.with(|cell| cell.replace(value)),
            Self::EndpointNormalization => {
                TRACKING_ENDPOINT_NORMALIZATIONS.with(|cell| cell.replace(value))
            }
            Self::LockCandidate => TRACKING_LOCK_CANDIDATES.with(|cell| cell.replace(value)),
        }
    }

    fn replace_count(self, value: usize) -> usize {
        match self {
            Self::Allocation => ALLOCATIONS.with(|cell| cell.replace(value)),
            Self::Deallocation => DEALLOCATIONS.with(|cell| cell.replace(value)),
            Self::AllocationBytes => ALLOCATION_BYTES.with(|cell| cell.replace(value)),
            Self::PayloadCopy => PAYLOAD_COPIES.with(|cell| cell.replace(value)),
            Self::EndpointNormalization => ENDPOINT_NORMALIZATIONS.with(|cell| cell.replace(value)),
            Self::LockCandidate => LOCK_CANDIDATES.with(|cell| cell.replace(value)),
        }
    }

    fn count(self) -> usize {
        match self {
            Self::Allocation => ALLOCATIONS.with(Cell::get),
            Self::Deallocation => DEALLOCATIONS.with(Cell::get),
            Self::AllocationBytes => ALLOCATION_BYTES.with(Cell::get),
            Self::PayloadCopy => PAYLOAD_COPIES.with(Cell::get),
            Self::EndpointNormalization => ENDPOINT_NORMALIZATIONS.with(Cell::get),
            Self::LockCandidate => LOCK_CANDIDATES.with(Cell::get),
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
struct CountingAllocator;

#[cfg(any(test, feature = "authority-audit"))]
impl CountingAllocator {
    fn record_allocation(bytes: usize) {
        audit_allocator_boundary();
        #[cfg(not(test))]
        acknowledge_unavailable_target_input(bytes);
        #[cfg(test)]
        {
            // TLS may already be tearing down; lost test accounting must not
            // alter the system allocator's required behavior.
            let tracking = TRACKING.try_with(Cell::get).unwrap_or(false);
            if tracking {
                ALLOCATIONS
                    .try_with(|count| count.set(count.get().saturating_add(1)))
                    .unwrap_or(());
            }
            if TRACKING_BYTES.try_with(Cell::get).unwrap_or(false) {
                ALLOCATION_BYTES
                    .try_with(|count| count.set(count.get().saturating_add(bytes)))
                    .unwrap_or(());
            }
        }
    }
}

#[cfg(any(test, feature = "authority-audit"))]
// SAFETY: every allocation operation delegates unchanged to the system
// allocator; the wrapper records only thread-local audit metadata.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::record_allocation(layout.size());
        // SAFETY: the GlobalAlloc caller supplies a valid Layout, which is
        // forwarded unchanged to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::record_allocation(layout.size());
        // SAFETY: the GlobalAlloc caller supplies a valid Layout, which is
        // forwarded unchanged to the system allocator.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        #[cfg(test)]
        if TRACKING_DEALLOCATIONS.try_with(Cell::get).unwrap_or(false) {
            DEALLOCATIONS
                .try_with(|count| count.set(count.get().saturating_add(1)))
                .unwrap_or(());
        }
        // SAFETY: GlobalAlloc requires callers to return a pointer with
        // the matching Layout; both are forwarded unchanged.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::record_allocation(new_size);
        // SAFETY: pointer/Layout provenance and the requested size are
        // forwarded unchanged under GlobalAlloc's caller contract.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

#[cfg(test)]
#[doc = "pkthere-allocation-provider|allocation-count|closure-argument-0"]
pub(crate) fn count_allocations<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::Allocation);
    let result = operation();
    let allocations = scope.current();
    drop(scope);
    (result, allocations)
}

/// Read the active scope at a diverging process-exit boundary. `None` means
/// that no measurement is active and must never be interpreted as zero.
#[cfg(test)]
pub(crate) fn active_allocation_count_at_exit_for_test() -> Option<usize> {
    if TRACKING.try_with(Cell::get).ok()? {
        ALLOCATIONS.try_with(Cell::get).ok()
    } else {
        None
    }
}

#[cfg(test)]
pub(crate) fn take_allocation_exit_probe_for_test() -> bool {
    matches!(
        ALLOCATION_EXIT_PROBE.try_with(|probe| probe.replace(false)),
        Ok(true)
    )
}

/// Measure an operation which must terminate the current process. Only an
/// instrumented fixed-exit boundary can produce an accepted result.
#[cfg(all(test, not(loom), not(miri)))]
#[doc = "pkthere-allocation-provider|exit-allocation-count|closure-argument-0"]
pub(crate) fn count_allocations_until_process_exit(operation: impl FnOnce()) -> ((), usize) {
    const CHILD: &str = "PKTHERE_ALLOCATION_EXIT_MEASUREMENT_CHILD";
    if std::env::var_os(CHILD).is_some() {
        ALLOCATION_EXIT_PROBE.with(|probe| assert!(!probe.replace(true)));
        let _ = count_allocations(operation);
        panic!("measured operation returned instead of exiting");
    }
    let thread = std::thread::current();
    let selector = thread.name().expect("libtest supplies exact test identity");
    let status = std::process::Command::new(std::env::current_exe().expect("test executable"))
        .args(["--exact", selector, "--nocapture"])
        .env(CHILD, "1")
        .status()
        .expect("start measured fixed-exit child");
    let code = status.code().expect("measured child terminated by signal");
    assert!(
        (160..240).contains(&code),
        "missing or invalid fixed-exit allocation measurement: {status}"
    );
    ((), (code - 160) as usize)
}

/// Count explicit system-allocator deallocations on this thread. The allocator
/// hook uses only existing scalar TLS and tolerates TLS teardown; it never
/// changes production allocation policy or formats/allocates recursively.
#[cfg(test)]
pub(crate) fn count_deallocations<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::Deallocation);
    let result = operation();
    let deallocations = scope.current();
    drop(scope);
    (result, deallocations)
}

#[cfg(all(test, not(loom)))]
#[test]
#[doc = "pkthere-allocation-supplement|deallocation-counter-nesting-positive-control-v1"]
fn deallocation_counter_observes_frees_and_preserves_nested_scopes() {
    let first = std::hint::black_box(Box::new(41_u64));
    let second = std::hint::black_box(Box::new(42_u64));
    let ((inner, allocations), deallocations) = count_deallocations(|| {
        count_allocations(|| {
            drop(first);
            let ((), count) = count_deallocations(|| drop(second));
            count
        })
    });
    assert_eq!(inner, 1);
    assert_eq!(deallocations, 2);
    assert_eq!(allocations, 0);
    assert_eq!(count_deallocations(|| ()).1, 0);
}

/// Sum requested allocation sizes on the current thread. Realloc counts its
/// complete requested size; this is an upper bound, not peak live memory.
#[cfg(test)]
pub(crate) fn count_allocation_bytes<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::AllocationBytes);
    let result = operation();
    let bytes = scope.current();
    drop(scope);
    (result, bytes)
}

#[cfg(test)]
pub(crate) fn record_payload_copy() {
    record_authority_payload_copy();
    #[cfg(test)]
    TRACKING_PAYLOAD_COPIES.with(|tracking| {
        if tracking.get() {
            PAYLOAD_COPIES.with(|count| count.set(count.get().saturating_add(1)));
        }
    });
}

#[cfg(test)]
pub(crate) fn count_payload_copies<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::PayloadCopy);
    let result = operation();
    let copies = scope.current();
    drop(scope);
    (result, copies)
}

#[cfg(test)]
pub(crate) fn record_endpoint_normalization() {
    if TRACKING_ENDPOINT_NORMALIZATIONS.get() {
        ENDPOINT_NORMALIZATIONS.set(ENDPOINT_NORMALIZATIONS.get().saturating_add(1));
    }
}

#[cfg(test)]
pub(crate) fn count_endpoint_normalizations<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::EndpointNormalization);
    let result = operation();
    let count = scope.current();
    drop(scope);
    (result, count)
}

#[cfg(test)]
pub(crate) fn record_lock_candidate_construction() {
    if TRACKING_LOCK_CANDIDATES.get() {
        LOCK_CANDIDATES.set(LOCK_CANDIDATES.get().saturating_add(1));
    }
}

#[cfg(test)]
pub(crate) fn count_lock_candidate_constructions<T>(operation: impl FnOnce() -> T) -> (T, usize) {
    let scope = CounterScope::enter(CounterKind::LockCandidate);
    let result = operation();
    let count = scope.current();
    drop(scope);
    (result, count)
}
