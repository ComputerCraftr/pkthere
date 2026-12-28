#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::net::managed_socket::AssociationOperation::Replace;
use crate::net::managed_socket::{
    ManagedSocketError, ReplacementPublicationReservationV1, TopologyReservationV1,
};

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::loom_backend::{LoomAtomicBool, LoomAtomicU8};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use crate::atomic_core::{AtomicBoolAuthority, AtomicU8Authority};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
use loom::sync::Arc;

#[derive(Debug)]
enum RetirementResource {
    Production(TopologyReservationV1),
    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    Bounded(BoundedRetirementResource),
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
#[derive(Debug)]
#[must_use]
struct BoundedRetirementResource {
    descriptor_owned: bool,
    association_owned: bool,
    socket_gate_closed: bool,
    cache_revoked: bool,
    manager_transaction: bool,
    normal_admission: Arc<LoomAtomicBool>,
    fatal_wake: Arc<LoomAtomicBool>,
    visibility: Arc<LoomAtomicU8>,
    phase: u8,
    terminal: bool,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
impl Drop for BoundedRetirementResource {
    fn drop(&mut self) {
        if self.terminal {
            return;
        }
        self.normal_admission.store_release(false);
        self.fatal_wake.store_release(true);
        self.visibility.store_release(u8::MAX);
    }
}

/// Owns the real closed topology reservation after descriptor retirement.
///
/// This is deliberately concrete: a metadata-only test owner cannot implement
/// the descriptor lifecycle and be mistaken for production resource evidence.
#[must_use]
#[derive(Debug)]
pub(crate) struct DescriptorRetirementV1 {
    resource: RetirementResource,
}

/// Owns the real retired topology after the replacement bind completed.
#[must_use]
#[derive(Debug)]
pub(crate) struct ReplacementBoundTopologyReservationV1 {
    resource: RetirementResource,
}

pub(super) fn retire_socket(
    reservation: TopologyReservationV1,
) -> Result<DescriptorRetirementV1, ManagedSocketError> {
    retire_resource(RetirementResource::Production(reservation))
}

fn retire_resource(
    mut resource: RetirementResource,
) -> Result<DescriptorRetirementV1, ManagedSocketError> {
    match &mut resource {
        RetirementResource::Production(reservation) => {
            if !reservation.descriptor_is_retired()
                && let Err(source) = reservation.retire_descriptor_for_replacement()
            {
                #[cfg(not(all(test, loom, not(miri), not(target_env = "musl"))))]
                let RetirementResource::Production(resource) = resource;
                #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
                let resource = match resource {
                    RetirementResource::Production(reservation) => reservation,
                    RetirementResource::Bounded(mut bounded) => {
                        bounded.normal_admission.store_release(false);
                        bounded.fatal_wake.store_release(true);
                        bounded.visibility.store_release(u8::MAX);
                        bounded.terminal = true;
                        return Err(ManagedSocketError::DescriptorOwnershipLost {
                            stage: "bounded retirement entered production descriptor failure",
                        });
                    }
                };
                return match resource.finish_failed_transition() {
                    Ok(()) => Err(source),
                    Err(finalization) => Err(finalization),
                };
            }
        }
        #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
        RetirementResource::Bounded(resource) => {
            if !resource.descriptor_owned
                || !resource.association_owned
                || !resource.socket_gate_closed
                || !resource.cache_revoked
                || !resource.manager_transaction
            {
                resource.normal_admission.store_release(false);
                resource.fatal_wake.store_release(true);
                resource.visibility.store_release(u8::MAX);
                resource.terminal = true;
                return Err(ManagedSocketError::DescriptorOwnershipLost {
                    stage: "bounded retirement owner",
                });
            }
            resource.descriptor_owned = false;
            resource.association_owned = false;
            resource.phase = 1;
        }
    }
    Ok(DescriptorRetirementV1 { resource })
}

impl DescriptorRetirementV1 {
    pub(in crate::net) fn record_replacement_bound(
        self,
        replacement: &ReplacementPublicationReservationV1,
    ) -> Result<ReplacementBoundTopologyReservationV1, ManagedSocketError> {
        if let Err(source) = replacement.verify_unpublished_replacement() {
            return match publish_retired_resource(self.resource) {
                Ok(()) => Err(source),
                Err(finalization) => Err(finalization),
            };
        }
        let resource = match self.resource {
            RetirementResource::Production(reservation) => RetirementResource::Production(
                reservation.into_replacement_binding_permit().bind()?,
            ),
            #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
            RetirementResource::Bounded(mut resource) => {
                if resource.phase != 1 {
                    return Err(ManagedSocketError::TopologyReservationLost { operation: Replace });
                }
                resource.phase = 2;
                RetirementResource::Bounded(resource)
            }
        };
        Ok(ReplacementBoundTopologyReservationV1 { resource })
    }

    pub(in crate::net) fn publish_retired(self) -> Result<(), ManagedSocketError> {
        publish_retired_resource(self.resource)
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(in crate::net::managed_socket) fn record_replacement_bound_for_model(
        self,
    ) -> Result<ReplacementBoundTopologyReservationV1, ManagedSocketError> {
        let resource = match self.resource {
            RetirementResource::Bounded(resource) => resource,
            RetirementResource::Production(resource) => {
                let source = ManagedSocketError::DescriptorOwnershipLost {
                    stage: "model replacement binding requires the bounded retirement owner",
                };
                return match resource.finish_failed_transition() {
                    Ok(()) => Err(source),
                    Err(finalization) => Err(finalization),
                };
            }
        };
        let mut resource = resource;
        if resource.phase != 1 {
            resource.normal_admission.store_release(false);
            resource.fatal_wake.store_release(true);
            resource.visibility.store_release(u8::MAX);
            resource.terminal = true;
            return Err(ManagedSocketError::TopologyReservationLost { operation: Replace });
        }
        resource.phase = 2;
        Ok(ReplacementBoundTopologyReservationV1 {
            resource: RetirementResource::Bounded(resource),
        })
    }
}

impl ReplacementBoundTopologyReservationV1 {
    pub(in crate::net) fn publish_retired(self) -> Result<(), ManagedSocketError> {
        publish_retired_resource(self.resource)
    }
}

fn publish_retired_resource(resource: RetirementResource) -> Result<(), ManagedSocketError> {
    match resource {
        RetirementResource::Production(reservation) => reservation.publish_retired(),
        #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
        RetirementResource::Bounded(mut resource) => {
            if resource.descriptor_owned || resource.association_owned {
                resource.normal_admission.store_release(false);
                resource.fatal_wake.store_release(true);
                resource.visibility.store_release(u8::MAX);
                resource.terminal = true;
                return Err(ManagedSocketError::DescriptorOwnershipLost {
                    stage: "bounded retirement publication",
                });
            }
            let phase = resource.phase;
            if phase != 1 && phase != 2 {
                resource.normal_admission.store_release(false);
                resource.fatal_wake.store_release(true);
                resource.visibility.store_release(u8::MAX);
                resource.terminal = true;
                return Err(ManagedSocketError::TopologyReservationLost { operation: Replace });
            }
            if !resource.cache_revoked
                || !resource.manager_transaction
                || !resource.socket_gate_closed
            {
                resource.normal_admission.store_release(false);
                resource.fatal_wake.store_release(true);
                resource.visibility.store_release(u8::MAX);
                resource.terminal = true;
                return Err(ManagedSocketError::DescriptorOwnershipLost {
                    stage: "bounded retirement terminal ownership",
                });
            }
            resource.manager_transaction = false;
            resource.socket_gate_closed = false;
            resource.visibility.store_release(phase);
            resource.terminal = true;
            Ok(())
        }
    }
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::managed_socket) struct BoundedRetirementEvidence {
    pub(super) normal_admission: Arc<LoomAtomicBool>,
    pub(super) fatal_wake: Arc<LoomAtomicBool>,
    pub(super) visibility: Arc<LoomAtomicU8>,
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::managed_socket) fn retire_bounded_resource(
    evidence: BoundedRetirementEvidence,
) -> Result<DescriptorRetirementV1, ManagedSocketError> {
    retire_resource(RetirementResource::Bounded(BoundedRetirementResource {
        descriptor_owned: true,
        association_owned: true,
        socket_gate_closed: true,
        cache_revoked: true,
        manager_transaction: true,
        normal_admission: evidence.normal_admission,
        fatal_wake: evidence.fatal_wake,
        visibility: evidence.visibility,
        phase: 0,
        terminal: false,
    }))
}

#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
pub(in crate::net::managed_socket) fn modeled_invalid_replacement_phase(
    evidence: BoundedRetirementEvidence,
) -> Result<DescriptorRetirementV1, ManagedSocketError> {
    let mut retirement = retire_bounded_resource(evidence)?;
    let RetirementResource::Bounded(resource) = &mut retirement.resource else {
        return Err(ManagedSocketError::DescriptorOwnershipLost {
            stage: "modeled retirement constructor produced a production owner",
        });
    };
    resource.phase = 0;
    Ok(retirement)
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod retirement_core_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use super::{
        BoundedRetirementEvidence, modeled_invalid_replacement_phase, retire_bounded_resource,
    };
    use crate::atomic_core::loom_backend::{LoomAtomicBool, LoomAtomicU8};
    use crate::atomic_core::{AtomicBoolAuthority, AtomicU8Authority};
    use loom::sync::Arc;
    use loom::thread;

    #[test]
    #[doc = "pkthere-evidence|socket-retirement-publication|SOCKET-RETIREMENT-TYPESTATE-001|production-core|loom|net::managed_socket::retirement_core::retirement_core_loom::socket_retirement_typestate_publishes_only_after_descriptor_release"]
    fn socket_retirement_typestate_publishes_only_after_descriptor_release() {
        loom::model(|| {
            let normal_admission = Arc::new(LoomAtomicBool::new(false));
            let fatal_wake = Arc::new(LoomAtomicBool::new(false));
            let visibility = Arc::new(LoomAtomicU8::new(0));

            let evidence = BoundedRetirementEvidence {
                normal_admission: Arc::clone(&normal_admission),
                fatal_wake: Arc::clone(&fatal_wake),
                visibility: Arc::clone(&visibility),
            };
            let writer = thread::spawn(move || {
                retire_bounded_resource(evidence)
                    .expect("retire owned descriptor")
                    .publish_retired()
                    .expect("publish terminal retirement");
            });

            let reader_visibility = Arc::clone(&visibility);
            let reader = thread::spawn(move || {
                let observed = reader_visibility.load_acquire();
                assert!(observed == 0 || observed == 1 || observed == 2);
            });

            writer.join().expect("writer");
            reader.join().expect("reader");
            assert!(!normal_admission.load_acquire());
            assert!(!fatal_wake.load_acquire());
            assert_eq!(visibility.load_acquire(), 1);
        });
    }

    #[test]
    #[should_panic(expected = "weakened retirement published while the descriptor was live")]
    #[doc = "pkthere-evidence|socket-retirement-publication-weakened|SOCKET-RETIREMENT-TYPESTATE-001|negative-control|loom|net::managed_socket::retirement_core::retirement_core_loom::weakened_retirement_publishes_before_descriptor_release"]
    fn weakened_retirement_publishes_before_descriptor_release() {
        loom::model(|| {
            let descriptor_live = Arc::new(LoomAtomicBool::new(true));
            let visibility = Arc::new(LoomAtomicU8::new(0));
            let writer_live = Arc::clone(&descriptor_live);
            let writer_visibility = Arc::clone(&visibility);
            let writer = thread::spawn(move || {
                // Weakened fact: retirement visibility precedes physical
                // descriptor release instead of consuming the retired state.
                writer_visibility.store_release(1);
                thread::yield_now();
                writer_live.store_release(false);
            });
            let observer_live = Arc::clone(&descriptor_live);
            let observer_visibility = Arc::clone(&visibility);
            let observer = thread::spawn(move || {
                if observer_visibility.load_acquire() == 1 {
                    assert!(
                        !observer_live.load_acquire(),
                        "weakened retirement published while the descriptor was live"
                    );
                }
            });
            writer.join().expect("weakened retirement writer");
            observer.join().expect("weakened retirement observer");
        });
    }

    #[test]
    #[doc = "pkthere-evidence|socket-retirement-abandonment|ASSOCIATION-UNWIND-FINALITY-001|production-core|loom|net::managed_socket::retirement_core::retirement_core_loom::abandoned_socket_retirement_is_fatal_and_never_reopens_admission"]
    fn abandoned_socket_retirement_is_fatal_and_never_reopens_admission() {
        loom::model(|| {
            let normal_admission = Arc::new(LoomAtomicBool::new(false));
            let fatal_wake = Arc::new(LoomAtomicBool::new(false));
            let visibility = Arc::new(LoomAtomicU8::new(0));

            let retirement = thread::spawn({
                let normal_admission = Arc::clone(&normal_admission);
                let fatal_wake = Arc::clone(&fatal_wake);
                let visibility = Arc::clone(&visibility);
                move || {
                    drop(
                        retire_bounded_resource(BoundedRetirementEvidence {
                            normal_admission,
                            fatal_wake,
                            visibility,
                        })
                        .expect("retire owned descriptor"),
                    )
                }
            });
            let observer = thread::spawn({
                let visibility = Arc::clone(&visibility);
                move || visibility.load_acquire()
            });
            retirement.join().expect("retirement actor");
            let raced_visibility = observer.join().expect("visibility observer");
            assert!(raced_visibility == 0 || raced_visibility == u8::MAX);

            assert_eq!(visibility.load_acquire(), u8::MAX);
            assert!(!normal_admission.load_acquire());
            assert!(fatal_wake.load_acquire());
        });
    }

    #[test]
    #[should_panic(
        expected = "ordinary Option Drop released a nested topology owner during abandonment"
    )]
    #[doc = "pkthere-evidence|topology-reservation-option-drop-cascade-negative|ASSOCIATION-UNWIND-FINALITY-001|negative-control|loom|net::managed_socket::retirement_core::retirement_core_loom::weakened_topology_reservation_option_drop_releases_a_nested_owner"]
    fn weakened_topology_reservation_option_drop_releases_a_nested_owner() {
        #[must_use]
        struct NestedGateOwner {
            released: Arc<LoomAtomicBool>,
        }

        impl Drop for NestedGateOwner {
            fn drop(&mut self) {
                self.released.store_release(true);
            }
        }

        #[must_use]
        struct WeakenedReservation {
            _gate: Option<NestedGateOwner>,
            fatal: Arc<LoomAtomicBool>,
        }

        impl Drop for WeakenedReservation {
            fn drop(&mut self) {
                self.fatal.store_release(true);
            }
        }

        loom::model(|| {
            let released = Arc::new(LoomAtomicBool::new(false));
            let fatal = Arc::new(LoomAtomicBool::new(false));
            drop(WeakenedReservation {
                _gate: Some(NestedGateOwner {
                    released: Arc::clone(&released),
                }),
                fatal: Arc::clone(&fatal),
            });
            assert!(fatal.load_acquire());
            assert!(
                !released.load_acquire(),
                "ordinary Option Drop released a nested topology owner during abandonment"
            );
        });
    }

    #[test]
    #[doc = "pkthere-evidence|socket-replacement-binding-consuming|SOCKET-RETIREMENT-TYPESTATE-001|production-core|loom|net::managed_socket::retirement_core::retirement_core_loom::replacement_binding_is_ordered_after_retirement_and_terminalizes_once"]
    fn replacement_binding_is_ordered_after_retirement_and_terminalizes_once() {
        loom::model(|| {
            let normal_admission = Arc::new(LoomAtomicBool::new(false));
            let fatal_wake = Arc::new(LoomAtomicBool::new(false));
            let visibility = Arc::new(LoomAtomicU8::new(0));

            let writer = thread::spawn({
                let normal_admission = Arc::clone(&normal_admission);
                let fatal_wake = Arc::clone(&fatal_wake);
                let visibility = Arc::clone(&visibility);
                move || {
                    // The binding transition can only be obtained from the
                    // consuming retired typestate. Its terminal method consumes
                    // that bound owner, so neither wrong-order binding nor a
                    // second terminal publication is expressible.
                    retire_bounded_resource(BoundedRetirementEvidence {
                        normal_admission,
                        fatal_wake,
                        visibility,
                    })
                    .expect("retire the uniquely owned descriptor")
                    .record_replacement_bound_for_model()
                    .expect("consume retired state into replacement-bound state")
                    .publish_retired()
                    .expect("consume replacement-bound state exactly once");
                }
            });
            let observer = thread::spawn({
                let visibility = Arc::clone(&visibility);
                move || {
                    let observed = visibility.load_acquire();
                    assert!(observed == 0 || observed == 2);
                }
            });

            writer.join().expect("replacement-binding actor");
            observer.join().expect("replacement-binding observer");
            assert_eq!(visibility.load_acquire(), 2);
            assert!(!normal_admission.load_acquire());
            assert!(!fatal_wake.load_acquire());
        });
    }

    #[test]
    #[doc = "pkthere-evidence|socket-replacement-binding-error-explicit-terminal|SOCKET-RETIREMENT-TYPESTATE-001|production-core|loom|net::managed_socket::retirement_core::retirement_core_loom::invalid_replacement_binding_explicitly_terminalizes_the_owned_retirement"]
    fn invalid_replacement_binding_explicitly_terminalizes_the_owned_retirement() {
        loom::model(|| {
            let normal_admission = Arc::new(LoomAtomicBool::new(false));
            let fatal_wake = Arc::new(LoomAtomicBool::new(false));
            let visibility = Arc::new(LoomAtomicU8::new(0));
            let result = modeled_invalid_replacement_phase(BoundedRetirementEvidence {
                normal_admission: Arc::clone(&normal_admission),
                fatal_wake: Arc::clone(&fatal_wake),
                visibility: Arc::clone(&visibility),
            })
            .expect("construct the modeled invalid replacement phase")
            .record_replacement_bound_for_model();
            assert!(
                result.is_err(),
                "invalid replacement phase unexpectedly bound"
            );
            assert!(!normal_admission.load_acquire());
            assert!(fatal_wake.load_acquire());
            assert_eq!(visibility.load_acquire(), u8::MAX);
        });
    }
}
