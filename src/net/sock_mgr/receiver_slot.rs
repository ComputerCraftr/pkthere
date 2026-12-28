#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::receiver_claim_emergency_failure_code;
use crate::net::managed_socket::{
    ManagedReadinessObservationV1, ManagedReceiver, ManagedSocket, WorkerSocketIoOwnerV1,
};
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::io;
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReceiverRole {
    Listener,
    Upstream,
}

struct ReceiverSlot {
    unclaimed_receiver: Option<ManagedReceiver>,
    pending_worker_publication: Option<PreparedReceiverPublicationV1>,
    socket: ManagedSocket,
    owner: Option<usize>,
    generation: u64,
}

#[must_use]
pub(super) struct StagedReceiverV1 {
    resource: StagedReceiverResourceV1,
}

/// Exact staged receive resource and registry-socket owner bound to the one
/// registry generation they may publish. Revalidation and every rejection
/// terminal are internal to `execute`; callers cannot split either owner.
#[must_use = "staged receiver publication must execute exactly once"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(super) struct BoundStagedReceiverPublicationV1<'registry> {
    registry: &'registry mut ReceiverRegistryV1,
    staged: std::mem::ManuallyDrop<StagedReceiverV1>,
    staged_socket: std::mem::ManuallyDrop<ManagedSocket>,
}

enum StagedReceiverResourceV1 {
    Unclaimed {
        receiver: ManagedReceiver,
        expected_generation: u64,
    },
    Worker {
        resource: ReceiverWorkerResourceV1,
        expected_generation: u64,
    },
}

/// A completely prepared physical receive resource. It is created on the
/// control plane and moves into exactly one worker publication transaction.
#[must_use]
#[doc = "pkthere-semantic-classification|receiver-worker-resource"]
pub(super) struct ReceiverWorkerResourceV1 {
    receiver: ManagedReceiver,
    socket_io_owner: WorkerSocketIoOwnerV1,
}

/// Sealed control-plane evidence for replacing one worker's receive owner.
/// The token carries both the new generation and the physical resource; a
/// scalar generation can never be published independently.
#[must_use]
#[doc = "pkthere-semantic-classification|prepared-receiver-publication"]
pub(crate) struct PreparedReceiverPublicationV1 {
    generation: u64,
    resource: ReceiverWorkerResourceV1,
}

/// Physical receive ownership returned by a unified worker publication ACK,
/// exit, or panic path. Only the control plane may perform final retirement.
#[must_use]
#[doc = "pkthere-semantic-classification|retired-receiver-publication"]
pub(crate) struct RetiredReceiverPublicationV1 {
    resource: ReceiverWorkerResourceV1,
}

#[must_use]
pub(crate) struct ReceiverClaimRetirementV1 {
    result: io::Result<()>,
    retired_publication: Option<RetiredReceiverPublicationV1>,
}

/// Resources displaced while the registry publishes its control-plane view.
/// Worker-owned resources are deliberately absent: they return through the
/// complete worker publication ACK instead.
#[must_use = "receiver publication retirement must be consumed by the control plane"]
pub(super) struct ReceiverPublicationRetirementV1 {
    unclaimed_receiver: Option<ManagedReceiver>,
    registry_socket: Option<ManagedSocket>,
    unused_staged_resource: Option<ReceiverWorkerResourceV1>,
    unused_staged_socket: Option<ManagedSocket>,
}

#[must_use = "receiver publication evidence carries physical retirement ownership"]
pub(super) struct PublishedReceiverV1 {
    retirement: ReceiverPublicationRetirementV1,
}

impl std::fmt::Debug for PublishedReceiverV1 {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublishedReceiverV1")
            .finish_non_exhaustive()
    }
}

#[must_use]
pub(crate) struct ReceiverRegistryV1 {
    slot: ReceiverSlot,
}

/// Unique worker receive ownership. There is no worker-side registry,
/// manager, cache, or publication reconciliation path.
#[must_use = "receiver claim ownership must activate or retire the physical receiver"]
#[doc = "pkthere-semantic-classification|receiver-resource-claim"]
pub(crate) struct ReceiverClaimV1 {
    resource: Option<ReceiverWorkerResourceV1>,
    generation: u64,
    armed: bool,
}

#[must_use = "activated receive ownership must be polled or retired"]
pub(crate) struct ActivatedReceiverClaimV1 {
    claim: ReceiverClaimV1,
}

#[must_use = "prepared receive admission must be consumed by one readiness transaction"]
pub(crate) struct PreparedReceiverClaimV1 {
    generation: u64,
}

impl ReceiverWorkerResourceV1 {
    fn prepare(receiver: ManagedReceiver, owner: usize) -> io::Result<Self> {
        let socket_io_owner = match receiver.prepare_worker_socket_io_owner(owner) {
            Ok(socket_io_owner) => socket_io_owner,
            Err(error) => {
                receiver.terminal_release();
                return Err(error);
            }
        };
        Ok(Self {
            receiver,
            socket_io_owner,
        })
    }

    fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            receiver,
            socket_io_owner,
        } = self;
        socket_io_owner.into_retired_control_plane()?;
        receiver.terminal_release();
        Ok(())
    }

    fn topology_epoch(&self) -> u64 {
        self.receiver.topology_epoch()
    }

    fn wait_for_readiness(
        &mut self,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessObservationV1<'_>> {
        self.receiver
            .wait_until_readable_or_wake(&mut self.socket_io_owner, wake, timeout)
    }
}

impl StagedReceiverV1 {
    pub(super) fn retire_control_plane(self) -> io::Result<()> {
        match self.resource {
            StagedReceiverResourceV1::Unclaimed { receiver, .. } => {
                receiver.terminal_release();
                Ok(())
            }
            StagedReceiverResourceV1::Worker { resource, .. } => resource.retire_control_plane(),
        }
    }
}

impl PreparedReceiverPublicationV1 {
    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        self.resource.retire_control_plane()
    }
}

impl RetiredReceiverPublicationV1 {
    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        self.resource.retire_control_plane()
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) fn same_descriptor_for_test(&self, socket: &ManagedSocket) -> bool {
        self.resource.receiver.same_descriptor_for_test(socket)
    }
}

impl ReceiverPublicationRetirementV1 {
    pub(super) fn retire_control_plane(self) -> io::Result<()> {
        let Self {
            unclaimed_receiver,
            registry_socket,
            unused_staged_resource,
            unused_staged_socket,
        } = self;
        if let Some(receiver) = unclaimed_receiver {
            receiver.terminal_release();
        }
        if let Some(socket) = registry_socket {
            socket.terminal_release();
        }
        if let Some(socket) = unused_staged_socket {
            socket.terminal_release();
        }
        match unused_staged_resource {
            Some(resource) => resource.retire_control_plane(),
            None => Ok(()),
        }
    }
}

impl PublishedReceiverV1 {
    pub(super) fn into_retirement(self) -> ReceiverPublicationRetirementV1 {
        self.retirement
    }
}

impl ReceiverClaimRetirementV1 {
    pub(crate) fn into_parts(self) -> (io::Result<()>, Option<RetiredReceiverPublicationV1>) {
        (self.result, self.retired_publication)
    }
}

impl ReceiverRegistryV1 {
    pub(crate) fn new(socket: &ManagedSocket) -> Self {
        Self {
            slot: ReceiverSlot {
                unclaimed_receiver: Some(ManagedReceiver::new(socket)),
                pending_worker_publication: None,
                socket: socket.clone(),
                owner: None,
                generation: 1,
            },
        }
    }

    pub(crate) fn retire_control_plane(self) -> io::Result<()> {
        let ReceiverSlot {
            unclaimed_receiver,
            pending_worker_publication,
            socket,
            owner: _,
            generation: _,
        } = self.slot;
        let mut result = Ok(());
        if let Some(receiver) = unclaimed_receiver {
            receiver.terminal_release();
        }
        if let Some(publication) = pending_worker_publication {
            result = publication.retire_control_plane();
        }
        socket.terminal_release();
        result
    }

    pub(crate) fn claim(&mut self, owner: usize) -> io::Result<ReceiverClaimV1> {
        if self.slot.owner.is_some() || self.slot.pending_worker_publication.is_some() {
            return Err(io::Error::other("receiver is already owned or publishing"));
        }
        let receiver = self
            .slot
            .unclaimed_receiver
            .take()
            .ok_or_else(|| io::Error::other("receiver registry lost its unclaimed owner"))?;
        let resource = ReceiverWorkerResourceV1::prepare(receiver, owner)?;
        self.slot.owner = Some(owner);
        Ok(ReceiverClaimV1 {
            resource: Some(resource),
            generation: self.slot.generation,
            armed: true,
        })
    }

    pub(super) fn publish_socket(
        &mut self,
        socket: &ManagedSocket,
    ) -> io::Result<PublishedReceiverV1> {
        let staged = self.stage_replacement(socket)?;
        self.bind_staged_publication(socket, staged).execute()
    }

    pub(super) fn stage_replacement(
        &mut self,
        socket: &ManagedSocket,
    ) -> io::Result<StagedReceiverV1> {
        if self.slot.pending_worker_publication.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "receiver replacement is already pending worker publication",
            ));
        }
        let expected_generation = self.slot.generation;
        let resource = match self.slot.owner {
            Some(owner) => StagedReceiverResourceV1::Worker {
                resource: ReceiverWorkerResourceV1::prepare(ManagedReceiver::new(socket), owner)?,
                expected_generation,
            },
            None => StagedReceiverResourceV1::Unclaimed {
                receiver: ManagedReceiver::new(socket),
                expected_generation,
            },
        };
        Ok(StagedReceiverV1 { resource })
    }

    pub(super) fn bind_staged_publication<'registry>(
        &'registry mut self,
        socket: &ManagedSocket,
        staged: StagedReceiverV1,
    ) -> BoundStagedReceiverPublicationV1<'registry> {
        BoundStagedReceiverPublicationV1 {
            registry: self,
            staged: std::mem::ManuallyDrop::new(staged),
            staged_socket: std::mem::ManuallyDrop::new(socket.clone()),
        }
    }

    pub(super) fn take_worker_publication(&mut self) -> Option<PreparedReceiverPublicationV1> {
        self.slot.pending_worker_publication.take()
    }

    pub(super) fn precheck_publication(&mut self) -> io::Result<()> {
        if self.slot.pending_worker_publication.is_some() {
            Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "receiver worker publication is pending",
            ))
        } else if self.slot.generation == u64::MAX {
            Err(io::Error::other("receiver generation exhausted"))
        } else {
            Ok(())
        }
    }

    #[cfg(all(test, not(miri)))]
    pub(crate) const fn generation(&self) -> io::Result<u64> {
        Ok(self.slot.generation)
    }
}

impl BoundStagedReceiverPublicationV1<'_> {
    #[doc = "pkthere-allocation-owner|allocation-hot-net-sock-mgr-boundstagedreceiverpublication-execute|hot"]
    pub(super) fn execute(self) -> io::Result<PublishedReceiverV1> {
        let Self {
            registry,
            staged,
            staged_socket,
        } = self;
        macro_rules! reject {
            ($error:expr) => {{
                let retirement = std::mem::ManuallyDrop::into_inner(staged).retire_control_plane();
                std::mem::ManuallyDrop::into_inner(staged_socket).terminal_release();
                return retirement.and(Err($error));
            }};
        }
        let same_descriptor = registry.slot.socket.same_descriptor(&staged_socket);
        let expected_generation = match &staged.resource {
            StagedReceiverResourceV1::Unclaimed {
                expected_generation,
                ..
            }
            | StagedReceiverResourceV1::Worker {
                expected_generation,
                ..
            } => *expected_generation,
        };
        if expected_generation != registry.slot.generation {
            reject!(io::Error::from(io::ErrorKind::WouldBlock));
        }

        let mut retirement = ReceiverPublicationRetirementV1 {
            unclaimed_receiver: None,
            registry_socket: None,
            unused_staged_resource: None,
            unused_staged_socket: None,
        };
        if same_descriptor {
            retirement.unused_staged_socket =
                Some(std::mem::ManuallyDrop::into_inner(staged_socket));
            match std::mem::ManuallyDrop::into_inner(staged).resource {
                StagedReceiverResourceV1::Unclaimed { receiver, .. } => {
                    retirement.unclaimed_receiver = Some(receiver);
                }
                StagedReceiverResourceV1::Worker { resource, .. } => {
                    retirement.unused_staged_resource = Some(resource);
                }
            }
            return Ok(PublishedReceiverV1 { retirement });
        }

        let generation = match registry.slot.generation.checked_add(1) {
            Some(generation) => generation,
            None => reject!(io::Error::from(io::ErrorKind::Other)),
        };
        match &staged.resource {
            StagedReceiverResourceV1::Unclaimed { .. } if registry.slot.owner.is_some() => {
                reject!(io::Error::from(io::ErrorKind::WouldBlock));
            }
            StagedReceiverResourceV1::Worker { .. }
                if registry.slot.owner.is_none()
                    || registry.slot.pending_worker_publication.is_some() =>
            {
                reject!(io::Error::from(io::ErrorKind::WouldBlock));
            }
            _ => {}
        }
        match std::mem::ManuallyDrop::into_inner(staged).resource {
            StagedReceiverResourceV1::Unclaimed { receiver, .. } => {
                retirement.unclaimed_receiver = registry.slot.unclaimed_receiver.replace(receiver);
            }
            StagedReceiverResourceV1::Worker { resource, .. } => {
                registry.slot.pending_worker_publication = Some(PreparedReceiverPublicationV1 {
                    generation,
                    resource,
                });
            }
        }
        retirement.registry_socket = Some(std::mem::replace(
            &mut registry.slot.socket,
            std::mem::ManuallyDrop::into_inner(staged_socket),
        ));
        registry.slot.generation = generation;
        Ok(PublishedReceiverV1 { retirement })
    }
}

impl ReceiverClaimV1 {
    pub(crate) fn activate(mut self) -> io::Result<ActivatedReceiverClaimV1> {
        if self.resource.is_none() {
            // There is no physical owner left to retire. Disarm the lexical
            // abandonment latch before returning the typed activation error;
            // an ordinary rejected activation is not an unwind abandonment.
            self.armed = false;
            return Err(io::Error::other("receiver ownership was already retired"));
        }
        Ok(ActivatedReceiverClaimV1 { claim: self })
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.generation
    }
}

impl ActivatedReceiverClaimV1 {
    fn resource(&self) -> io::Result<&ReceiverWorkerResourceV1> {
        self.claim
            .resource
            .as_ref()
            .ok_or_else(|| io::Error::other("receiver ownership was retired"))
    }

    fn resource_mut(&mut self) -> io::Result<&mut ReceiverWorkerResourceV1> {
        self.claim
            .resource
            .as_mut()
            .ok_or_else(|| io::Error::other("receiver ownership was retired"))
    }

    pub(crate) fn topology_epoch(&self) -> u64 {
        self.resource()
            .map_or(0, ReceiverWorkerResourceV1::topology_epoch)
    }

    pub(crate) fn prepare_for_flow_admission(&mut self) -> io::Result<PreparedReceiverClaimV1> {
        self.resource()?;
        Ok(PreparedReceiverClaimV1 {
            generation: self.claim.generation,
        })
    }

    pub(crate) fn wait_until_readable_or_wake(
        &mut self,
        prepared: PreparedReceiverClaimV1,
        wake: &std::net::UdpSocket,
        timeout: Duration,
    ) -> io::Result<ManagedReadinessObservationV1<'_>> {
        if prepared.generation != self.claim.generation {
            return Err(io::Error::new(
                io::ErrorKind::WouldBlock,
                "receiver publication changed after admission preparation",
            ));
        }
        self.resource_mut()?.wait_for_readiness(wake, timeout)
    }

    pub(crate) const fn generation(&self) -> u64 {
        self.claim.generation()
    }

    pub(in crate::net) fn wait_advisory_until(
        &mut self,
        wake: &std::net::UdpSocket,
        deadline: Instant,
    ) -> io::Result<()> {
        let resource = self.resource_mut()?;
        let observation = resource.receiver.wait_until_readable_or_wake_deadline(
            &mut resource.socket_io_owner,
            wake,
            deadline,
        )?;
        observation.release();
        Ok(())
    }

    pub(crate) fn install_publication(
        &mut self,
        publication: PreparedReceiverPublicationV1,
    ) -> RetiredReceiverPublicationV1 {
        if publication.generation <= self.claim.generation {
            fatal_invariant_or_shutdown_static(
                "receiver publication did not advance its physical generation",
            );
        }
        let old = self
            .claim
            .resource
            .replace(publication.resource)
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "receiver publication lost its installed physical owner",
                )
            });
        self.claim.generation = publication.generation;
        RetiredReceiverPublicationV1 { resource: old }
    }

    pub(crate) fn retire(self) -> ReceiverClaimRetirementV1 {
        retire_receiver_claim(self.claim)
    }
}

fn retire_receiver_claim(mut claim: ReceiverClaimV1) -> ReceiverClaimRetirementV1 {
    let retired_publication = claim
        .resource
        .take()
        .map(|resource| RetiredReceiverPublicationV1 { resource });
    claim.armed = false;
    ReceiverClaimRetirementV1 {
        result: Ok(()),
        retired_publication,
    }
}

impl Drop for ReceiverClaimV1 {
    #[doc = "pkthere-allocation-owner|receiver-claim-v1|drop"]
    fn drop(&mut self) {
        if self.armed {
            #[cfg(not(test))]
            latch_emergency_failure_code(receiver_claim_emergency_failure_code(1));
        }
    }
}
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod receiver_slot_loom {
    #![cfg(all(test, loom, not(miri), not(target_env = "musl")))]

    use super::{ReceiverRegistryV1, ReceiverRole};
    use crate::net::managed_socket::ManagedSocket;
    use loom::sync::Arc;
    use loom::sync::Mutex;
    use loom::sync::atomic::{AtomicUsize, Ordering};
    use pkthere_socket_policy::v1::{PeerVerification, SocketRole};
    use socket2::{Domain, Protocol, Socket, Type};

    const MODELED_RECEIVER_STACK_BYTES: usize = 1 << 20;

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    fn receiver_model(body: fn()) {
        loom::model(move || {
            let result = loom::thread::Builder::new()
                .stack_size(MODELED_RECEIVER_STACK_BYTES)
                .spawn(body)
                .expect("spawn concrete receiver model owner")
                .join();
            if let Err(panic) = result {
                std::panic::resume_unwind(panic);
            }
        });
    }

    fn socket(role: ReceiverRole, generation: u64) -> ManagedSocket {
        let socket = ManagedSocket::from_unconnected(
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .expect("create modeled receiver socket"),
            PeerVerification::RequirePeerAddr,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        )
        .expect("wrap modeled receiver socket");
        socket
            .configure_worker_io_lanes(2)
            .expect("configure modeled descriptor lanes");
        socket
            .bind_authority_identity(
                match role {
                    ReceiverRole::Listener => SocketRole::Listener,
                    ReceiverRole::Upstream => SocketRole::Upstream,
                },
                0,
                generation,
                false,
            )
            .expect("bind modeled receiver identity");
        socket
    }

    fn retire_claim(claim: super::ActivatedReceiverClaimV1) {
        let (result, retired) = claim.retire().into_parts();
        result.expect("retire modeled receiver claim");
        retired
            .expect("claim retirement returns its physical owner")
            .retire_control_plane()
            .expect("retire modeled receiver resource");
    }

    #[test]
    #[doc = "pkthere-evidence|receiver-registry-competing-staged-publications|WORKER-SEND-PUBLICATION-001|production-core|loom|net::sock_mgr::receiver_slot::receiver_slot_loom::production_receiver_registry_gives_competing_staged_publications_one_winner"]
    fn production_receiver_registry_gives_competing_staged_publications_one_winner() {
        receiver_model(|| {
            let first = socket(ReceiverRole::Upstream, 1);
            let second = socket(ReceiverRole::Upstream, 2);
            let third = socket(ReceiverRole::Upstream, 3);
            let mut registry = ReceiverRegistryV1::new(&first);
            let claim = registry
                .claim(0)
                .expect("claim initial physical receiver")
                .activate()
                .expect("activate initial physical receiver");

            // Both transactions bind their physical receiver before either one
            // advances the registry generation. The production transaction must
            // revalidate that exact generation while holding the registry owner.
            let second_staged = registry
                .stage_replacement(&second)
                .expect("stage second receiver");
            let third_staged = registry
                .stage_replacement(&third)
                .expect("stage third receiver");
            let registry = Arc::new(Mutex::new(registry));
            let publications = Arc::new(AtomicUsize::new(0));

            let second_registry = Arc::clone(&registry);
            let second_publications = Arc::clone(&publications);
            let second_actor = loom::thread::Builder::new()
                .stack_size(MODELED_RECEIVER_STACK_BYTES)
                .spawn(move || {
                    let result = second_registry
                        .lock()
                        .expect("lock second publication")
                        .bind_staged_publication(&second, second_staged)
                        .execute();
                    second.terminal_release();
                    if let Ok(published) = result {
                        second_publications.fetch_add(1, Ordering::Relaxed);
                        published
                            .into_retirement()
                            .retire_control_plane()
                            .expect("retire second displaced owners");
                    }
                })
                .expect("spawn second receiver publication");

            let third_registry = Arc::clone(&registry);
            let third_publications = Arc::clone(&publications);
            let third_actor = loom::thread::Builder::new()
                .stack_size(MODELED_RECEIVER_STACK_BYTES)
                .spawn(move || {
                    let result = third_registry
                        .lock()
                        .expect("lock third publication")
                        .bind_staged_publication(&third, third_staged)
                        .execute();
                    third.terminal_release();
                    if let Ok(published) = result {
                        third_publications.fetch_add(1, Ordering::Relaxed);
                        published
                            .into_retirement()
                            .retire_control_plane()
                            .expect("retire third displaced owners");
                    }
                })
                .expect("spawn third receiver publication");

            second_actor.join().expect("second publication actor");
            third_actor.join().expect("third publication actor");
            assert_eq!(
                publications.load(Ordering::Relaxed),
                1,
                "one registry generation must admit exactly one staged receiver"
            );

            let registry = match Arc::try_unwrap(registry) {
                Ok(registry) => registry,
                Err(_) => panic!("publication actors retained registry"),
            }
            .into_inner()
            .expect("recover receiver registry");
            let mut registry = registry;
            registry
                .take_worker_publication()
                .expect("winning publication retains one physical receiver")
                .retire_control_plane()
                .expect("retire unused winning publication");
            retire_claim(claim);
            registry
                .retire_control_plane()
                .expect("retire modeled registry");
            first.terminal_release();
        });
    }

    #[test]
    #[should_panic(expected = "weakened staged publication overwrote an occupied receiver slot")]
    #[doc = "pkthere-evidence|receiver-registry-competing-staged-weakened|WORKER-SEND-PUBLICATION-001|negative-control|loom|net::sock_mgr::receiver_slot::receiver_slot_loom::weakened_receiver_registry_without_generation_revalidation_overwrites_pending_owner"]
    fn weakened_receiver_registry_without_generation_revalidation_overwrites_pending_owner() {
        loom::model(|| {
            let pending = Arc::new(AtomicUsize::new(0));
            let first = Arc::clone(&pending);
            let second = Arc::clone(&pending);
            let first_actor = loom::thread::spawn(move || {
                // A split precheck observed the slot before this actor ran. A raw
                // store models publishing later without the production core's
                // generation-and-pending revalidation.
                first.store(1, Ordering::Relaxed);
            });
            let second_actor = loom::thread::spawn(move || {
                second.store(2, Ordering::Relaxed);
            });
            first_actor.join().expect("first weakened publication");
            second_actor.join().expect("second weakened publication");
            assert_eq!(
                pending.load(Ordering::Relaxed),
                1,
                "weakened staged publication overwrote an occupied receiver slot"
            );
        });
    }
}
#[cfg(all(test, not(miri)))]
mod receiver_slot_unit_tests {
    use super::{ReceiverRegistryV1, ReceiverRole};
    use crate::allocation_test_support::count_allocations;
    use crate::net::managed_socket::ManagedSocket;
    use pkthere_socket_policy::v1::{PeerVerification, SocketRole};
    use socket2::{Domain, Protocol, Socket, Type};
    use std::net::UdpSocket;
    use std::time::Duration;

    fn socket(role: ReceiverRole, generation: u64) -> ManagedSocket {
        let socket = ManagedSocket::from_unconnected(
            Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))
                .expect("create receiver-slot socket"),
            PeerVerification::RequirePeerAddr,
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        )
        .expect("wrap receiver-slot socket");
        socket
            .configure_worker_io_lanes(16)
            .expect("configure receiver-slot descriptor owner lane");
        socket
            .bind_authority_identity(
                match role {
                    ReceiverRole::Listener => SocketRole::Listener,
                    ReceiverRole::Upstream => SocketRole::Upstream,
                },
                0,
                generation,
                false,
            )
            .expect("bind receiver-slot descriptor generation");
        socket
    }

    fn activated_claim(
        registry: &mut ReceiverRegistryV1,
        owner: usize,
    ) -> super::ActivatedReceiverClaimV1 {
        registry
            .claim(owner)
            .expect("claim receiver")
            .activate()
            .expect("activate receiver")
    }

    fn retire_claim(claim: super::ActivatedReceiverClaimV1) {
        let (result, retired) = claim.retire().into_parts();
        result.expect("retire receive owner");
        retired
            .expect("retirement transfers physical receive resource")
            .retire_control_plane()
            .expect("control plane retires physical receive resource");
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|receiver-claim-v1|drop"]
    fn armed_receiver_claim_drop_is_allocation_free_and_retains_physical_ownership() {
        let first = socket(ReceiverRole::Listener, 1);
        let mut registry = ReceiverRegistryV1::new(&first);
        let claim: super::ReceiverClaimV1 = registry.claim(7).expect("claim physical receiver");

        let ((), allocations) = count_allocations(|| drop(claim));
        assert_eq!(allocations, 0, "receiver claim Drop allocated");
        assert!(
            registry.claim(8).is_err(),
            "armed Drop returned the exact physical owner through normal cleanup"
        );
    }

    #[test]
    #[doc = "pkthere-evidence|receiver-unified-publication-native|WORKER-SEND-PUBLICATION-001|production-core|native|net::sock_mgr::receiver_slot::receiver_slot_unit_tests::receiver_replacement_is_inert_until_the_outer_worker_transaction_installs_it"]
    fn receiver_replacement_is_inert_until_the_outer_worker_transaction_installs_it() {
        let first = socket(ReceiverRole::Listener, 1);
        let mut registry = ReceiverRegistryV1::new(&first);
        let mut claim = activated_claim(&mut registry, 7);
        let old_prepared = claim
            .prepare_for_flow_admission()
            .expect("prepare initial receiver");

        let second = socket(ReceiverRole::Listener, 2);
        registry
            .publish_socket(&second)
            .expect("stage replacement in control-plane registry")
            .into_retirement()
            .retire_control_plane()
            .expect("retire registry-only resources");
        assert_eq!(claim.generation(), 1, "staging cannot mutate the worker");

        let publication = registry
            .take_worker_publication()
            .expect("outer worker publication receives the staged physical owner");
        let retired = claim.install_publication(publication);
        assert_eq!(claim.generation(), 2);
        retired
            .retire_control_plane()
            .expect("ACK retirement owns the old receiver");

        let wake = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).expect("bind wake socket");
        let error = match claim.wait_until_readable_or_wake(old_prepared, &wake, Duration::ZERO) {
            Ok(_) => panic!("a pre-publication admission token must be stale"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        retire_claim(claim);
    }

    #[test]
    fn receiver_registry_rejects_a_second_owner_and_pending_replacement() {
        let first = socket(ReceiverRole::Upstream, 1);
        let mut registry = ReceiverRegistryV1::new(&first);
        let claim = activated_claim(&mut registry, 3);
        assert!(registry.claim(4).is_err());

        registry
            .publish_socket(&socket(ReceiverRole::Upstream, 2))
            .expect("stage one worker replacement")
            .into_retirement()
            .retire_control_plane()
            .expect("retire registry resources");
        assert!(
            registry
                .publish_socket(&socket(ReceiverRole::Upstream, 3))
                .is_err(),
            "a second physical receiver cannot overtake the pending outer publication"
        );
        registry
            .take_worker_publication()
            .expect("recover pending prepared receiver")
            .retire_control_plane()
            .expect("retire unused prepared receiver");
        retire_claim(claim);
    }

    #[test]
    fn unclaimed_receiver_publication_keeps_only_the_latest_physical_owner() {
        let mut registry = ReceiverRegistryV1::new(&socket(ReceiverRole::Listener, 1));
        for generation in [2, 3] {
            registry
                .publish_socket(&socket(ReceiverRole::Listener, generation))
                .expect("publish unclaimed replacement")
                .into_retirement()
                .retire_control_plane()
                .expect("retire previous unclaimed owner");
        }
        let claim = activated_claim(&mut registry, 5);
        assert_eq!(claim.generation(), 3);
        retire_claim(claim);
    }

    #[test]
    #[doc = "pkthere-allocation-evidence|allocation-hot-net-sock-mgr-boundstagedreceiverpublication-execute|invoke"]
    fn stale_staged_receiver_rejection_retires_both_physical_owners_without_allocation() {
        let first = socket(ReceiverRole::Listener, 1);
        let second = socket(ReceiverRole::Listener, 2);
        let third = socket(ReceiverRole::Listener, 3);
        let mut registry = ReceiverRegistryV1::new(&first);
        let stale = registry
            .stage_replacement(&second)
            .expect("stage receiver against first generation");
        registry
            .publish_socket(&third)
            .expect("publish successor generation")
            .into_retirement()
            .retire_control_plane()
            .expect("retire displaced first generation");

        let (result, allocations) =
            count_allocations(|| registry.bind_staged_publication(&second, stale).execute());
        let error = result.expect_err("stale staged receiver must fail closed");
        assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(allocations, 0, "stale receiver terminal allocated");

        let claim = activated_claim(&mut registry, 5);
        assert_eq!(claim.generation(), 2);
        retire_claim(claim);
    }
}
