use crate::authority::AtomicProtocolId::FlowClaimOwnership;
use crate::authority::AuthorityAtomic;
use crate::authority::EmergencyFailureLatch;
use crate::authority::clone_shared_owner;
use crate::authority::flow_claim_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::authority::tags::FlowClaimV1 as FlowClaimTagV1;
use crate::cli::MAX_WORKER_PAIRS;
use crate::flow_key::ClientFlowKey;
use crate::flow_state::FlowAuthorityState;
use crate::runtime_support::fatal_invariant_or_shutdown;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use crate::runtime_support::publish_process_fatal_static;
use std::mem::ManuallyDrop;
use std::num::NonZeroU64;
use std::sync::Arc;

mod core;
use core::{FlowClaimOwnershipV1, MAX_CLAIM_GENERATION, reserve_flow_claim};
#[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
mod core_loom;
#[cfg(test)]
pub(crate) mod test_support {
    use crate::flow_claim::ClaimReleaseContext;
    pub(crate) fn bind_installation<'session>(
        destination: &'session mut Option<super::CommittedFlowClaimV1>,
        expected_flow: super::ClientFlowKey,
    ) -> super::FlowClaimInstallationPermitV1<'session> {
        super::FlowClaimInstallationPermitV1 {
            authority: None,
            test_destination: Some(destination),
            test_expected_flow: Some(expected_flow),
        }
    }

    pub(crate) fn cancel(mut claim: super::FlowClaimV1) {
        let token = claim.take_token();
        token.release_exact(ClaimReleaseContext::PreparedCancellation);
        drop(token);
    }
}

const FLOW_CLAIM_ABANDONED_REASON: u8 = 1;
const FLOW_CLAIM_OWNERSHIP_LOST_REASON: u8 = 2;

struct ClaimRecord {
    flow: ClientFlowKey,
    worker_pair_id: usize,
    generation: NonZeroU64,
    slot: usize,
}

type ClaimOwnership =
    FlowClaimOwnershipV1<AuthorityAtomic<FlowClaimTagV1, std::sync::atomic::AtomicU64>>;

#[derive(Clone, Copy)]
enum ClaimReleaseContext {
    #[cfg(test)]
    PreparedCancellation,
    ManagerCompleted,
    ActiveReset,
}

struct ClaimState {
    claims: Vec<ClaimRecord>,
    next_generation: NonZeroU64,
}

struct FlowClaimLeaseArenaV1 {
    ownership: Box<[ClaimOwnership]>,
    emergency: EmergencyFailureLatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub(crate) struct FlowClaimWorkspaceDimensionsV1 {
    pub(crate) ownership_count: usize,
    pub(crate) claim_count: usize,
    pub(crate) reserved_bytes: usize,
}

pub(crate) const fn workspace_dimensions_v1() -> FlowClaimWorkspaceDimensionsV1 {
    let ownership_count = MAX_WORKER_PAIRS;
    let claim_count = MAX_WORKER_PAIRS;
    let reserved_bytes = std::mem::size_of::<FlowClaimTableV1>()
        .saturating_add(std::mem::size_of::<FlowClaimLeaseArenaV1>())
        .saturating_add(2_usize.saturating_mul(std::mem::size_of::<usize>()))
        .saturating_add(ownership_count.saturating_mul(std::mem::size_of::<ClaimOwnership>()))
        .saturating_add(claim_count.saturating_mul(std::mem::size_of::<ClaimRecord>()));
    FlowClaimWorkspaceDimensionsV1 {
        ownership_count,
        claim_count,
        reserved_bytes,
    }
}

fn emergency_abandon_claim(arena: &FlowClaimLeaseArenaV1, slot: usize, generation: NonZeroU64) {
    let code = if arena.ownership[slot]
        .abandon(generation.get())
        .unwrap_or(false)
    {
        flow_claim_emergency_failure_code(FLOW_CLAIM_ABANDONED_REASON)
    } else {
        flow_claim_emergency_failure_code(FLOW_CLAIM_OWNERSHIP_LOST_REASON)
    };
    arena.emergency.latch(code);
    #[cfg(not(test))]
    latch_emergency_failure_code(code);
}

fn release_claim_token(token: ClaimToken, context: ClaimReleaseContext) {
    token.release_exact(context);
    drop(token);
}

pub(crate) struct FlowClaimTableV1 {
    state: ClaimState,
    arena: Arc<FlowClaimLeaseArenaV1>,
}

#[must_use]
pub(crate) struct FlowClaimV1 {
    token: Option<ManuallyDrop<ClaimToken>>,
}

struct ClaimToken {
    arena: Arc<FlowClaimLeaseArenaV1>,
    flow: ClientFlowKey,
    worker_pair_id: usize,
    generation: NonZeroU64,
    slot: usize,
}

enum ManagerClaimTransactionState {
    Unclaimed,
    LoanedForPublication,
}

#[must_use]
pub(crate) struct FlowClaimManagerTransactionV1 {
    state: Option<ManagerClaimTransactionState>,
    active_claim: ManuallyDrop<Option<CommittedFlowClaimV1>>,
}

/// One-shot custody for publishing the exact claim held by a manager
/// transaction. The underlying claim slot is never exposed, so manager code
/// cannot pair flow visibility with an arbitrary `CommittedFlowClaimV1`.
#[must_use = "the bound manager claim must be published by the exact flow transaction"]
pub(crate) struct FlowClaimPublicationPermitV1 {
    transaction: Option<ManuallyDrop<FlowClaimManagerTransactionV1>>,
}

#[must_use = "published manager claim evidence must reach terminal verification"]
pub(crate) struct PublishedFlowClaimManagerTransactionV1 {
    transaction: Option<ManuallyDrop<FlowClaimManagerTransactionV1>>,
}

#[must_use = "the packet-bound claim and its publication evidence must install together"]
pub(crate) struct FlowClaimPublicationBundleV1 {
    claim: ManuallyDrop<Option<CommittedFlowClaimV1>>,
    publication: Option<ManuallyDrop<PublishedFlowClaimManagerTransactionV1>>,
}

#[must_use = "the exact active-session authority must consume its bound publication bundle"]
#[doc = "pkthere-semantic-classification|consuming-transaction"]
pub(crate) struct FlowClaimInstallationPermitV1<'session> {
    authority: Option<&'session mut FlowAuthorityState>,
    #[cfg(test)]
    test_destination: Option<&'session mut Option<CommittedFlowClaimV1>>,
    #[cfg(test)]
    test_expected_flow: Option<ClientFlowKey>,
}

#[must_use = "sealed claim installation evidence must enter its exact session permit"]
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
pub(crate) struct BoundFlowClaimInstallationV1 {
    claim: Option<CommittedFlowClaimV1>,
}

impl BoundFlowClaimInstallationV1 {
    pub(crate) fn into_claim(self) -> Option<CommittedFlowClaimV1> {
        self.claim
    }
}

impl<'session> FlowClaimInstallationPermitV1<'session> {
    pub(crate) fn from_session_authority(authority: &'session mut FlowAuthorityState) -> Self {
        Self {
            authority: Some(authority),
            #[cfg(test)]
            test_destination: None,
            #[cfg(test)]
            test_expected_flow: None,
        }
    }
}

#[must_use]
pub(crate) struct CommittedFlowClaimV1 {
    token: Option<ManuallyDrop<ClaimToken>>,
}

impl FlowClaimTableV1 {
    pub fn new() -> Self {
        let ownership = (0..MAX_WORKER_PAIRS)
            .map(|_| FlowClaimOwnershipV1 {
                state: AuthorityAtomic::new_u64(0, FlowClaimOwnership),
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        Self {
            state: ClaimState {
                claims: Vec::with_capacity(MAX_WORKER_PAIRS),
                next_generation: NonZeroU64::MIN,
            },
            arena: Arc::new(FlowClaimLeaseArenaV1 {
                ownership,
                emergency: EmergencyFailureLatch::new(),
            }),
        }
    }

    #[cfg(test)]
    pub(crate) fn workspace_capacities_for_test(&self) -> (usize, usize) {
        (self.arena.ownership.len(), self.state.claims.capacity())
    }

    pub fn try_claim(
        &mut self,
        flow: ClientFlowKey,
        worker_pair_id: usize,
    ) -> Result<FlowClaimV1, ()> {
        self.reap_released();
        let ownership = self.arena.ownership.get(worker_pair_id).ok_or(())?;
        if self.state.claims.iter().any(|claim| claim.flow == flow) {
            return Err(());
        }
        let generation = self.state.next_generation;
        if generation.get() > MAX_CLAIM_GENERATION {
            fatal_invariant_or_shutdown(format_args!("flow claim generation exhausted"));
        }
        self.state.next_generation =
            NonZeroU64::new(generation.get().checked_add(1).unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!("flow claim generation exhausted"))
            }))
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!("flow claim generation became zero"))
            });
        if reserve_flow_claim(ownership, generation.get()).is_err() {
            return Err(());
        }
        if self.state.claims.len() == self.state.claims.capacity() {
            fatal_invariant_or_shutdown_static(
                "flow claim table exhausted its fixed startup capacity",
            );
        }
        self.state.claims.push(ClaimRecord {
            flow,
            worker_pair_id,
            generation,
            slot: worker_pair_id,
        });
        Ok(FlowClaimV1 {
            token: Some(ManuallyDrop::new(ClaimToken {
                arena: clone_shared_owner(&self.arena),
                flow,
                worker_pair_id,
                generation,
                slot: worker_pair_id,
            })),
        })
    }

    fn reap_released(&mut self) {
        self.state.claims.retain(|claim| {
            let ownership = &self.arena.ownership[claim.slot];
            if ownership.is_vacant() {
                return false;
            }
            if claim.worker_pair_id != claim.slot
                || ownership.generation() != Some(claim.generation.get())
            {
                fatal_invariant_or_shutdown_static(
                    "flow claim index disagrees with its generation-tagged lease arena",
                );
            }
            true
        });
    }

    #[cfg(test)]
    fn emergency_failure(&self) -> (u64, u64) {
        self.arena.emergency.load()
    }
}

impl FlowClaimV1 {
    #[cfg(test)]
    pub(crate) fn generation(&self) -> NonZeroU64 {
        self.token
            .as_ref()
            .unwrap_or_else(|| {
                fatal_invariant_or_shutdown(format_args!(
                    "flow claim token was consumed out of order"
                ))
            })
            .generation
    }

    fn token_ref(&self) -> &ClaimToken {
        self.token.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!("flow claim token was consumed out of order"))
        })
    }

    fn take_token(&mut self) -> ClaimToken {
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!(
                "flow claim token was consumed more than once"
            ))
        });
        ManuallyDrop::into_inner(token)
    }
}

impl ClaimToken {
    fn ownership(&self) -> &ClaimOwnership {
        &self.arena.ownership[self.slot]
    }

    fn release_exact(&self, context: ClaimReleaseContext) {
        if self.worker_pair_id != self.slot {
            fatal_invariant_or_shutdown_static("flow claim token lost its worker-slot identity");
        }
        let _flow_identity = self.flow;
        let result = match context {
            #[cfg(test)]
            ClaimReleaseContext::PreparedCancellation => self
                .ownership()
                .cancel_before_manager_core(self.generation.get()),
            ClaimReleaseContext::ManagerCompleted => self
                .ownership()
                .release_after_manager_failure_core(self.generation.get()),
            ClaimReleaseContext::ActiveReset => {
                self.ownership().release_active_core(self.generation.get())
            }
        };
        if !result.unwrap_or_else(|error| {
            fatal_invariant_or_shutdown(format_args!("flow claim release failed: {error:?}"))
        }) {
            fatal_invariant_or_shutdown_static(
                "flow claim release lost its generation-tagged lease",
            );
        }
    }

    fn latch_abandonment(&self) {
        self.arena
            .emergency
            .latch(flow_claim_emergency_failure_code(
                FLOW_CLAIM_ABANDONED_REASON,
            ));
    }
}

impl Drop for FlowClaimV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-flowclaim-drop|drop"]
    fn drop(&mut self) {
        if let Some(token) = &self.token {
            token.latch_abandonment();
        }
    }
}

impl FlowClaimManagerTransactionV1 {
    pub(crate) fn new(claim: Option<FlowClaimV1>) -> Self {
        let Some(mut claim) = claim else {
            return Self {
                state: Some(ManagerClaimTransactionState::Unclaimed),
                active_claim: ManuallyDrop::new(None),
            };
        };
        {
            let token = claim.token_ref();
            // The table is the sole control-plane owner at this transition.
            // Preparation is completed before the token is detached into the
            // generation-tagged lease arena.
            token
                .ownership()
                .prepare_for_manager_core(token.generation.get())
                .unwrap_or_else(|error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "flow claim ownership changed before commit: {error:?}"
                    ))
                });
        }
        {
            let token = claim.token_ref();
            token
                .ownership()
                .enter_manager_core(token.generation.get())
                .unwrap_or_else(|error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "flow claim could not enter manager phase: {error:?}"
                    ))
                });
        }
        let token = claim.take_token();
        let state = ManagerClaimTransactionState::LoanedForPublication;
        Self {
            state: Some(state),
            active_claim: ManuallyDrop::new(Some(CommittedFlowClaimV1 {
                token: Some(ManuallyDrop::new(token)),
            })),
        }
    }

    pub(crate) fn into_publication_permit(self) -> FlowClaimPublicationPermitV1 {
        FlowClaimPublicationPermitV1 {
            transaction: Some(ManuallyDrop::new(self)),
        }
    }

    fn take_active_claim(&mut self) -> Option<CommittedFlowClaimV1> {
        let active_claim = std::mem::replace(&mut self.active_claim, ManuallyDrop::new(None));
        ManuallyDrop::into_inner(active_claim)
    }

    fn finish_published(mut self) {
        let state = self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("manager claim transaction completed more than once")
        });
        let active_claim = self.take_active_claim();
        match state {
            ManagerClaimTransactionState::Unclaimed => {
                if active_claim.is_some() {
                    fatal_invariant_or_shutdown_static(
                        "unclaimed manager transaction acquired a flow claim",
                    );
                }
            }
            ManagerClaimTransactionState::LoanedForPublication => {
                if let Some(claim) = active_claim {
                    claim.latch_abandonment();
                    publish_process_fatal_static(
                        "published manager transaction retained its exact flow claim",
                    );
                }
            }
        }
    }

    fn finish_rejected(mut self) {
        let state = self.state.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static("manager claim transaction completed more than once")
        });
        let active_claim = self.take_active_claim();
        match state {
            ManagerClaimTransactionState::Unclaimed => {
                if active_claim.is_some() {
                    fatal_invariant_or_shutdown_static(
                        "unclaimed manager transaction acquired a flow claim",
                    );
                }
            }
            ManagerClaimTransactionState::LoanedForPublication => {
                if let Some(claim) = active_claim {
                    claim.release_after_manager_failure();
                } else {
                    #[cfg(not(test))]
                    latch_emergency_failure_code(flow_claim_emergency_failure_code(
                        FLOW_CLAIM_OWNERSHIP_LOST_REASON,
                    ));
                }
            }
        }
    }

    pub(crate) fn terminalize_establishment_rejection(self) {
        self.finish_rejected();
    }
}

impl FlowClaimPublicationPermitV1 {
    pub(crate) fn publish(mut self) -> FlowClaimPublicationBundleV1 {
        let mut transaction =
            ManuallyDrop::into_inner(self.transaction.take().unwrap_or_else(|| {
                fatal_invariant_or_shutdown_static(
                    "flow claim publication permit was consumed more than once",
                )
            }));
        if let Some(claim) = transaction.active_claim.as_mut() {
            claim.activate_for_publication();
        }
        let claim = transaction.take_active_claim();
        FlowClaimPublicationBundleV1 {
            claim: ManuallyDrop::new(claim),
            publication: Some(ManuallyDrop::new(PublishedFlowClaimManagerTransactionV1 {
                transaction: Some(ManuallyDrop::new(transaction)),
            })),
        }
    }
}

impl FlowClaimPublicationBundleV1 {
    pub(crate) fn install_into(
        mut self,
        destination: FlowClaimInstallationPermitV1<'_>,
    ) -> PublishedFlowClaimManagerTransactionV1 {
        if self.publication.is_none() {
            fatal_invariant_or_shutdown_static(
                "flow claim publication bundle lost its terminal evidence",
            );
        }
        let claim = std::mem::replace(&mut self.claim, ManuallyDrop::new(None));
        let claim = ManuallyDrop::into_inner(claim);
        if let Some(authority) = destination.authority {
            authority.install_bound_flow_claim(BoundFlowClaimInstallationV1 { claim });
        } else {
            #[cfg(test)]
            {
                let Some(expected_flow) = destination.test_expected_flow else {
                    fatal_invariant_or_shutdown_static(
                        "test flow claim installation permit lost its expected flow identity",
                    );
                };
                if let Some(claim) = &claim
                    && claim.bound_flow() != expected_flow
                {
                    fatal_invariant_or_shutdown_static(
                        "flow claim publication destination identity mismatch",
                    );
                }
                let Some(slot) = destination.test_destination else {
                    fatal_invariant_or_shutdown_static(
                        "test flow claim installation permit lost its destination slot",
                    );
                };
                if slot.is_some() {
                    fatal_invariant_or_shutdown_static(
                        "active flow claim would be replaced without release",
                    );
                }
                *slot = claim;
            }
            #[cfg(not(test))]
            fatal_invariant_or_shutdown_static(
                "flow claim installation permit lost its session authority",
            );
        }
        ManuallyDrop::into_inner(self.publication.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "flow claim publication bundle lost its terminal evidence",
            )
        }))
    }
}

impl PublishedFlowClaimManagerTransactionV1 {
    pub(crate) fn finish(mut self) {
        let transaction = ManuallyDrop::into_inner(self.transaction.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "published manager claim transaction was consumed more than once",
            )
        }));
        transaction.finish_published();
    }
}

impl Drop for FlowClaimPublicationPermitV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-flowclaimpublicationpermit-drop|drop"]
    fn drop(&mut self) {
        if let Some(transaction) = &self.transaction
            && let Some(claim) = &*transaction.active_claim
            && let Some(token) = &claim.token
        {
            token
                .arena
                .emergency
                .latch(flow_claim_emergency_failure_code(
                    FLOW_CLAIM_ABANDONED_REASON,
                ));
        }
    }
}

impl Drop for PublishedFlowClaimManagerTransactionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-publishedflowclaimmanagertransaction-drop|drop"]
    fn drop(&mut self) {
        if self.transaction.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_claim_emergency_failure_code(
                FLOW_CLAIM_OWNERSHIP_LOST_REASON,
            ));
        }
    }
}

impl Drop for FlowClaimPublicationBundleV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-flowclaimpublicationbundle-drop|drop"]
    fn drop(&mut self) {
        if let Some(claim) = &*self.claim
            && let Some(token) = &claim.token
        {
            token
                .arena
                .emergency
                .latch(flow_claim_emergency_failure_code(
                    FLOW_CLAIM_ABANDONED_REASON,
                ));
        }
        if self.publication.is_some() {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_claim_emergency_failure_code(
                FLOW_CLAIM_OWNERSHIP_LOST_REASON,
            ));
        }
    }
}

impl Drop for FlowClaimManagerTransactionV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-flowclaimmanagertransaction-drop|drop"]
    fn drop(&mut self) {
        if matches!(
            self.state,
            Some(ManagerClaimTransactionState::LoanedForPublication)
        ) && let Some(claim) = &*self.active_claim
            && let Some(token) = &claim.token
        {
            token
                .arena
                .emergency
                .latch(flow_claim_emergency_failure_code(
                    FLOW_CLAIM_ABANDONED_REASON,
                ));
        }
    }
}

impl CommittedFlowClaimV1 {
    pub(crate) fn bound_flow(&self) -> ClientFlowKey {
        self.token().flow
    }

    pub(crate) fn generation(&self) -> NonZeroU64 {
        self.token().generation
    }

    pub(crate) fn release_after_reset(mut self) {
        {
            let token = self.token();
            token.release_exact(ClaimReleaseContext::ActiveReset);
        }
        drop(self.take_token());
    }

    pub(crate) fn activate_for_publication(&mut self) {
        let token = self.token();
        token
            .ownership()
            .finish_manager_success_core(token.generation.get())
            .unwrap_or_else(|error| {
                fatal_invariant_or_shutdown(format_args!(
                    "flow claim manager success lost ownership: {error:?}"
                ))
            });
    }

    fn release_after_manager_failure(mut self) {
        {
            let token = self.token();
            token
                .ownership()
                .finish_manager_failure_core(token.generation.get())
                .unwrap_or_else(|error| {
                    fatal_invariant_or_shutdown(format_args!(
                        "flow claim manager failure lost ownership: {error:?}"
                    ))
                });
        }
        release_claim_token(self.take_token(), ClaimReleaseContext::ManagerCompleted);
    }

    fn latch_abandonment(mut self) {
        let token = self.take_token();
        emergency_abandon_claim(&token.arena, token.slot, token.generation);
    }

    fn token(&self) -> &ClaimToken {
        self.token.as_ref().unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!(
                "committed flow claim token was consumed out of order"
            ))
        })
    }

    fn take_token(&mut self) -> ClaimToken {
        let token = self.token.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown(format_args!(
                "committed flow claim token was consumed more than once"
            ))
        });
        ManuallyDrop::into_inner(token)
    }
}

impl Drop for CommittedFlowClaimV1 {
    #[doc = "pkthere-allocation-owner|allocation-drop-flow-claim-committedflowclaim-drop|drop"]
    fn drop(&mut self) {
        self.token
            .iter()
            .for_each(|token| token.latch_abandonment());
    }
}

#[cfg(test)]
mod tests;
