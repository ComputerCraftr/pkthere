use crate::atomic_core::AtomicU64Authority;

const PHASE_MASK: u64 = 0b111;
const VACANT: u64 = 0;
const RESERVED: u64 = 1;
const PRE_MANAGER: u64 = 2;
const MANAGER_ACTIVE: u64 = 3;
const POST_MANAGER: u64 = 4;
const ACTIVE: u64 = 5;
const ABANDONED: u64 = 6;
pub(super) const MAX_CLAIM_GENERATION: u64 = u64::MAX >> 3;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum ClaimOwnershipError {
    GenerationOutOfRange,
    Occupied,
    OwnershipLost,
}

pub(super) struct FlowClaimOwnershipV1<State> {
    pub(super) state: State,
}

pub(super) fn reserve_flow_claim<State>(
    core: &FlowClaimOwnershipV1<State>,
    generation: u64,
) -> Result<(), ClaimOwnershipError>
where
    State: AtomicU64Authority,
{
    core.reserve(generation)
}

impl<State> FlowClaimOwnershipV1<State>
where
    State: AtomicU64Authority,
{
    pub(super) fn reserve(&self, generation: u64) -> Result<(), ClaimOwnershipError> {
        let reserved = encode(generation, RESERVED)?;
        self.state
            .compare_acqrel(VACANT, reserved)
            .map(|_| ())
            .map_err(|_| ClaimOwnershipError::Occupied)
    }

    pub(super) fn prepare_for_manager_core(
        &self,
        generation: u64,
    ) -> Result<(), ClaimOwnershipError> {
        let reserved = encode(generation, RESERVED)?;
        let pending = encode(generation, PRE_MANAGER)?;
        self.state
            .compare_acqrel(reserved, pending)
            .map(|_| ())
            .map_err(|_| ClaimOwnershipError::OwnershipLost)
    }

    pub(super) fn enter_manager_core(&self, generation: u64) -> Result<(), ClaimOwnershipError> {
        self.transition(generation, PRE_MANAGER, MANAGER_ACTIVE)
    }

    pub(super) fn finish_manager_success_core(
        &self,
        generation: u64,
    ) -> Result<(), ClaimOwnershipError> {
        self.transition(generation, MANAGER_ACTIVE, ACTIVE)
    }

    pub(super) fn finish_manager_failure_core(
        &self,
        generation: u64,
    ) -> Result<(), ClaimOwnershipError> {
        self.transition(generation, MANAGER_ACTIVE, POST_MANAGER)
    }

    #[cfg(test)]
    pub(super) fn cancel_before_manager_core(
        &self,
        generation: u64,
    ) -> Result<bool, ClaimOwnershipError> {
        self.release_phase(generation, RESERVED)
    }

    pub(super) fn release_after_manager_failure_core(
        &self,
        generation: u64,
    ) -> Result<bool, ClaimOwnershipError> {
        self.release_phase(generation, POST_MANAGER)
    }

    pub(super) fn release_active_core(&self, generation: u64) -> Result<bool, ClaimOwnershipError> {
        self.release_phase(generation, ACTIVE)
    }

    /// Emergency cleanup is deliberately a single lock-free ownership
    /// transition. It cannot remove the table record, acquire an authority,
    /// allocate, format, log, wait, or invoke a callback.
    pub(super) fn abandon(&self, generation: u64) -> Result<bool, ClaimOwnershipError> {
        for phase in [RESERVED, PRE_MANAGER, MANAGER_ACTIVE, POST_MANAGER, ACTIVE] {
            let owned = encode(generation, phase)?;
            let abandoned = encode(generation, ABANDONED)?;
            match self.state.compare_release(owned, abandoned) {
                Ok(_) => return Ok(true),
                Err(observed) if generation_of(observed) != Some(generation) => return Ok(false),
                Err(_) => {}
            }
        }
        Err(ClaimOwnershipError::OwnershipLost)
    }

    fn transition(&self, generation: u64, from: u64, to: u64) -> Result<(), ClaimOwnershipError> {
        self.state
            .compare_acqrel(encode(generation, from)?, encode(generation, to)?)
            .map(|_| ())
            .map_err(|_| ClaimOwnershipError::OwnershipLost)
    }

    fn release_phase(&self, generation: u64, phase: u64) -> Result<bool, ClaimOwnershipError> {
        match self
            .state
            .compare_release(encode(generation, phase)?, VACANT)
        {
            Ok(_) => Ok(true),
            Err(observed) if generation_of(observed) != Some(generation) => Ok(false),
            Err(_) => Err(ClaimOwnershipError::OwnershipLost),
        }
    }

    pub(super) fn generation(&self) -> Option<u64> {
        generation_of(self.state.load_acquire())
    }

    pub(super) fn is_vacant(&self) -> bool {
        self.state.load_acquire() == VACANT
    }

    #[cfg(all(test, loom, not(miri), not(target_env = "musl")))]
    pub(super) fn is_abandoned(&self, generation: u64) -> bool {
        encode(generation, ABANDONED).is_ok_and(|expected| self.state.load_acquire() == expected)
    }
}

fn encode(generation: u64, phase: u64) -> Result<u64, ClaimOwnershipError> {
    if generation == 0 || generation > MAX_CLAIM_GENERATION {
        return Err(ClaimOwnershipError::GenerationOutOfRange);
    }
    Ok((generation << 3) | phase)
}

fn generation_of(state: u64) -> Option<u64> {
    let phase = state & PHASE_MASK;
    matches!(
        phase,
        RESERVED | PRE_MANAGER | MANAGER_ACTIVE | POST_MANAGER | ACTIVE | ABANDONED
    )
    .then_some(state >> 3)
}
