use super::{SessionBindingAtomicV1, SessionBindingLeaseV1};

/// A nonwrapping incarnation captured only while its binding is held. This is
/// not admission: a consumer must acquire and compare a fresh binding.
#[doc = "pkthere-semantic-classification|sealed-causal-evidence"]
#[must_use = "session incarnation evidence must be checked while its binding is held"]
pub(in crate::net::flow_state::icmp_sequence) struct SessionBindingIncarnationV1(u64);

impl<Atomic: SessionBindingAtomicV1> SessionBindingLeaseV1<'_, Atomic> {
    pub(in crate::net::flow_state::icmp_sequence) fn incarnation(
        &self,
    ) -> SessionBindingIncarnationV1 {
        SessionBindingIncarnationV1(self.generation)
    }

    pub(in crate::net::flow_state::icmp_sequence) fn matches_incarnation(
        &self,
        incarnation: &SessionBindingIncarnationV1,
    ) -> bool {
        self.generation == incarnation.0 && self.is_current()
    }
}
