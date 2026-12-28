use std::collections::VecDeque;

/// One bounded wire-level fault applied by [`LossyIcmpPeerV1`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LossyIcmpFaultV1 {
    DropFirstN(u8),
    DelayUntilReleased,
    DuplicateNext,
    ReorderNextPair,
    Pass,
}

/// Harness-owned fault engine for real encoded ICMP control frames.
///
/// The engine has no production callback or fault hook. Tests pass complete
/// wire frames through it, then feed returned frames through production
/// parsing and admission.
pub struct LossyIcmpPeerV1 {
    script: VecDeque<LossyIcmpFaultV1>,
    delayed: Option<Vec<u8>>,
    reordered: Option<Vec<u8>>,
}

impl LossyIcmpPeerV1 {
    pub fn new(script: impl IntoIterator<Item = LossyIcmpFaultV1>) -> Self {
        Self {
            script: script.into_iter().collect(),
            delayed: None,
            reordered: None,
        }
    }

    #[must_use]
    pub fn exchange_wire(&mut self, wire: Vec<u8>) -> Vec<Vec<u8>> {
        let fault = self
            .script
            .front()
            .copied()
            .unwrap_or(LossyIcmpFaultV1::Pass);
        match fault {
            LossyIcmpFaultV1::DropFirstN(remaining) if remaining > 1 => {
                self.script[0] = LossyIcmpFaultV1::DropFirstN(remaining - 1);
                Vec::new()
            }
            LossyIcmpFaultV1::DropFirstN(_) => {
                self.script.pop_front();
                Vec::new()
            }
            LossyIcmpFaultV1::DelayUntilReleased => {
                self.script.pop_front();
                self.delayed = Some(wire);
                Vec::new()
            }
            LossyIcmpFaultV1::DuplicateNext => {
                self.script.pop_front();
                vec![wire.clone(), wire]
            }
            LossyIcmpFaultV1::ReorderNextPair => match self.reordered.take() {
                None => {
                    self.reordered = Some(wire);
                    Vec::new()
                }
                Some(first) => {
                    self.script.pop_front();
                    vec![wire, first]
                }
            },
            LossyIcmpFaultV1::Pass => {
                self.script.pop_front();
                vec![wire]
            }
        }
    }

    #[must_use]
    pub fn release_delayed_wire(&mut self) -> Option<Vec<u8>> {
        self.delayed.take()
    }
}

#[cfg(test)]
mod tests {
    use super::{LossyIcmpFaultV1, LossyIcmpPeerV1};

    #[test]
    fn bounded_fault_script_preserves_exact_wire_ownership() {
        let mut peer = LossyIcmpPeerV1::new([
            LossyIcmpFaultV1::DropFirstN(2),
            LossyIcmpFaultV1::DelayUntilReleased,
            LossyIcmpFaultV1::DuplicateNext,
            LossyIcmpFaultV1::ReorderNextPair,
            LossyIcmpFaultV1::Pass,
        ]);
        assert!(peer.exchange_wire(vec![1]).is_empty());
        assert!(peer.exchange_wire(vec![2]).is_empty());
        assert!(peer.exchange_wire(vec![3]).is_empty());
        assert_eq!(peer.release_delayed_wire(), Some(vec![3]));
        assert_eq!(peer.exchange_wire(vec![4]), [vec![4], vec![4]]);
        assert!(peer.exchange_wire(vec![5]).is_empty());
        assert_eq!(peer.exchange_wire(vec![6]), [vec![6], vec![5]]);
        assert_eq!(peer.exchange_wire(vec![7]), [vec![7]]);
        assert_eq!(peer.release_delayed_wire(), None);
    }
}
