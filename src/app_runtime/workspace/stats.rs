//! One-shot partition of the complete planned statistics storage family.
use super::RuntimeWorkspacePlanV1;
use std::io;

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct StatsWorkspaceDimensionV1 {
    producers: usize,
    collector: StatsCollectorDimensionV1,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
#[doc = "pkthere-semantic-classification|workspace-capacity-authority"]
pub(crate) struct StatsCollectorDimensionV1 {
    producers: usize,
    tournament_nodes: usize,
}

impl RuntimeWorkspacePlanV1 {
    pub(in crate::app_runtime) fn issue_stats_dimension(
        &mut self,
    ) -> io::Result<StatsWorkspaceDimensionV1> {
        if !self.unissued_stats || self.forwarding_threads == 0 {
            return Err(io::Error::other(
                "stats workspace dimension is exhausted or empty",
            ));
        }
        let collector = StatsCollectorDimensionV1::checked(self.forwarding_threads)?;
        self.unissued_stats = false;
        Ok(StatsWorkspaceDimensionV1 {
            producers: self.forwarding_threads,
            collector,
        })
    }
}

impl StatsWorkspaceDimensionV1 {
    pub(crate) fn into_topology(self) -> (usize, StatsCollectorDimensionV1) {
        (self.producers, self.collector)
    }

    #[cfg(test)]
    pub(crate) fn for_test(producers: usize) -> Self {
        let producers = producers.max(1);
        Self {
            producers,
            collector: StatsCollectorDimensionV1::checked(producers).expect("test stats layout"),
        }
    }
}

impl StatsCollectorDimensionV1 {
    /// The same checked shape feeds budget calculation and dimension issuance.
    /// This query returns no allocation authority.
    pub(crate) const fn layout_for_budget(producers: usize) -> Option<(usize, usize)> {
        let count = if producers == 0 { 1 } else { producers };
        let Some(leaves) = count.checked_next_power_of_two() else {
            return None;
        };
        let Some(nodes) = leaves.checked_mul(2) else {
            return None;
        };
        Some((producers, nodes))
    }

    fn checked(producers: usize) -> io::Result<Self> {
        let (producers, tournament_nodes) = Self::layout_for_budget(producers)
            .ok_or_else(|| io::Error::other("stats collector shape overflowed"))?;
        Ok(Self {
            producers,
            tournament_nodes,
        })
    }

    pub(crate) fn into_layout(self) -> (usize, usize) {
        (self.producers, self.tournament_nodes)
    }

    #[cfg(test)]
    pub(crate) fn for_test(producers: usize) -> Self {
        Self::checked(producers).expect("test collector layout")
    }
}
