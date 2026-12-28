use crate::cli::RuntimeConfig;
use crate::net::icmp_sequence::IcmpReplayWindowPlanV1;
use std::io;
use std::time::Duration;

#[inline]
pub(crate) fn sync_catchup_window(cfg: &RuntimeConfig) -> io::Result<usize> {
    IcmpReplayWindowPlanV1::for_synchronized_reply_horizon(
        cfg.icmp_sync_pps,
        Duration::from_millis(cfg.buffered_datagram_freshness_ms),
    )
    .map(IcmpReplayWindowPlanV1::maximum_reply_lag)
}

#[cfg(test)]
mod tests;
