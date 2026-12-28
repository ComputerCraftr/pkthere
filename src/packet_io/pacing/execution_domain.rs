//! Exact execution-domain fingerprints captured before forwarding starts.

use pkthere_runtime_profile::IcmpTimingTuningProfileV1;
#[cfg(not(miri))]
use std::io::Read;

#[cfg(not(miri))]
const EXECUTION_FACT_BYTES_V1: usize = 16 * 1024;
const IDENTITY_OFFSET_V1: u64 = 0xcbf2_9ce4_8422_2325;
const IDENTITY_PRIME_V1: u64 = 0x0000_0100_0000_01b3;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[must_use]
pub(super) struct IcmpExecutionIdentityV1 {
    pub(super) classified: u64,
    pub(super) kernel: u64,
    pub(super) architecture: u64,
    pub(super) clock_backend: u64,
    pub(super) cpu_affinity: u64,
    pub(super) scheduler_policy: u64,
    pub(super) virtualization: u64,
    pub(super) ownership_topology: u64,
    pub(super) wait_strategy: u64,
}

impl IcmpExecutionIdentityV1 {
    pub(super) fn with_owner_stride(mut self, workers_per_owner: u64) -> Self {
        self.ownership_topology =
            update_identity_v1(self.ownership_topology, &workers_per_owner.to_le_bytes()).max(1);
        self
    }

    /// Miri executes the ownership core, not the OS execution-domain adapter.
    /// Retain only the known topology input; unavailable facts cannot earn
    /// timing credit because this result is explicitly unclassified.
    #[cfg(miri)]
    pub(super) fn capture(worker_count: usize) -> Self {
        Self {
            ownership_topology: stable_identity_v1_bytes(&worker_count.to_le_bytes()),
            ..Self::default()
        }
    }

    #[cfg(not(miri))]
    pub(super) fn capture(worker_count: usize) -> Self {
        let mut kernel_storage = [0_u8; EXECUTION_FACT_BYTES_V1];
        let kernel_fact = read_bounded_fact_v1("/proc/sys/kernel/osrelease", &mut kernel_storage)
            .map(trim_ascii_v1)
            .filter(|value| !value.is_empty());

        let mut affinity_storage = [0_u8; EXECUTION_FACT_BYTES_V1];
        let affinity_fact = read_bounded_fact_v1("/proc/thread-self/status", &mut affinity_storage)
            .and_then(|status| find_line_v1(status, b"Cpus_allowed_list:", false));

        let mut scheduler_storage = [0_u8; EXECUTION_FACT_BYTES_V1];
        let scheduler_fact =
            read_bounded_fact_v1("/proc/thread-self/sched", &mut scheduler_storage)
                .and_then(|schedule| find_line_v1(schedule, b"policy", true));

        let mut virtualization = IDENTITY_OFFSET_V1;
        for path in [
            "/proc/1/cgroup",
            "/sys/class/dmi/id/product_name",
            "/proc/device-tree/model",
        ] {
            let mut storage = [0_u8; EXECUTION_FACT_BYTES_V1];
            if let Some(value) = read_bounded_fact_v1(path, &mut storage) {
                let value = trim_ascii_v1(value);
                if !value.is_empty() {
                    virtualization = update_identity_v1(virtualization, path.as_bytes());
                    virtualization = update_identity_v1(virtualization, &[0]);
                    virtualization = update_identity_v1(virtualization, value);
                }
            }
        }
        let virtualization_classified = virtualization != IDENTITY_OFFSET_V1;
        let topology = update_identity_v1(
            update_identity_v1(
                IDENTITY_OFFSET_V1,
                b"directional-sequence-owner-v1;workers=",
            ),
            &worker_count.to_le_bytes(),
        );
        let topology = update_identity_v1(topology, b";c2u-owner[n]->socket-lane[2*n]");
        Self {
            classified: u64::from(
                kernel_fact.is_some()
                    && affinity_fact.is_some()
                    && scheduler_fact.is_some()
                    && virtualization_classified,
            ),
            kernel: stable_identity_v1_bytes(kernel_fact.unwrap_or(b"kernel-unavailable")),
            architecture: stable_identity_v1(std::env::consts::ARCH),
            clock_backend: stable_identity_v1("std::time::Instant/system-monotonic-v1"),
            cpu_affinity: stable_identity_v1_bytes(
                affinity_fact.unwrap_or(b"cpu-affinity-unavailable"),
            ),
            scheduler_policy: stable_identity_v1_bytes(
                scheduler_fact.unwrap_or(b"scheduler-policy-unavailable"),
            ),
            virtualization: if virtualization_classified {
                virtualization.max(1)
            } else {
                stable_identity_v1("native-or-platform-unclassified")
            },
            ownership_topology: topology.max(1),
            wait_strategy: stable_identity_v1(
                "measured-pre-service-probes-2s+capped-pre-service-starting-preferences+bounded-useful-work-timer-chunks+persistent-preparation+coherent-boundary-leads+immutable-schedule+authority-free-absolute-readiness+apple-bounded-timer+windows-select-existing-wake+prebuilt-sendmsg-v12",
            ),
        }
    }
}

#[cfg(not(miri))]
fn read_bounded_fact_v1<'buffer>(
    path: &str,
    buffer: &'buffer mut [u8; EXECUTION_FACT_BYTES_V1],
) -> Option<&'buffer [u8]> {
    let mut file = std::fs::File::open(path).ok()?;
    let mut used = 0_usize;
    while used < buffer.len() {
        let read = file.read(&mut buffer[used..]).ok()?;
        if read == 0 {
            return Some(&buffer[..used]);
        }
        used = used.checked_add(read)?;
    }
    let mut overflow = [0_u8; 1];
    (file.read(&mut overflow).ok()? == 0).then_some(&buffer[..])
}

#[cfg(not(miri))]
fn trim_ascii_v1(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

#[cfg(not(miri))]
fn find_line_v1<'value>(
    value: &'value [u8],
    prefix: &[u8],
    trim_start: bool,
) -> Option<&'value [u8]> {
    value.split(|byte| *byte == b'\n').find_map(|line| {
        let line = if trim_start {
            line.trim_ascii_start()
        } else {
            line
        };
        line.starts_with(prefix).then_some(trim_ascii_v1(line))
    })
}

#[cfg(not(miri))]
fn stable_identity_v1(value: &str) -> u64 {
    stable_identity_v1_bytes(value.as_bytes())
}

fn stable_identity_v1_bytes(value: &[u8]) -> u64 {
    update_identity_v1(IDENTITY_OFFSET_V1, value).max(1)
}

fn update_identity_v1(identity: u64, value: &[u8]) -> u64 {
    value.iter().fold(identity, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(IDENTITY_PRIME_V1)
    })
}

pub(super) fn bind_wait_strategy_parameters_v1(
    identity: u64,
    prestage_margin: std::time::Duration,
    hybrid_spin_margin: std::time::Duration,
    slot_guard: std::time::Duration,
    bounded_packet_stage: std::time::Duration,
) -> u64 {
    [
        prestage_margin.as_nanos(),
        hybrid_spin_margin.as_nanos(),
        slot_guard.as_nanos(),
        bounded_packet_stage.as_nanos(),
        u128::from(IcmpTimingTuningProfileV1::TIMER_CHUNK_NS),
    ]
    .into_iter()
    .fold(identity, |hash, value| {
        let folded = u64::try_from(value).unwrap_or(u64::MAX);
        (hash ^ folded).wrapping_mul(0x0000_0100_0000_01b3)
    })
    .max(1)
}
