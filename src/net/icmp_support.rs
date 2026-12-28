use crate::authority::OperationId::SocketBind;
use crate::authority::OperationId::SocketLocalInspection;
use crate::authority::audited_operation;
#[cfg(not(miri))]
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};

use pkthere_socket_policy::v1::{IcmpWildcardIdPolicy, ResolvedIcmpSocketPolicy};

const FALLBACK_ICMP_ID_BASE_V1: u16 = 49_152;

fn next_nonzero_icmp_id_excluding(excluded: Option<u16>) -> u16 {
    #[cfg(not(miri))]
    {
        let socket = {
            let operation = audited_operation(SocketBind);
            let result = UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
            operation.terminal_release();
            result
        };
        if let Ok(sock) = socket {
            let local = {
                let operation = audited_operation(SocketLocalInspection);
                let result = sock.local_addr();
                operation.terminal_release();
                result
            };
            if let Ok(addr) = local {
                let id = addr.port();
                if id != 0 && Some(id) != excluded {
                    return id;
                }
            }
        }
    }

    // Socket identity already scopes ICMP correlation. The fallback therefore
    // needs pairwise local/remote exclusion, not a process-global allocator.
    // Keep the derivation deterministic so concurrent construction cannot race.
    if Some(FALLBACK_ICMP_ID_BASE_V1) != excluded {
        FALLBACK_ICMP_ID_BASE_V1
    } else {
        FALLBACK_ICMP_ID_BASE_V1 + 1
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum IcmpIdSource {
    Requested,
    KernelReported,
    KernelDeferred,
    Generated,
    Collapsed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ChosenIcmpIds {
    pub(crate) local_id: u16,
    pub(crate) remote_id: u16,
    pub(crate) local_source: IcmpIdSource,
    pub(crate) remote_source: IcmpIdSource,
    pub(crate) ignored_kernel_id: Option<u16>,
}

pub(crate) fn choose_upstream_icmp_ids(
    req_local_id: u16,
    req_remote_id: u16,
    reported_local_port: u16,
    policy: ResolvedIcmpSocketPolicy,
) -> ChosenIcmpIds {
    let trusted_kernel_id = policy
        .trusted_kernel_local_id(reported_local_port)
        .unwrap_or(0);
    let ignored_kernel_id =
        (reported_local_port != 0 && trusted_kernel_id == 0).then_some(reported_local_port);

    // Collapsed-ID sockets cannot represent independent local and remote ICMP
    // IDs. Only resolved policy is allowed to choose that path.
    if !policy.can_honor_disjoint_ids() {
        let (id, source) = if trusted_kernel_id != 0 {
            (trusted_kernel_id, IcmpIdSource::KernelReported)
        } else if req_remote_id == 0 && req_local_id == 0 {
            if matches!(
                policy.wildcard_id_policy,
                IcmpWildcardIdPolicy::UseKernelAssignedCollapsedId
            ) {
                return ChosenIcmpIds {
                    local_id: 0,
                    remote_id: 0,
                    local_source: IcmpIdSource::KernelDeferred,
                    remote_source: IcmpIdSource::KernelDeferred,
                    ignored_kernel_id,
                };
            }
            let id = next_nonzero_icmp_id_excluding(None);
            (id, IcmpIdSource::Generated)
        } else if req_local_id != 0 {
            (req_local_id, IcmpIdSource::Requested)
        } else if req_remote_id != 0 {
            (req_remote_id, IcmpIdSource::Collapsed)
        } else {
            (
                next_nonzero_icmp_id_excluding(None),
                IcmpIdSource::Generated,
            )
        };

        return ChosenIcmpIds {
            local_id: id,
            remote_id: id,
            local_source: source,
            remote_source: if req_remote_id != 0 && req_remote_id == id {
                IcmpIdSource::Requested
            } else if source == IcmpIdSource::KernelReported {
                IcmpIdSource::KernelReported
            } else {
                IcmpIdSource::Collapsed
            },
            ignored_kernel_id,
        };
    }

    // Disjoint-capable sockets can respect independent ID requests.
    let (remote, remote_source) = if req_remote_id != 0 {
        (req_remote_id, IcmpIdSource::Requested)
    } else {
        (
            next_nonzero_icmp_id_excluding(None),
            IcmpIdSource::Generated,
        )
    };
    let (local, local_source) = if req_local_id != 0 {
        (req_local_id, IcmpIdSource::Requested)
    } else {
        (
            next_nonzero_icmp_id_excluding(Some(remote)),
            IcmpIdSource::Generated,
        )
    };

    ChosenIcmpIds {
        local_id: local,
        remote_id: remote,
        local_source,
        remote_source,
        ignored_kernel_id,
    }
}

#[cfg(test)]
mod tests;
