#[cfg(not(test))]
use crate::authority::flow_topology_emergency_failure_code;
#[cfg(not(test))]
use crate::authority::latch_emergency_failure_code;
use crate::flow_state::CommittedClientFlowTopology;
use crate::flow_state::FlowTopologyError;
use crate::flow_state::FlowTopologyError::OwnershipLost;
use crate::flow_state::PreparedClientFlowTopology;
use crate::net::sock_mgr::ManagerError;
use crate::net::sock_mgr::ManagerError::Poisoned;
use crate::net::sock_mgr::PreparedReresolveGroupV1;
use crate::net::sock_mgr::ReresolveSummary;
use crate::runtime_support::fatal_invariant_or_shutdown_static;
use std::mem::ManuallyDrop;

#[derive(Debug)]
pub(crate) enum ReresolvePublicationError {
    Manager(ManagerError),
    FlowAfterManager(FlowTopologyError),
}

pub(super) enum ReresolveVisibility<'reservation, 'flow> {
    Manager(PreparedClientFlowTopology<'reservation, 'flow>),
    Committed(CommittedClientFlowTopology<'reservation, 'flow>),
}

#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "reresolve flow visibility must bind the exact manager publication"]
pub(super) struct ReresolveFlowVisibility<'reservation, 'flow> {
    visibility: Option<ManuallyDrop<Vec<ReresolveVisibility<'reservation, 'flow>>>>,
    terminal: bool,
}

/// Causal typestate minted only after the exact manager publication has
/// completed. The flow batch cannot be staged from its pre-publication state.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "manager-published reresolve visibility must stage or remain retained"]
struct ManagerPublishedReresolveFlowVisibilityV1<'reservation, 'flow> {
    flow: ReresolveFlowVisibility<'reservation, 'flow>,
}

impl<'reservation, 'flow> ReresolveFlowVisibility<'reservation, 'flow> {
    pub(super) const fn new(visibility: Vec<ReresolveVisibility<'reservation, 'flow>>) -> Self {
        Self {
            visibility: Some(ManuallyDrop::new(visibility)),
            terminal: false,
        }
    }

    fn bind_manager_publication(
        self,
    ) -> ManagerPublishedReresolveFlowVisibilityV1<'reservation, 'flow> {
        ManagerPublishedReresolveFlowVisibilityV1 { flow: self }
    }

    pub(super) fn bind_manager<'manager>(
        self,
        manager: PreparedReresolveGroupV1<'manager>,
    ) -> ReresolvePublicationV1<'manager, 'reservation, 'flow> {
        ReresolvePublicationV1::production(manager, self)
    }
}

impl ManagerPublishedReresolveFlowVisibilityV1<'_, '_> {
    fn stage(mut self) -> Result<(), FlowTopologyError> {
        while self
            .flow
            .visibility
            .as_ref()
            .is_some_and(|visibility| !visibility.is_empty())
        {
            let reservation = self
                .flow
                .visibility
                .as_mut()
                .unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "reresolve visibility lost its exact storage owner",
                    )
                })
                .remove(0);
            let result = match reservation {
                ReresolveVisibility::Manager(reservation) => reservation.stage_manager_visibility(),
                ReresolveVisibility::Committed(reservation) => {
                    reservation.stage_for_worker_publication()
                }
            };
            if let Err(error) = result {
                let visibility = self.flow.visibility.as_mut().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "reresolve visibility lost its exact abandonment owner",
                    )
                });
                for reservation in visibility.drain(..) {
                    match reservation {
                        ReresolveVisibility::Manager(reservation) => {
                            reservation.abandon_after_manager_publication();
                        }
                        ReresolveVisibility::Committed(reservation) => drop(reservation),
                    }
                }
                self.flow.terminal = true;
                let visibility = self.flow.visibility.take().unwrap_or_else(|| {
                    fatal_invariant_or_shutdown_static(
                        "reresolve visibility terminal lost its exact storage owner",
                    )
                });
                drop(ManuallyDrop::into_inner(visibility));
                return Err(error);
            }
        }
        self.flow.terminal = true;
        let visibility = self.flow.visibility.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "reresolve visibility terminal lost its exact storage owner",
            )
        });
        drop(ManuallyDrop::into_inner(visibility));
        Ok(())
    }
}

impl Drop for ReresolveFlowVisibility<'_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-reresolve-publication-reresolveflowvisibility-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_topology_emergency_failure_code(4));
        }
    }
}

struct ProductionReresolvePublicationResourceV1<'manager, 'reservation, 'flow> {
    manager: Option<PreparedReresolveGroupV1<'manager>>,
    flow: Option<ReresolveFlowVisibility<'reservation, 'flow>>,
}

/// Control-plane owner of the complete manager/topology bundle and every flow-visibility lease
/// participating in one re-resolution publication. No phase method is exposed
/// to callers; `publish_reresolution` consumes the bundle through both phases.
#[doc = "pkthere-semantic-classification|consuming-transaction"]
#[must_use = "reresolve publication must commit or retain rollback ownership"]
pub(super) struct ReresolvePublicationV1<'manager, 'reservation, 'flow> {
    resource: Option<
        ManuallyDrop<ProductionReresolvePublicationResourceV1<'manager, 'reservation, 'flow>>,
    >,
    terminal: bool,
}

impl<'manager, 'reservation, 'flow> ReresolvePublicationV1<'manager, 'reservation, 'flow> {
    const fn production(
        manager: PreparedReresolveGroupV1<'manager>,
        flow: ReresolveFlowVisibility<'reservation, 'flow>,
    ) -> Self {
        Self {
            resource: Some(ManuallyDrop::new(
                ProductionReresolvePublicationResourceV1 {
                    manager: Some(manager),
                    flow: Some(flow),
                },
            )),
            terminal: false,
        }
    }
}

impl ReresolvePublicationV1<'_, '_, '_> {
    pub(super) fn publish(mut self) -> Result<Vec<ReresolveSummary>, ReresolvePublicationError> {
        let resource = self.resource.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "reresolve publication lost its exact resource owner",
            )
        });
        let Some(manager) = resource.manager.take() else {
            self.terminal = true;
            return Err(ReresolvePublicationError::Manager(Poisoned {
                authority: "re-resolution manager publication",
            }));
        };
        let output = match manager.publish() {
            Ok(output) => output,
            Err(error) => {
                self.terminal = true;
                return Err(ReresolvePublicationError::Manager(error));
            }
        };
        let resource = self.resource.as_mut().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "reresolve publication lost its flow owner after manager publication",
            )
        });
        let Some(flow) = resource.flow.take() else {
            for publication in output.into_iter().rev() {
                publication.retire_control_plane();
            }
            self.terminal = true;
            if let Some(resource) = self.resource.take() {
                drop(ManuallyDrop::into_inner(resource));
            }
            return Err(ReresolvePublicationError::FlowAfterManager(OwnershipLost));
        };
        if let Err(error) = flow.bind_manager_publication().stage() {
            for publication in output.into_iter().rev() {
                publication.retire_control_plane();
            }
            self.terminal = true;
            if let Some(resource) = self.resource.take() {
                drop(ManuallyDrop::into_inner(resource));
            }
            return Err(ReresolvePublicationError::FlowAfterManager(error));
        }
        self.terminal = true;
        let resource = self.resource.take().unwrap_or_else(|| {
            fatal_invariant_or_shutdown_static(
                "reresolve terminal lost its exact publication resource",
            )
        });
        drop(ManuallyDrop::into_inner(resource));
        Ok(output)
    }
}

impl Drop for ReresolvePublicationV1<'_, '_, '_> {
    #[doc = "pkthere-allocation-owner|allocation-drop-control-plane-reresolve-publication-reresolvepublication-drop|drop"]
    fn drop(&mut self) {
        if !self.terminal {
            #[cfg(not(test))]
            latch_emergency_failure_code(flow_topology_emergency_failure_code(3));
        }
    }
}

#[cfg(all(test, not(loom), not(miri)))]
mod allocation_tests;

#[cfg(all(test, miri))]
mod owner_miri_tests {
    use super::ReresolveFlowVisibility;

    #[test]
    #[doc = "pkthere-miri|Manager-published empty reresolve visibility consumes and releases its exact owner once|pkthere|--bin|pkthere|control_plane::reresolve_publication::owner_miri_tests::reresolve_visibility_consumes_and_releases_exact_owner_once"]
    fn reresolve_visibility_consumes_and_releases_exact_owner_once() {
        let visibility: ReresolveFlowVisibility<'_, '_> =
            ReresolveFlowVisibility::new(Vec::with_capacity(4));
        visibility
            .bind_manager_publication()
            .stage()
            .expect("consume manager-published empty visibility");
    }
}
