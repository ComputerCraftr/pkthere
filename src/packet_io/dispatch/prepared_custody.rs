//! Closed prepared variants preserve the same idle resource owner.
use super::persistent_control::PersistentControlSendV1;
use super::persistent_sync::{PersistentDataSendV1, PersistentPreparationResourcesV1};
use super::sync_custody::SyncWorkerCustodyV1;
use super::sync_custody::{IdleSyncCustodyV1, PersistentSyncTerminalV1};
use crate::net::packet_transaction::WorkerSendCapabilityV1;
use crate::net::packet_transaction::client::ClientWorkerContext;
use crate::net::packet_transaction::pacing::{IcmpPacketStageV1, IcmpRealtimeScheduleErrorV1};
use crate::net::sock_mgr::WorkerSocketBundleV1;
use std::time::{Duration, Instant};

#[must_use = "prepared custody must submit or cancel its exact resource owner"]
pub(in crate::net::packet_transaction) struct PersistentSyncSendV1<'anchor> {
    inner: PreparedVariantV1<'anchor>,
}

enum PreparedVariantV1<'anchor> {
    Data(PersistentDataSendV1<'anchor>),
    Control(PersistentControlSendV1),
}

impl<'anchor> PersistentSyncSendV1<'anchor> {
    pub(in crate::net::packet_transaction) fn data(owner: PersistentDataSendV1<'anchor>) -> Self {
        Self {
            inner: PreparedVariantV1::Data(owner),
        }
    }

    pub(in crate::net::packet_transaction) fn into_custody(self) -> SyncWorkerCustodyV1<'anchor> {
        match self.inner {
            PreparedVariantV1::Data(owner) => SyncWorkerCustodyV1::Data(owner),
            PreparedVariantV1::Control(owner) => SyncWorkerCustodyV1::Control(owner),
        }
    }
    pub(in crate::net::packet_transaction) fn prepare(
        idle: IdleSyncCustodyV1,
        resources: PersistentPreparationResourcesV1<'anchor, '_, '_>,
    ) -> Result<Self, PersistentSyncTerminalV1> {
        PersistentDataSendV1::prepare(idle, resources).map(|owner| Self {
            inner: PreparedVariantV1::Data(owner),
        })
    }

    pub(in crate::net::packet_transaction) fn control(owner: PersistentControlSendV1) -> Self {
        Self {
            inner: PreparedVariantV1::Control(owner),
        }
    }

    #[cfg(all(test, not(loom), not(miri)))]
    pub(super) fn abandon_actual_data_owner_for_allocation_test(self) {
        match self.inner {
            PreparedVariantV1::Data(owner) => drop(owner),
            PreparedVariantV1::Control(_) => {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "data abandonment evidence received control custody",
                );
            }
        }
    }

    #[cfg(all(test, not(loom), not(miri)))]
    pub(super) fn abandon_actual_control_owner_for_allocation_test(self) {
        match self.inner {
            PreparedVariantV1::Control(owner) => drop(owner),
            PreparedVariantV1::Data(_) => {
                crate::runtime_support::fatal_invariant_or_shutdown_static(
                    "control abandonment evidence received data custody",
                );
            }
        }
    }

    pub(in crate::net::packet_transaction) fn cancel(self) -> PersistentSyncTerminalV1 {
        match self.inner {
            PreparedVariantV1::Data(owner) => owner.cancel(),
            PreparedVariantV1::Control(owner) => owner.cancel(),
        }
    }

    pub(in crate::net::packet_transaction) fn execute(
        self,
        context: &mut ClientWorkerContext<'_>,
        handles: &WorkerSocketBundleV1,
        send: &mut WorkerSendCapabilityV1,
    ) -> PersistentSyncTerminalV1 {
        match self.inner {
            PreparedVariantV1::Data(owner) => owner.execute(context, handles, send),
            PreparedVariantV1::Control(owner) => owner.execute(context, handles, send),
        }
    }
}

#[must_use = "prepared custody borrow must drive bounded service or remain retained"]
pub(in crate::net::packet_transaction) enum PreparedSyncBorrowV1<'borrow, 'anchor> {
    Data(&'borrow mut PersistentDataSendV1<'anchor>),
    Control(&'borrow mut PersistentControlSendV1),
}

impl<'borrow> PreparedSyncBorrowV1<'borrow, '_> {
    pub(in crate::net::packet_transaction) fn permits_packet_stage(
        self,
        stage: IcmpPacketStageV1,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        match self {
            Self::Data(owner) => owner.permits_packet_stage(stage, now),
            Self::Control(owner) => owner.permits_packet_stage(stage, now),
        }
    }
    pub(in crate::net::packet_transaction) fn wait_before_guard(
        self,
        now: Instant,
    ) -> Result<Duration, IcmpRealtimeScheduleErrorV1> {
        match self {
            Self::Data(owner) => owner.wait_before_guard(now),
            Self::Control(owner) => owner.wait_before_guard(now),
        }
    }
    pub(in crate::net::packet_transaction) fn requires_immediate_service(
        self,
        now: Instant,
    ) -> Result<bool, IcmpRealtimeScheduleErrorV1> {
        match self {
            Self::Data(owner) => owner.requires_immediate_service(now),
            Self::Control(owner) => owner.requires_immediate_service(now),
        }
    }
}
