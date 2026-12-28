use crate::authority::{AtomicTransition, FunctionIdentity};

pub(super) const RELAY_REPLY_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "free(generation)",
        to: "reserving(generation)",
        linearization: FunctionIdentity::RelayReplyReserve,
    },
    AtomicTransition {
        from: "reserving(generation)",
        to: "pre_backend(generation, exact origin, exact downstream identity)",
        linearization: FunctionIdentity::RelayReplyPublish,
    },
    AtomicTransition {
        from: "pre_backend_or_committed(generation)",
        to: "responded_pre_backend_or_consuming(generation)",
        linearization: FunctionIdentity::RelayReplyConsume,
    },
    AtomicTransition {
        from: "pre_backend_or_responded_pre_backend(generation)",
        to: "committed_or_free(generation + 1)",
        linearization: FunctionIdentity::RelayReplyBackendTerminal,
    },
    AtomicTransition {
        from: "expired_or_old_flow_committed(generation)",
        to: "free(generation + 1)",
        linearization: FunctionIdentity::RelayReplyReclaim,
    },
];

pub(super) const SESSION_BINDING_TRANSITIONS: &[AtomicTransition] = &[
    AtomicTransition {
        from: "open(generation, readers)",
        to: "open(generation, readers + 1)",
        linearization: FunctionIdentity::SendBindingAcquire,
    },
    AtomicTransition {
        from: "open(generation, readers)",
        to: "open(generation, readers - 1)",
        linearization: FunctionIdentity::SendBindingRelease,
    },
    AtomicTransition {
        from: "open(generation, zero readers)",
        to: "closed(generation) then open(generation + 1)",
        linearization: FunctionIdentity::SendBindingRebind,
    },
];
