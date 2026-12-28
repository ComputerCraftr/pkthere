use crate::authority::{FieldIdentity, FunctionIdentity, ResourceIdentity, TypeIdentity};

pub(super) const HANDSHAKE_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::HandshakeCommitAuthorityV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "token",
        resource_type: TypeIdentity::HandshakeCommitAuthorityV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReplyPayloadSendTaskV1,
        field: FieldIdentity::HandshakePayloadLease,
        source_field: "lease",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::CommittingHandshakeV1,
        field: FieldIdentity::HandshakeResources,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::CommittingHandshakeV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "identity",
        resource_type: TypeIdentity::CommittingHandshakeV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ManagerPublishedHandshakeV1,
        field: FieldIdentity::HandshakeResources,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ManagerPublishedHandshakeV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "identity",
        resource_type: TypeIdentity::ManagerPublishedHandshakeV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::RetryableHandshakeV1,
        field: FieldIdentity::HandshakeResources,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::RetryableHandshakeV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "identity",
        resource_type: TypeIdentity::RetryableHandshakeV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendingHandshakeV1,
        field: FieldIdentity::HandshakeResources,
        source_field: "payload",
        resource_type: TypeIdentity::OwnedPayload,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::SendingHandshakeV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "identity",
        resource_type: TypeIdentity::SendingHandshakeV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::HandshakeActivationLeaseV1,
        field: FieldIdentity::HandshakeCommitToken,
        source_field: "identity",
        resource_type: TypeIdentity::HandshakeActivationLeaseV1,
    },
];

pub(super) const HANDSHAKE_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::HandshakeNew,
    FunctionIdentity::HandshakeManagerSessionCommit,
    FunctionIdentity::HandshakeActivationSend,
    FunctionIdentity::HandshakeSendSucceeded,
    FunctionIdentity::HandshakeSendFailed,
    FunctionIdentity::HandshakeRollback,
];

pub(super) const CONTROL_SEND_RESOURCES: &[ResourceIdentity] = &[
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::PreparedReplyIdControlSendV1,
        field: FieldIdentity::ControlSendLease,
        source_field: "lease",
        resource_type: TypeIdentity::SequencedReplyIdControlSendLeaseV1,
    },
    ResourceIdentity::OwnedField {
        owner: TypeIdentity::ReplyIdControlSendCompletionV1,
        field: FieldIdentity::ControlSendLease,
        source_field: "lease",
        resource_type: TypeIdentity::SequencedReplyIdControlSendLeaseV1,
    },
];

pub(super) const CONTROL_SEND_METHODS: &[FunctionIdentity] = &[
    FunctionIdentity::ControlSendLease,
    FunctionIdentity::ControlSendRecordSequence,
    FunctionIdentity::ControlSendResolve,
    FunctionIdentity::ControlSendCancel,
    FunctionIdentity::ControlSendExecute,
];
