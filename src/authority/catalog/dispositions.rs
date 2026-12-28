use crate::authority::{AuthorityId, FunctionIdentity, TypeIdentity};

const STABLE_PACKET_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::FlowRead,
    AuthorityId::SocketIo,
    AuthorityId::ProtocolTransmit,
    AuthorityId::ProtocolReceive,
    AuthorityId::SessionControl,
];
const SOCKET_AND_PROTOCOL_AUTHORITIES: &[AuthorityId] = &[
    AuthorityId::SocketIo,
    AuthorityId::ProtocolTransmit,
    AuthorityId::ProtocolReceive,
    AuthorityId::SessionControl,
    AuthorityId::ManagerTransaction,
    AuthorityId::ManagerState,
];

pub(crate) const TERMINAL_DISPOSITION_RECORDS: &[TerminalDispositionRecord] = &[
    TerminalDispositionRecord {
        id: DispositionId::ReplyPayloadSend,
        owner: TypeIdentity::ReplyPayloadSendTaskV1,
        terminal_methods: &[
            FunctionIdentity::HandshakeSendSucceeded,
            FunctionIdentity::HandshakeSendFailed,
        ],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::RecoveryPayloadSend,
        owner: TypeIdentity::RecoveryPayloadSendTaskV1,
        terminal_methods: &[FunctionIdentity::RecoveryResolveAttempt],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::ControlSend,
        owner: TypeIdentity::ReplyIdControlSendCompletionV1,
        terminal_methods: &[FunctionIdentity::ControlSendExecute],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: true,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::ClientCandidateAck,
        owner: TypeIdentity::RxCandidateReplyOwnerV1,
        terminal_methods: &[FunctionIdentity::CandidateReplyComplete],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: SOCKET_AND_PROTOCOL_AUTHORITIES,
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::SyncPayloadSend,
        owner: TypeIdentity::WorkerSyncSendTaskV1,
        terminal_methods: &[FunctionIdentity::SyncPayloadComplete],
        may_acquire_authority: false,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: true,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::WakePublication,
        owner: TypeIdentity::WakePublicationOwnerV1,
        terminal_methods: &[FunctionIdentity::WakePublicationResolve],
        may_acquire_authority: false,
        drop_may_call_terminal: false,
        required_absent_authorities: &[],
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::OutboundDataSend,
        owner: TypeIdentity::ArmedOutboundDataSequenceV1,
        terminal_methods: &[FunctionIdentity::OutboundDataResolve],
        may_acquire_authority: false,
        drop_may_call_terminal: false,
        required_absent_authorities: &[],
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::HandshakeRollback,
        owner: TypeIdentity::HandshakeCommitAuthorityV1,
        terminal_methods: &[FunctionIdentity::HandshakeRollback],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        // A matched-handshake rollback still owns its closed flow reservation.
        // It must not, however, inherit a data-plane or session authority.
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: false,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::FailedClientFlowRecoveryV1,
        owner: TypeIdentity::FailedClientFlowRecoveryV1,
        terminal_methods: &[FunctionIdentity::GroupAbandonFatal],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: true,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::DescriptorRetirement,
        owner: TypeIdentity::DescriptorRetirementV1,
        terminal_methods: &[FunctionIdentity::WorkerSocketIoRetire],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        // Physical retirement is intentionally performed by the closed
        // topology/manager transaction. Revocation generation is metadata;
        // neither one permits a stable packet authority to survive here.
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: true,
        failure_publication_recursive: false,
    },
    TerminalDispositionRecord {
        id: DispositionId::ClientFlowTransactionV1,
        owner: TypeIdentity::ClientFlowTransactionV1,
        terminal_methods: &[FunctionIdentity::FlowReservationFinishRecoverable],
        may_acquire_authority: true,
        drop_may_call_terminal: false,
        required_absent_authorities: STABLE_PACKET_AUTHORITIES,
        may_publish_failure: true,
        failure_publication_recursive: false,
    },
];

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub(crate) enum DispositionId {
    ReplyPayloadSend,
    RecoveryPayloadSend,
    ControlSend,
    ClientCandidateAck,
    SyncPayloadSend,
    WakePublication,
    OutboundDataSend,
    HandshakeRollback,
    FailedClientFlowRecoveryV1,
    DescriptorRetirement,
    ClientFlowTransactionV1,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TerminalDispositionRecord {
    pub(crate) id: DispositionId,
    pub(crate) owner: TypeIdentity,
    pub(crate) terminal_methods: &'static [FunctionIdentity],
    pub(crate) may_acquire_authority: bool,
    pub(crate) drop_may_call_terminal: bool,
    pub(crate) required_absent_authorities: &'static [AuthorityId],
    pub(crate) may_publish_failure: bool,
    pub(crate) failure_publication_recursive: bool,
}
