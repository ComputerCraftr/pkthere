use super::PacketContext;
use crate::cli::SupportedProtocol::ICMP;
use crate::net::framing_shim::ReplyIdNegotiation;
use crate::net::framing_shim::SessionId;
use crate::net::payload::PayloadEvent;

pub(crate) fn outbound_upstream_session_id(
    active_session: Option<SessionId>,
    event: &PayloadEvent<'_>,
    negotiation: Option<ReplyIdNegotiation>,
) -> std::io::Result<Option<SessionId>> {
    if event.dst_proto() != ICMP {
        return Ok(None);
    }
    negotiation
        .map(ReplyIdNegotiation::instance)
        .or(active_session)
        .map(Some)
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum UserPayloadRoute {
    ForwardNow,
    BufferFirstHandshakePayload,
    BufferSyncPayload,
    DropHandshakePending,
}

impl UserPayloadRoute {
    #[inline]
    const fn records_activity(self) -> bool {
        matches!(
            self,
            Self::ForwardNow | Self::BufferFirstHandshakePayload | Self::BufferSyncPayload
        )
    }
}

#[inline]
pub(crate) fn record_user_payload_route(
    context: &mut PacketContext<'_, '_>,
    route: UserPayloadRoute,
) {
    if route.records_activity() {
        context
            .flow_state
            .record_activity_for_lane(context.flow_lane, context.t_event);
    }
}
