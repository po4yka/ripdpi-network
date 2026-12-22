use ripdpi_proxy_runtime_adapter::model::config::{DesyncGroup, RotationPolicy};
pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::model::config::{
    RelayGroupSettings as RuntimeRelayGroupSettings, RuntimeTimeoutSettings as RuntimeRelayTimeouts,
};
pub(in crate::runtime) use ripdpi_proxy_runtime_adapter::model::decision::{
    ConnectionRoute as RuntimeConnectionRoute, RetrySelectionPenalty as RuntimeRetrySelectionPenalty,
    RouteAdvance as RuntimeRouteAdvance, TransportProtocol as RuntimeTransportProtocol,
};
use ripdpi_proxy_runtime_adapter::model::session::OutboundProgress;
pub(in crate::runtime) type RuntimeRelayRotationSeed = (DesyncGroup, RotationPolicy);

pub(in crate::runtime) fn single_payload(payload_size: usize) -> OutboundProgress {
    OutboundProgress { round: 1, payload_size, stream_start: 0, stream_end: payload_size.saturating_sub(1) }
}
