use crate::runtime::control;
use ripdpi_proxy_runtime_adapter::model::config::{
    DesyncGroup, FirstResponseSettings, RelayGroupSettings, RelayGroupSettingsTable, RotationPolicy, RuntimeConfig,
    RuntimeTimeoutSettings, WsTunnelSettings, first_response_timeout, first_response_timeout_count_limit,
    primary_tcp_strategy_family_with, relay_group_settings_with, tcp_rotation_seed_with, ws_tunnel_config_with,
};
use ripdpi_proxy_runtime_adapter::model::session::{
    FirstOutboundPayloadPolicy, OutboundPayloadInfo, OutboundProgress, PayloadHostExtractor,
    classify_first_outbound_payload, extract_payload_host_with, first_outbound_payload_policy, payload_host_extractor,
};
use ripdpi_proxy_runtime_adapter::model::tcp_rotation::CircularTcpRotationController;
use ripdpi_proxy_runtime_adapter::protocol_payload::FirstResponseBoundaryTracker;
use ripdpi_proxy_runtime_adapter::response_triggers::{FirstResponseExchangePolicy, first_response_exchange_policy};
use ripdpi_proxy_runtime_adapter::ws_bootstrap::{should_tunnel_fallback_with, should_tunnel_first_with};
use ripdpi_ws_transport_port::{ClientStream, MtprotoSeedClassification, TelegramDc, WsTransport, WsTunnelConfig};
use std::io;
use std::net::SocketAddr;
use std::time::Duration;

#[derive(Clone)]
pub(in crate::runtime) struct RelayContext {
    group_settings: RelayGroupSettingsTable,
    host_extractor: PayloadHostExtractor,
    first_response: FirstResponseSettings,
    first_outbound_payload_policy: FirstOutboundPayloadPolicy,
    pub(in crate::runtime) first_response_exchange_policy: FirstResponseExchangePolicy,
    ws_tunnel_settings: WsTunnelSettings,
    ws_transport: std::sync::Arc<dyn WsTransport>,
}

impl RelayContext {
    pub(in crate::runtime) fn resolve_ws_tunnel_addr(
        &self,
        control: &control::ControlContext,
        dc: TelegramDc,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<SocketAddr> {
        let (host, port) = if let Some(route) = &self.ws_tunnel_settings.worker_route {
            (route.host().to_owned(), route.port())
        } else {
            let host = dc
                .ws_host()
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "WS carrier requires a tunnelable DC"))?;
            (host, 443)
        };
        let resolved = control
            .dns_lookup(&host, self.ws_tunnel_settings.protect_path.as_deref())?
            .first_address(false, should_cancel)?;
        Ok(SocketAddr::new(resolved.ip(), port))
    }

    pub(in crate::runtime) fn new(
        config: &RuntimeConfig,
        group_settings: RelayGroupSettingsTable,
        first_response: FirstResponseSettings,
        ws_tunnel_settings: WsTunnelSettings,
        ws_transport: std::sync::Arc<dyn WsTransport>,
    ) -> Self {
        Self {
            group_settings,
            host_extractor: payload_host_extractor(config),
            first_response,
            first_outbound_payload_policy: first_outbound_payload_policy(config),
            first_response_exchange_policy: first_response_exchange_policy(config),
            ws_tunnel_settings,
            ws_transport,
        }
    }
}

impl RelayContext {
    pub(in crate::runtime) fn group(&self, group_index: usize) -> io::Result<RelayGroupSettings> {
        relay_group_settings_with(&self.group_settings, group_index)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "missing desync group"))
    }
    pub(in crate::runtime) fn rotation_seed(
        &self,
        group_index: usize,
    ) -> io::Result<Option<(DesyncGroup, RotationPolicy)>> {
        tcp_rotation_seed_with(&self.group_settings, group_index)
    }
    pub(in crate::runtime) fn first_response_buffer_size(&self) -> usize {
        self.first_response.buffer_size
    }
    pub(in crate::runtime) fn first_response_boundary_tracker(&self, request: &[u8]) -> FirstResponseBoundaryTracker {
        FirstResponseBoundaryTracker::for_request(request, self.first_response)
    }
    pub(in crate::runtime) fn first_response_timeout(
        &self,
        tls_partial: &FirstResponseBoundaryTracker,
    ) -> Option<Duration> {
        first_response_timeout(self.first_response, tls_partial.active())
    }
    pub(in crate::runtime) fn first_response_timeout_count_limit(&self) -> i32 {
        first_response_timeout_count_limit(self.first_response)
    }
    pub(in crate::runtime) fn first_response_reports_timeout_failure(&self) -> bool {
        self.first_response.timeout_ms != 0
    }
    pub(in crate::runtime) fn start_relay_rotation_round(
        &self,
        rotation: &mut CircularTcpRotationController,
        progress: OutboundProgress,
        payload: &[u8],
        retrans_baseline: Option<u32>,
        host: Option<&str>,
        target: Option<SocketAddr>,
    ) {
        rotation.start_round(
            self.first_response,
            progress.round,
            progress.stream_start,
            payload,
            retrans_baseline,
            host,
            target,
        );
    }
    pub(in crate::runtime) fn append_relay_rotation_request_chunk(
        &self,
        rotation: &mut CircularTcpRotationController,
        round: u32,
        payload: &[u8],
    ) {
        rotation.append_request_chunk(self.first_response, round, payload);
    }
    pub(in crate::runtime) fn first_outbound_payload_buffer_size(&self) -> usize {
        self.first_outbound_payload_policy.buffer_size
    }
    pub(in crate::runtime) fn primary_tcp_strategy_family(&self, group_index: usize) -> Option<&'static str> {
        primary_tcp_strategy_family_with(&self.group_settings, group_index)
    }
    pub(in crate::runtime) fn extract_relay_payload_host(&self, payload: &[u8]) -> Option<String> {
        extract_payload_host_with(&self.host_extractor, payload)
    }
    pub(in crate::runtime) fn timeouts(&self, group_index: usize) -> io::Result<RuntimeTimeoutSettings> {
        self.group(group_index).map(|group| group.timeouts)
    }
    pub(in crate::runtime) fn should_ws_tunnel_first(&self, target: SocketAddr) -> Option<TelegramDc> {
        should_tunnel_first_with(target, &self.ws_tunnel_settings)
    }
    pub(in crate::runtime) fn should_ws_tunnel_fallback(&self, target: SocketAddr) -> Option<TelegramDc> {
        should_tunnel_fallback_with(target, &self.ws_tunnel_settings)
    }
    pub(in crate::runtime) fn ws_tunnel_config(&self, resolved_addr: Option<SocketAddr>) -> WsTunnelConfig {
        ws_tunnel_config_with(&self.ws_tunnel_settings, resolved_addr)
    }
    pub(in crate::runtime) fn classify_mtproto_seed(&self, seed: &[u8]) -> MtprotoSeedClassification {
        self.ws_transport.classify_mtproto_seed(seed)
    }
    pub(in crate::runtime) fn open_ws_tunnel(
        &self,
        dc: TelegramDc,
        config: &WsTunnelConfig,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<Box<dyn ripdpi_ws_transport_port::PreparedWsTunnel>> {
        self.ws_transport.open(dc, config, should_cancel)
    }
    pub(in crate::runtime) fn run_ws_tunnel(
        &self,
        client: ClientStream,
        dc: TelegramDc,
        seed_request: Vec<u8>,
        config: &WsTunnelConfig,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<()> {
        let prepared = self.open_ws_tunnel(dc, config, should_cancel)?;
        if should_cancel() {
            return Err(io::Error::new(io::ErrorKind::Interrupted, "runtime stopped before WS relay"));
        }
        prepared.relay(client, seed_request)
    }
    pub(in crate::runtime) fn ws_tunnel_fake_sni_active(&self) -> bool {
        self.ws_tunnel_settings.allow_insecure_sni && self.ws_tunnel_settings.fake_sni.is_some()
    }
    pub(in crate::runtime) fn classify_first_outbound_payload(&self, payload: &[u8]) -> OutboundPayloadInfo {
        classify_first_outbound_payload(&self.first_outbound_payload_policy, payload)
    }
}
