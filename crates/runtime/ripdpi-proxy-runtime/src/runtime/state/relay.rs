use super::*;
use ripdpi_proxy_runtime_adapter::response_triggers::first_response_exchange_required_with;

impl RuntimeState {
    pub(in crate::runtime) fn resolve_ws_tunnel_addr(
        &self,
        dc: RuntimeTelegramDc,
        should_cancel: &dyn Fn() -> bool,
    ) -> io::Result<SocketAddr> {
        self.relay.resolve_ws_tunnel_addr(&self.control, dc, should_cancel)
    }

    pub(in crate::runtime) fn first_response_exchange_required(&self) -> io::Result<bool> {
        first_response_exchange_required_with(self.relay.first_response_exchange_policy, |trigger| {
            Ok(PolicySelectionPort::supports_trigger(self.control.policy_inputs().services, trigger))
        })
    }
    pub(in crate::runtime) fn classify_relay_connection_freeze(
        stall: RuntimeFreezeStallPoint,
        timeouts: RuntimeRelayTimeouts,
    ) -> RuntimeClassifiedFailure {
        runtime_classify_relay_connection_freeze(stall, timeouts)
    }
    pub(super) fn note_telegram_dc_detected(&self, target: SocketAddr, dc: u8) {
        if let Some(telemetry) = self.control.policy_inputs().telemetry {
            telemetry.on_telegram_dc_detected(target, dc);
        }
    }
    pub(in crate::runtime) fn telegram_dc_host_hint(&self, target: SocketAddr) -> Option<String> {
        let dc = ripdpi_proxy_runtime_adapter::ws_bootstrap::detect_telegram_dc(target)?;
        self.note_telegram_dc_detected(target, dc);
        Some(ripdpi_proxy_runtime_adapter::ws_bootstrap::telegram_dc_host(dc))
    }
}
