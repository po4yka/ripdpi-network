use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use arc_swap::ArcSwapOption;
use ripdpi_quality::{QualityWindow, TransportKind};
use ripdpi_telemetry::LatencyHistogram;

use super::TunnelTelemetryState;
use crate::config::TunnelLogContext;

static NEXT_TUNNEL_SESSION_ID: AtomicU64 = AtomicU64::new(1);

impl TunnelTelemetryState {
    pub(crate) fn new(log_context: Option<TunnelLogContext>) -> Self {
        let session_id = format!("tunnel-{}", NEXT_TUNNEL_SESSION_ID.fetch_add(1, Ordering::Relaxed));
        Self {
            log_scope: format!("tunnel:{session_id}"),
            events: ripdpi_native_log::SessionEvents::tunnel(&session_id),
            session_id,
            log_context,
            running: AtomicBool::default(),
            total_sessions: AtomicU64::default(),
            total_errors: AtomicU64::default(),
            upstream_address: ArcSwapOption::empty(),
            last_error: ArcSwapOption::empty(),
            relay_dns_route: ArcSwapOption::empty(),
            relay_dns_fail_closed: AtomicBool::default(),
            dns_histogram: LatencyHistogram::new(),
            quality_window: Arc::new(QualityWindow::new(TransportKind::TcpTunnel)),
        }
    }
    pub(crate) fn log_scope(&self) -> &str {
        &self.log_scope
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ripdpi_tunnel_core::DnsStatsSnapshot;

    #[test]
    fn tunnel_snapshots_own_their_events() {
        use tracing_subscriber::prelude::*;
        let subscriber = tracing_subscriber::registry().with(ripdpi_native_log::EventRingLayer::global());
        tracing::subscriber::with_default(subscriber, || {
            let a = TunnelTelemetryState::new(None);
            a.push_event("tunnel", "info", "first".into());
            let b = TunnelTelemetryState::new(None);
            b.push_event("tunnel", "info", "second".into());
            let drain = |state: &TunnelTelemetryState| {
                state
                    .snapshot((0, 0, 0, 0), DnsStatsSnapshot::default(), None, None)
                    .native_events
                    .into_iter()
                    .map(|event| event.message)
                    .collect::<Vec<_>>()
            };
            assert_eq!(drain(&b), ["second"]);
            assert_eq!(drain(&a), ["first"]);
            assert!(drain(&a).is_empty());
            assert!(drain(&b).is_empty());
        });
    }

    #[test]
    fn restart_preserves_error_history_but_reports_current_health() {
        let state = TunnelTelemetryState::new(None);
        let config = crate::config::config_from_payload(crate::config::sample_payload()).unwrap();
        state.record_error("first startup failed".into());
        state.quality_window.record_loss(80.0);
        let stats = ripdpi_tunnel_core::Stats::new();
        state.begin_run(&stats);
        state.mark_started(&config);
        let snapshot = state.snapshot((0, 0, 0, 0), DnsStatsSnapshot::default(), None, None);
        assert_eq!(snapshot.health, "healthy");
        assert_eq!(snapshot.total_errors, 1);
        assert!(snapshot.last_error.is_none());
        assert!(state.quality_window.snapshot().is_none());
        let observe = stats.callbacks.segment_loss_observer.lock().unwrap().clone().expect("loss observer");
        observe(1, 4);
        let quality = state.quality_window.snapshot().expect("new run sample");
        assert!((quality.loss_pct - 25.0).abs() < f32::EPSILON);
        state.record_error("current worker failed".into());
        let failed = state.snapshot((0, 0, 0, 0), DnsStatsSnapshot::default(), None, None);
        assert_eq!(failed.health, "degraded");
        assert_eq!(failed.total_errors, 2);
        assert_eq!(failed.last_error.as_deref(), Some("current worker failed"));
    }
}
