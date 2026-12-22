use std::sync::{Arc, LazyLock};

use ripdpi_quality::{QualityWindow, TransportKind};

/// Process-wide TCP-proxy connection-quality window.
///
/// One window per process is intentional: the rolling histograms aggregate
/// across every proxy session for the MeasurementStrip's "instant 60s" /
/// "series 15min" views. Per-session windows would not survive the session
/// boundary and would defeat the rolling aggregation.
static QUALITY_WINDOW: LazyLock<Arc<QualityWindow>> =
    LazyLock::new(|| Arc::new(QualityWindow::new(TransportKind::TcpProxy)));

pub(crate) fn quality_window() -> Arc<QualityWindow> {
    QUALITY_WINDOW.clone()
}

pub fn serialize_proxy_telemetry<T: serde::Serialize>(snapshot: &T) -> serde_json::Result<String> {
    let mut value = serde_json::to_value(snapshot)?;
    if let Some(quality) = quality_window().snapshot() {
        value["connectionQuality"] = serde_json::to_value(quality)?;
    }
    serde_json::to_string(&value)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use ripdpi_runtime_api::RuntimeTelemetrySink;
    use serde_json::Value;

    use super::*;
    use crate::ProxyTelemetryState;

    fn test_observer(window: &Arc<QualityWindow>) -> ProxyTelemetryState {
        let state = ProxyTelemetryState::new(None);
        state.quality_window.get_or_init(|| window.clone());
        state
    }

    #[test]
    fn quality_window_records_successful_connect_with_rtt() {
        let window = Arc::new(QualityWindow::new(TransportKind::TcpProxy));
        let sink = test_observer(&window);

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        sink.on_upstream_connected(addr, Some(42));

        let snapshot = window.snapshot().expect("snapshot present after record");
        assert_eq!(snapshot.sample_count, 1, "successful connect with rtt counts as one sample");
        assert!(snapshot.rtt_p50_ms > 0, "p50 should reflect the recorded sample");
        assert!((snapshot.loss_pct - 0.0).abs() < f32::EPSILON, "no failures recorded yet");
    }

    #[test]
    fn quality_window_skips_successful_connect_without_rtt() {
        let window = Arc::new(QualityWindow::new(TransportKind::TcpProxy));
        let sink = test_observer(&window);

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        sink.on_upstream_connected(addr, None);

        // No sample recorded -> snapshot remains None.
        assert!(window.snapshot().is_none(), "rtt-less success must not produce a sample");
    }

    #[test]
    fn quality_window_records_failed_connect_as_loss() {
        let window = Arc::new(QualityWindow::new(TransportKind::TcpProxy));
        let sink = test_observer(&window);

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        sink.on_upstream_connect_failed(addr, 1_500, io::ErrorKind::ConnectionRefused);

        let snapshot = window.snapshot().expect("snapshot present after failure");
        assert_eq!(snapshot.sample_count, 0, "failed connect must not enter the histogram");
        assert!((snapshot.loss_pct - 100.0).abs() < f32::EPSILON, "single failure is 100% loss");
    }

    #[test]
    fn connect_events_update_both_session_evidence_and_quality() {
        let window = Arc::new(QualityWindow::new(TransportKind::TcpProxy));
        let sink = test_observer(&window);

        let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 443);
        sink.on_upstream_connected(addr, Some(17));
        sink.on_upstream_connect_failed(addr, 500, io::ErrorKind::TimedOut);

        let evidence = sink.forwarding_evidence_snapshot();
        assert_eq!(evidence.upstream_opened, 1);
        assert_eq!(evidence.upstream_open_failures, 1);
        let snapshot = window.snapshot().expect("snapshot present after both events");
        assert_eq!(snapshot.sample_count, 1, "one successful rtt sample landed in the histogram");
        assert!(snapshot.loss_pct > 0.0, "one failure recorded as loss");
    }

    #[test]
    fn quality_window_accessor_returns_global_static() {
        let a = quality_window();
        let b = quality_window();
        assert!(Arc::ptr_eq(&a, &b), "quality_window() must return the shared static handle");
    }

    #[test]
    fn proxy_telemetry_serialization_projects_quality_window() {
        quality_window().reset();
        let state = ProxyTelemetryState::new(None);
        let addr = SocketAddr::from(([127, 0, 0, 1], 443));
        state.on_upstream_connected(addr, Some(99));
        state.on_upstream_connect_failed(addr, 500, io::ErrorKind::TimedOut);
        assert!(quality_window().snapshot().is_none());

        state.enable_process_quality_window();
        state.enable_process_quality_window();
        state.on_upstream_connected(addr, Some(42));

        let json = serialize_proxy_telemetry(&serde_json::json!({"source": "proxy"})).expect("serialize telemetry");
        let value: Value = serde_json::from_str(&json).expect("valid json");

        assert_eq!(value["connectionQuality"]["transportKind"], "tcp_proxy");
        assert_eq!(value["connectionQuality"]["sampleCount"], 1);
        assert_eq!(value["connectionQuality"]["rttP50Ms"], 42);
        quality_window().reset();
    }
}
