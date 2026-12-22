//! Contract port — **stable** public API.
//!
//! [`RuntimeTelemetrySink`] is implemented outside this crate (by the CLI, the
//! Android telemetry adapter, and test harnesses) and consumed by the runtime
//! through a trait object, so the runtime never depends on a concrete
//! telemetry backend. The `ClassifiedFailure` parameter is reused from
//! `ripdpi-failure-classifier` by design — see the crate-level docs.
//!
//! Every method past the required core has a default empty body, so adding a
//! new observation point here is a non-breaking change for existing sinks.

use std::io;
use std::net::SocketAddr;

use ripdpi_failure_classifier::ClassifiedFailure;
use ripdpi_runtime_decision_ports::snapshots::RuntimeDecisionSnapshot;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListenerAddress {
    Tcp(SocketAddr),
    Unix,
}

impl std::fmt::Display for ListenerAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp(addr) => addr.fmt(f),
            Self::Unix => f.write_str("unix"),
        }
    }
}

#[derive(Clone, Copy)]
#[non_exhaustive]
pub enum RuntimeEvent<'a> {
    ListenerStarted {
        bind_addr: ListenerAddress,
        max_clients: usize,
        group_count: usize,
    },
    ListenerStopped,
    ClientSlotExhausted,
    ClientAccepted,
    ClientFinished,
    ClientError {
        error: &'a io::Error,
    },
    WsTunnelEscalation {
        target: SocketAddr,
        dc: u8,
        success: bool,
    },
    WsTunnelFakeSniActive {
        target: SocketAddr,
        dc: u8,
    },
    RouteSelected {
        target: SocketAddr,
        group_index: usize,
        host: Option<&'a str>,
        reason: &'static str,
    },
    FailureClassified {
        target: SocketAddr,
        failure: &'a ClassifiedFailure,
        host: Option<&'a str>,
    },
    RouteAdvanced {
        target: SocketAddr,
        previous_group_index: usize,
        next_group_index: usize,
        trigger: u32,
        host: Option<&'a str>,
    },
    AdaptiveOverride {
        target: SocketAddr,
        group_index: usize,
        trigger: u32,
        failure_class: &'static str,
        host: Option<&'a str>,
        reason: &'static str,
    },
    UpstreamConnected {
        upstream_addr: SocketAddr,
        upstream_rtt_ms: Option<u64>,
    },
    UpstreamConnectFailed {
        addr: SocketAddr,
        rtt_ms: u64,
        kind: io::ErrorKind,
    },
    UpstreamSocketCreated,
    UpstreamProtectAttempted,
    UpstreamProtectSucceeded,
    UpstreamProtectRejected,
    UpstreamProtectError,
    UpstreamApplicationBytesForwarded {
        bytes: u64,
        epoch_ms: u64,
    },
    ApplicationTraffic {
        sent: u64,
        received: u64,
    },
    QuicMigrationStatus {
        target: SocketAddr,
        status: &'static str,
        reason: &'static str,
    },
    TlsHandshakeCompleted {
        target: SocketAddr,
        elapsed_ms: u64,
    },
}

impl RuntimeEvent<'_> {
    pub fn deliver(self, sink: &dyn RuntimeTelemetrySink) {
        match self {
            Self::ListenerStarted { bind_addr, max_clients, group_count } => {
                sink.on_listener_started(bind_addr, max_clients, group_count);
            }
            Self::ListenerStopped => sink.on_listener_stopped(),
            Self::ClientSlotExhausted => sink.on_client_slot_exhausted(),
            Self::ClientAccepted => sink.on_client_accepted(),
            Self::ClientFinished => sink.on_client_finished(),
            Self::ClientError { error } => sink.on_client_error(error),
            Self::WsTunnelEscalation { target, dc, success } => sink.on_ws_tunnel_escalation(target, dc, success),
            Self::WsTunnelFakeSniActive { target, dc } => sink.on_ws_tunnel_fake_sni_active(target, dc),
            Self::RouteSelected { target, group_index, host, reason } => {
                sink.on_route_selected(target, group_index, host, reason);
            }
            Self::FailureClassified { target, failure, host } => sink.on_failure_classified(target, failure, host),
            Self::RouteAdvanced { target, previous_group_index, next_group_index, trigger, host } => {
                sink.on_route_advanced(target, previous_group_index, next_group_index, trigger, host);
            }
            Self::AdaptiveOverride { target, group_index, trigger, failure_class, host, reason } => {
                sink.on_adaptive_override(target, group_index, trigger, failure_class, host, reason);
            }
            Self::UpstreamConnected { upstream_addr, upstream_rtt_ms } => {
                sink.on_upstream_connected(upstream_addr, upstream_rtt_ms);
            }
            Self::UpstreamConnectFailed { addr, rtt_ms, kind } => sink.on_upstream_connect_failed(addr, rtt_ms, kind),
            Self::UpstreamSocketCreated => sink.on_upstream_socket_created(),
            Self::UpstreamProtectAttempted => sink.on_upstream_protect_attempted(),
            Self::UpstreamProtectSucceeded => sink.on_upstream_protect_succeeded(),
            Self::UpstreamProtectRejected => sink.on_upstream_protect_rejected(),
            Self::UpstreamProtectError => sink.on_upstream_protect_error(),
            Self::UpstreamApplicationBytesForwarded { bytes, epoch_ms } => {
                sink.on_upstream_application_bytes_forwarded(bytes, epoch_ms);
            }
            Self::ApplicationTraffic { sent, received } => sink.on_application_traffic(sent, received),
            Self::QuicMigrationStatus { target, status, reason } => {
                sink.on_quic_migration_status(target, status, reason);
            }
            Self::TlsHandshakeCompleted { target, elapsed_ms } => sink.on_tls_handshake_completed(target, elapsed_ms),
        }
    }
}

/// Per-event telemetry port for a running proxy.
///
/// Required methods cover the listener/client/route lifecycle; the
/// default-bodied methods are optional observation points an implementer may
/// override. See the module docs for the stability contract.
pub trait RuntimeTelemetrySink: Send + Sync {
    fn on_listener_started(&self, bind_addr: ListenerAddress, max_clients: usize, group_count: usize);

    fn on_listener_stopped(&self);

    fn on_client_accepted(&self);

    fn on_client_finished(&self);

    fn on_client_error(&self, error: &io::Error);

    fn on_route_selected(&self, target: SocketAddr, group_index: usize, host: Option<&str>, phase: &'static str);

    fn on_failure_classified(&self, target: SocketAddr, failure: &ClassifiedFailure, host: Option<&str>);

    fn on_client_slot_exhausted(&self) {}

    fn on_upstream_connected(&self, _upstream_addr: SocketAddr, _rtt_ms: Option<u64>) {}

    /// Notify that an upstream TCP connect attempt **failed**.
    ///
    /// `rtt_ms` is the wall-clock time from connect-start to the error arm
    /// (i.e. `Instant::now().duration_since(started).as_millis()` measured at
    /// the producer site); `kind` is the [`io::ErrorKind`] that classified
    /// the failure. The sink does NOT receive the underlying `io::Error`
    /// itself — only the categorical kind — so that no host / address /
    /// errno-string leaks into sinks that re-emit at lower trust levels.
    ///
    /// Default body is a no-op so existing impls don't have to change; only
    /// consumers that want failure-path timing override.
    ///
    /// Cancel-safety: the caller emits synchronously between `Instant::now()`
    /// capture and the error return — no `.await` is interposed.
    fn on_upstream_connect_failed(&self, _addr: SocketAddr, _rtt_ms: u64, _kind: io::ErrorKind) {}

    /// Called after an outbound TCP socket has been created for the proxy
    /// data plane and before any connect/protect outcome is known.
    ///
    /// The sink receives no fd, endpoint, host, or raw error details. Consumers
    /// that need owner-specific evidence count this as a socket-creation
    /// attempt boundary only. Default body is a no-op so existing sinks remain
    /// source-compatible.
    fn on_upstream_socket_created(&self) {}

    /// Called before the proxy data plane asks the platform protect layer to
    /// protect a newly-created outbound TCP socket.
    ///
    /// This hook intentionally carries no fd/path/endpoint. It is emitted only
    /// when the proxy owner passed a protect path and therefore requested
    /// protection for that socket.
    fn on_upstream_protect_attempted(&self) {}

    /// Called when the proxy data plane's requested socket protection succeeds.
    fn on_upstream_protect_succeeded(&self) {}

    /// Called when requested socket protection is denied by policy/permission.
    fn on_upstream_protect_rejected(&self) {}

    /// Called when requested socket protection fails for an operational reason
    /// other than policy rejection.
    fn on_upstream_protect_error(&self) {}

    /// Called after application payload bytes from the accepted client have
    /// been committed to the upstream TCP socket.
    ///
    /// Counts exclude SOCKS/HTTP proxy handshake bytes and upstream-SOCKS
    /// control handshake bytes. They include exactly the byte count the desync
    /// sender reports as committed to the real upstream write path; fake/desync
    /// overhead is excluded when the sender can distinguish it.
    fn on_upstream_application_bytes_forwarded(&self, _bytes: u64, _epoch_ms: u64) {}

    /// Called with application payload for user-visible traffic totals, TCP and
    /// UDP: `sent` went to the upstream and `received` went to the client.
    fn on_application_traffic(&self, _sent: u64, _received: u64) {}

    /// Called when the first upstream response is received for a TLS connection,
    /// measuring the round-trip for the ClientHello -> ServerHello exchange.
    /// Only called when the first outbound request starts with a TLS record byte (0x16).
    fn on_tls_handshake_completed(&self, _target: SocketAddr, _latency_ms: u64) {}

    fn on_route_advanced(
        &self,
        target: SocketAddr,
        from_group: usize,
        to_group: usize,
        trigger: u32,
        host: Option<&str>,
    );

    fn on_adaptive_override(
        &self,
        _target: SocketAddr,
        _group_index: usize,
        _trigger_mask: u32,
        _failure_class: &'static str,
        _host: Option<&str>,
        _reason: &'static str,
    ) {
    }

    fn on_retry_paced(&self, _target: SocketAddr, _group_index: usize, _reason: &'static str, _backoff_ms: u64) {}

    fn on_morph_hint_applied(&self, _target: SocketAddr, _policy_id: &str, _family: &str) {}

    fn on_morph_rollback(&self, _target: SocketAddr, _policy_id: &str, _reason: &str) {}

    fn on_host_autolearn_state(
        &self,
        enabled: bool,
        learned_host_count: usize,
        penalized_host_count: usize,
        blocked_host_count: usize,
        last_block_signal: Option<&str>,
        last_block_provider: Option<&str>,
    );

    fn on_host_autolearn_event(&self, action: &'static str, host: Option<&str>, group_index: Option<usize>);

    /// Called when a connection target is identified as a known Telegram DC.
    /// Fired for all Telegram IP connections, regardless of WS tunnel config.
    fn on_telegram_dc_detected(&self, _target: SocketAddr, _dc: u8) {}

    /// Called when the runtime escalates from desync to WS tunnel (fallback mode).
    fn on_ws_tunnel_escalation(&self, _target: SocketAddr, _dc: u8, _success: bool) {}

    /// Called when a WS-tunnel handshake succeeds with the fake-SNI cover
    /// active (TLS certificate verification disabled). Fires only on the
    /// fake-SNI path, so the cumulative counter is a deploy-time signal that
    /// insecure-SNI connections are actually being established. Default body
    /// is empty so adding this hook is non-breaking.
    fn on_ws_tunnel_fake_sni_active(&self, _target: SocketAddr, _dc: u8) {}

    fn on_quic_migration_status(&self, _target: SocketAddr, _status: &'static str, _reason: &'static str) {}

    fn on_direct_path_learning_signal(
        &self,
        _authority: &str,
        _ip_set_digest: &str,
        _event: &'static str,
        _strategy_family: Option<&str>,
        _app_scope: Option<&str>,
    ) {
    }

    /// Called once per runtime construction with the
    /// [`RuntimeDecisionSnapshot`] derived from the current runtime context. Sinks may
    /// project it into structured telemetry, dump for debug, or ignore.
    /// Default body is empty so adding this hook is non-breaking — existing
    /// sinks continue to compile and emit no decision-snapshot event.
    ///
    /// No `schemaVersion` is bumped: the snapshot is the runtime's
    /// per-feature view of `ProxyRuntimeContext` (whose wire shape is
    /// owned by `ripdpi-proxy-config`) and carries no schema-versioned
    /// fields of its own.
    fn on_runtime_decision_snapshot(&self, _snapshot: &RuntimeDecisionSnapshot) {}
}
