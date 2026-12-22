use serde::{Deserialize, Serialize};

/// Version of the vendored `client-field-report` contract (its `x-contract-version`).
pub const CLIENT_FIELD_REPORT_CONTRACT_VERSION: u32 = 2;

/// The `failure_stage` of a `client-field-report` v2 bucket. The serialized values are the schema
/// enum and equal the Kotlin `FieldFailureStage.wireValue` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldFailureStage {
    Dns,
    TcpConnect,
    TcpReset,
    TlsHandshake,
    RealityAuth,
    QuicHandshake,
    ProxyAuth,
    ProtocolError,
    IdleTimeout,
    Throttled,
    PostHandshakeStall,
    Unknown,
}

impl FieldFailureStage {
    pub const ALL: [Self; 12] = [
        Self::Dns,
        Self::TcpConnect,
        Self::TcpReset,
        Self::TlsHandshake,
        Self::RealityAuth,
        Self::QuicHandshake,
        Self::ProxyAuth,
        Self::ProtocolError,
        Self::IdleTimeout,
        Self::Throttled,
        Self::PostHandshakeStall,
        Self::Unknown,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::TcpConnect => "tcp_connect",
            Self::TcpReset => "tcp_reset",
            Self::TlsHandshake => "tls_handshake",
            Self::RealityAuth => "reality_auth",
            Self::QuicHandshake => "quic_handshake",
            Self::ProxyAuth => "proxy_auth",
            Self::ProtocolError => "protocol_error",
            Self::IdleTimeout => "idle_timeout",
            Self::Throttled => "throttled",
            Self::PostHandshakeStall => "post_handshake_stall",
            Self::Unknown => "unknown",
        }
    }
}
