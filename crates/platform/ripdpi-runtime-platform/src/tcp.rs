//! TCP introspection, receive-side TTL, and retransmit-capability detection.

pub use crate::raw_packet::retransmit::{seqovl_supported, supports_fake_retransmit};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use ripdpi_privileged_ops::enable_recv_ttl;
pub use ripdpi_privileged_ops::{
    TcpAckProgress, TcpActivationState, TcpStageWait, read_chunk_with_ttl, tcp_ack_progress, tcp_activation_state,
    tcp_round_trip_time_ms, tcp_segment_hint, tcp_total_retransmissions,
};

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn enable_recv_ttl(_stream: &std::net::TcpStream) -> std::io::Result<()> {
    Ok(())
}
