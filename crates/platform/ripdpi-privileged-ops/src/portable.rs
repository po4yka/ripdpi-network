use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream, UdpSocket};
use std::os::fd::AsRawFd;
use std::time::Duration;

use ripdpi_capabilities::{CapabilityOutcome, CapabilityUnavailable, RuntimeCapability};
use ripdpi_packets::TcpSegmentHint;

use crate::{TcpAckProgress, TcpActivationState};

fn unsupported_socket_option<T>() -> io::Result<T> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "only supported on Linux/Android"))
}

pub fn enable_tcp_fastopen_connect<T>(_socket: &T) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn set_tcp_md5sig(_stream: &TcpStream, _key_len: u16) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn original_dst(_stream: &TcpStream) -> io::Result<SocketAddr> {
    unsupported_socket_option()
}

pub fn attach_drop_sack(_stream: &TcpStream) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn detach_drop_sack(_stream: &TcpStream) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn set_tcp_window_clamp(_stream: &TcpStream, _size: u32) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn get_rcvbuf(_fd: &impl AsRawFd) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

pub fn get_tcp_window_clamp(_stream: &TcpStream) -> io::Result<u32> {
    Err(io::ErrorKind::Unsupported.into())
}

pub fn set_rcvbuf(_fd: &impl AsRawFd, _size: u32) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn attach_strip_timestamps(_stream: &TcpStream) -> io::Result<()> {
    unsupported_socket_option()
}

pub fn bind_udp_low_port(_socket: &UdpSocket, _local_ip: IpAddr, _max_port: u16) -> io::Result<u16> {
    unsupported_socket_option()
}

pub fn wait_tcp_stage(_stream: &TcpStream, _wait_send: bool, _await_interval: Duration) -> io::Result<()> {
    unsupported_socket_option()
}

fn unavailable_tcp_info<T>() -> io::Result<Option<T>> {
    Ok(None)
}

pub fn tcp_segment_hint(_stream: &TcpStream) -> io::Result<Option<TcpSegmentHint>> {
    unavailable_tcp_info()
}

pub fn tcp_activation_state(_stream: &TcpStream) -> io::Result<Option<TcpActivationState>> {
    unavailable_tcp_info()
}

pub fn tcp_round_trip_time_ms(_stream: &TcpStream) -> io::Result<Option<u64>> {
    unavailable_tcp_info()
}

pub fn tcp_total_retransmissions<T: AsRawFd>(_socket: &T) -> io::Result<Option<u32>> {
    unavailable_tcp_info()
}

pub fn tcp_ack_progress<T: AsRawFd>(_socket: &T) -> io::Result<Option<TcpAckProgress>> {
    unavailable_tcp_info()
}

pub fn enable_recv_ttl(_stream: &TcpStream) -> io::Result<()> {
    crate::unsupported()
}

pub fn read_chunk_with_ttl(stream: &TcpStream, buf: &mut [u8]) -> io::Result<(usize, Option<u8>)> {
    use std::io::Read;
    Ok(((&*stream).read(buf)?, None))
}

pub fn try_set_stream_ttl_with_outcome(_stream: &TcpStream, _ttl: u8) -> CapabilityOutcome<()> {
    CapabilityOutcome::Unavailable {
        capability: RuntimeCapability::TtlWrite,
        reason: CapabilityUnavailable::Unsupported,
    }
}
