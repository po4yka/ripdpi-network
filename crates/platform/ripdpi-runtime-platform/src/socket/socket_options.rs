//! Fast Open state, non-consuming reads and receive-window telemetry.

use std::io;
use std::net::TcpStream;
use std::os::fd::AsRawFd;

#[cfg(test)]
mod tests;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn tcp_fastopen_connect_active(stream: &TcpStream) -> bool {
    nix::sys::socket::getsockopt(stream, nix::sys::socket::sockopt::TcpFastOpenConnect).unwrap_or(false)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn tcp_fastopen_connect_active(_stream: &TcpStream) -> bool {
    false
}

pub fn peek(socket: &impl AsRawFd, buf: &mut [u8]) -> io::Result<usize> {
    nix::sys::socket::recv(socket.as_raw_fd(), buf, nix::sys::socket::MsgFlags::MSG_PEEK).map_err(io::Error::from)
}

pub fn set_tcp_window_clamp(stream: &TcpStream, size: u32) -> io::Result<()> {
    observe_window_option("window_clamp", size, ripdpi_privileged_ops::set_tcp_window_clamp(stream, size), || {
        ripdpi_privileged_ops::get_tcp_window_clamp(stream)
    })
}

pub fn set_rcvbuf(fd: &impl AsRawFd, size: u32) -> io::Result<()> {
    observe_window_option("receive_buffer", size, ripdpi_privileged_ops::set_rcvbuf(fd, size), || {
        ripdpi_privileged_ops::get_rcvbuf(fd)
    })
}

fn observe_window_option(
    option: &'static str,
    requested: u32,
    result: io::Result<()>,
    readback: impl FnOnce() -> io::Result<u32>,
) -> io::Result<()> {
    // Readback reports a kernel option value, not a negotiated scale or a wire window.
    match &result {
        Ok(()) => match readback() {
            Ok(effective) => tracing::info!(
                ring = "proxy",
                source = "tcp_socket_option",
                kind = "tcp_socket_option",
                option,
                requested,
                effective,
                outcome = "applied",
                "TCP socket option {} requested={} effective={}",
                option,
                requested,
                effective
            ),
            Err(error) => record_window_option_failure(option, requested, "readback_failed", &error),
        },
        Err(error) => {
            let outcome = if window_option_error_kind(error) == "unsupported" { "unsupported" } else { "failed" };
            record_window_option_failure(option, requested, outcome, error);
        }
    }
    result
}

fn window_option_error_kind(error: &io::Error) -> &'static str {
    if error.kind() == io::ErrorKind::Unsupported || error.raw_os_error() == Some(libc::ENOPROTOOPT) {
        return "unsupported";
    }
    match error.kind() {
        io::ErrorKind::PermissionDenied => "permission_denied",
        io::ErrorKind::InvalidInput => "invalid_input",
        io::ErrorKind::NotConnected => "not_connected",
        _ => "other",
    }
}

fn record_window_option_failure(option: &'static str, requested: u32, outcome: &'static str, error: &io::Error) {
    let io_error_kind = window_option_error_kind(error);
    tracing::warn!(
        ring = "proxy",
        source = "tcp_socket_option",
        kind = "tcp_socket_option",
        option,
        requested,
        outcome,
        io_error_kind,
        os_error_code = error.raw_os_error(),
        "TCP socket option {} requested={} was not verified",
        option,
        requested
    );
}
