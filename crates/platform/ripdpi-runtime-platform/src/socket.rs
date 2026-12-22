//! Socket readiness and options. The syscall owner selects the platform fallback.

mod readiness;
mod socket_options;

pub use self::readiness::{Interest, PollFd, poll, set_nonblocking};
pub use self::socket_options::{peek, set_rcvbuf, set_tcp_window_clamp, tcp_fastopen_connect_active};
pub use ripdpi_privileged_ops::{
    attach_drop_sack, attach_strip_timestamps, bind_udp_low_port, detach_drop_sack, enable_tcp_fastopen_connect,
    original_dst, set_tcp_md5sig, wait_tcp_stage,
};
pub use ripdpi_socket_errors::OsError;
