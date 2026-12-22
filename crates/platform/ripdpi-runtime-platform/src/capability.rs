//! Runtime capability probes and process helpers.

mod process;

pub use self::process::{
    daemonize, detected_parallelism, install_shutdown_signal_handlers, request_shutdown, reset_shutdown_request,
    shutdown_requested,
};
pub use ripdpi_capabilities::{CapabilityOutcome, CapabilityUnavailable, RuntimeCapability};
pub use ripdpi_privileged_ops::{detect_default_ttl, try_set_stream_ttl_with_outcome};
