#![forbid(unsafe_code)]

use std::future::Future;
use std::io;
use std::ops::ControlFlow;
use tokio_util::sync::CancellationToken;

pub mod device;
mod pipe;
pub mod relay;
pub use pipe::PacketPipe;

pub trait PacketIo: Send + Sync {
    fn try_recv(&self, packet: &mut [u8]) -> io::Result<usize>;
    fn try_send(&self, packet: &[u8]) -> io::Result<usize>;
    fn readable(&self) -> impl Future<Output = io::Result<()>> + Send;
    fn writable(&self) -> impl Future<Output = io::Result<()>> + Send;
}

pub trait PacketLoop: Send {
    fn cancellation(&self) -> &CancellationToken;
    fn cycle(&mut self, port: &impl PacketIo) -> impl Future<Output = io::Result<ControlFlow<()>>> + Send;
    fn shutdown(&mut self) -> impl Future<Output = ()> + Send;
}

/// # Cancel safety:
/// NOT cancel-safe: signal the loop token and await completion so the owner drains its tasks before releasing the port.
pub async fn run(mut state: impl PacketLoop, port: &impl PacketIo, ready: impl FnOnce()) -> io::Result<()> {
    let result = if state.cancellation().is_cancelled() {
        Ok(())
    } else {
        ready();
        loop {
            if state.cancellation().is_cancelled() {
                break Ok(());
            }
            match state.cycle(port).await {
                Ok(ControlFlow::Continue(())) => {}
                Ok(ControlFlow::Break(())) => break Ok(()),
                Err(error) => break Err(error),
            }
        }
    };
    state.cancellation().cancel();
    state.shutdown().await;
    result
}
