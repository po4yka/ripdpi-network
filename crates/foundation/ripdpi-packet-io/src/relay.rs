//! The platform supplies a relay. The packet loop owns its connections and shutdown.
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

pub type RelayFuture<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

pub trait RelayStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<S: AsyncRead + AsyncWrite + Unpin + Send> RelayStream for S {}

pub trait PacketRelay: Send + Sync {
    /// Validate credentials and return the numeric server route before readiness.
    fn server(&self) -> io::Result<SocketAddr>;
    /// Dropping a connect future must close its pending socket.
    fn connect_tcp(&self, target: SocketAddr) -> RelayFuture<'_, Box<dyn RelayStream>>;
    fn connect_udp(&self) -> RelayFuture<'_, Box<dyn PacketDatagrams>>;
}

pub trait PacketDatagrams: Send + Sync {
    fn max_payload(&self) -> usize;
    /// Invalidate the association on any incomplete or cancelled write.
    fn send<'a>(
        &'a self,
        target: SocketAddr,
        payload: &'a [u8],
        timeout: Duration,
        invalidated: &'a CancellationToken,
    ) -> RelayFuture<'a, ()>;
    /// Preserve partial reads when a pending receive loses a race to a send.
    fn receive<'a>(&'a self, invalidated: &'a CancellationToken) -> RelayFuture<'a, (SocketAddr, Vec<u8>)>;
}
