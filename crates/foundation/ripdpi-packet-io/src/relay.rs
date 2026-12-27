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
    fn server(&self) -> io::Result<SocketAddr>;
    fn connect_tcp(&self, target: SocketAddr) -> RelayFuture<'_, Box<dyn RelayStream>>;
    fn connect_udp(&self) -> RelayFuture<'_, Box<dyn PacketDatagrams>>;
}

pub trait PacketDatagrams: Send + Sync {
    fn max_payload(&self) -> usize;
    fn send<'a>(
        &'a self,
        target: SocketAddr,
        payload: &'a [u8],
        timeout: Duration,
        invalidated: &'a CancellationToken,
    ) -> RelayFuture<'a, ()>;
    fn receive<'a>(&'a self, invalidated: &'a CancellationToken) -> RelayFuture<'a, (SocketAddr, Vec<u8>)>;
}
