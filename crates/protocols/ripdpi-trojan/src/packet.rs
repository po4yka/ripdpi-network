use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;
use std::task::{Poll, ready};
use std::time::Duration;

use ripdpi_packet_io::relay::{PacketDatagrams, PacketRelay, RelayFuture, RelayStream};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

use super::{
    MAX_UDP_PAYLOAD, TrojanAddr, TrojanClient, TrojanClientConfig, TrojanError, TrojanUdpReader, encode_udp_packet,
};

fn target(address: SocketAddr) -> TrojanAddr {
    match address.ip() {
        IpAddr::V4(ip) => TrojanAddr::Ipv4(ip),
        IpAddr::V6(ip) => TrojanAddr::Ipv6(ip),
    }
}

fn error(err: TrojanError) -> io::Error {
    match err {
        TrojanError::Io(err) => err,
        _ => io::ErrorKind::InvalidData.into(),
    }
}

impl PacketRelay for TrojanClientConfig {
    fn server(&self) -> io::Result<SocketAddr> {
        let ip = self.server_host.parse::<IpAddr>().map_err(|_| io::ErrorKind::InvalidInput)?;
        if self.server_port == 0 || self.password.is_empty() || self.normalized_server_name().is_err() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(SocketAddr::new(ip, self.server_port))
    }

    /// # Cancel safety:
    /// cancel-safe: dropping the connection future closes the pending socket and TLS stream.
    fn connect_tcp(&self, address: SocketAddr) -> RelayFuture<'_, Box<dyn RelayStream>> {
        Box::pin(async move {
            self.server()?;
            let stream = TrojanClient::connect_tcp(self, &target(address), address.port(), &[]).await.map_err(error)?;
            Ok(Box::new(stream) as Box<dyn RelayStream>)
        })
    }

    /// # Cancel safety:
    /// cancel-safe: dropping the connection future closes the pending socket and TLS stream.
    fn connect_udp(&self) -> RelayFuture<'_, Box<dyn PacketDatagrams>> {
        Box::pin(async move {
            self.server()?;
            let stream = TrojanClient::connect_udp_associate(self).await.map_err(error)?;
            Ok(Box::new(DatagramStream::new(stream)) as Box<dyn PacketDatagrams>)
        })
    }
}

// ATYP, IPv6 address, port, payload length and CRLF. Packet routes use numeric addresses only.
const MAX_FRAME: usize = 1 + 16 + 2 + 2 + 2 + MAX_UDP_PAYLOAD;

struct ReceiveState {
    stream: Box<dyn AsyncRead + Unpin + Send>,
    reader: TrojanUdpReader,
}

// The worker can interrupt a read to send a datagram. Keep the decoder across
// polls, and never lock a stream across a suspension.
struct DatagramStream {
    input: Mutex<ReceiveState>,
    output: Mutex<Option<Box<dyn AsyncWrite + Unpin + Send>>>,
}

impl DatagramStream {
    fn new(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (read, write) = tokio::io::split(stream);
        Self {
            input: Mutex::new(ReceiveState { stream: Box::new(read), reader: TrojanUdpReader::default() }),
            output: Mutex::new(Some(Box::new(write))),
        }
    }
}

impl PacketDatagrams for DatagramStream {
    fn max_payload(&self) -> usize {
        MAX_UDP_PAYLOAD
    }

    /// # Cancel safety:
    /// cancel-safe: cancellation drops the owned writer and invalidates the association.
    fn send<'a>(
        &'a self,
        address: SocketAddr,
        payload: &'a [u8],
        timeout: Duration,
        invalidated: &'a CancellationToken,
    ) -> RelayFuture<'a, ()> {
        Box::pin(async move {
            if payload.len() > self.max_payload() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let frame = encode_udp_packet(&target(address), address.port(), payload).map_err(error)?;
            if invalidated.is_cancelled() {
                return Err(io::ErrorKind::ConnectionAborted.into());
            }
            let mut writer =
                self.output.lock().map_err(|_| io::ErrorKind::BrokenPipe)?.take().ok_or(io::ErrorKind::WouldBlock)?;
            let retire = invalidated.drop_guard_ref();
            tokio::time::timeout(timeout, async {
                writer.write_all(&frame).await?;
                // The first write can still be buffered with the deferred Trojan header.
                writer.flush().await
            })
            .await
            .map_err(|_| io::ErrorKind::TimedOut)??;
            *self.output.lock().map_err(|_| io::ErrorKind::BrokenPipe)? = Some(writer);
            retire.disarm();
            Ok(())
        })
    }

    /// # Cancel safety:
    /// cancel-safe: interrupted reads leave all partial frame bytes in the session reader.
    fn receive<'a>(&'a self, invalidated: &'a CancellationToken) -> RelayFuture<'a, (SocketAddr, Vec<u8>)> {
        Box::pin(async move {
            let read = poll_fn(|cx| {
                let mut state = self.input.lock().map_err(|_| io::ErrorKind::BrokenPipe)?;
                let ReceiveState { stream, reader } = &mut *state;
                // Include bytes from an interrupted read and any read-ahead from a previous frame.
                let mut limited = stream.take((MAX_FRAME - reader.buffer.len()) as u64);
                let result = std::pin::pin!(reader.read_packet(&mut limited)).poll(cx);
                let packet = ready!(result).map_err(error)?;
                if packet.payload.len() > MAX_UDP_PAYLOAD {
                    return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
                }
                let ip = match packet.addr {
                    TrojanAddr::Ipv4(ip) => IpAddr::V4(ip),
                    TrojanAddr::Ipv6(ip) => IpAddr::V6(ip),
                    TrojanAddr::Domain(_) => return Poll::Ready(Err(io::ErrorKind::InvalidData.into())),
                };
                Poll::Ready(Ok((SocketAddr::new(ip, packet.port), packet.payload)))
            });
            tokio::select! {
                biased;
                _ = invalidated.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
                result = read => result.inspect_err(|_| invalidated.cancel()),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// # Cancel safety:
    /// cancel-safe: all partial frames and both ends of the stream are local to the test.
    #[tokio::test]
    async fn receive_survives_interruption_and_preserves_read_ahead() {
        let (client, mut server) = tokio::io::duplex(32_768);
        let stream = DatagramStream::new(client);
        let invalid = CancellationToken::new();
        let source = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let first = b"\x01\xc0\x00\x02\x35\x00\x35\x00\x03\r\nabc";
        server.write_all(&first[..6]).await.unwrap();
        tokio::select! {
            biased;
            _ = stream.receive(&invalid) => panic!("partial frame delivered"),
            _ = std::future::ready(()) => {}
        }
        stream.send(source, b"query", Duration::from_secs(1), &invalid).await.unwrap();
        let mut request = [0; 16];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"\x01\xc0\x00\x02\x35\x00\x35\x00\x05\r\nquery");
        server.write_all(&first[6..]).await.unwrap();
        let other: SocketAddr = "[2001:db8::99]:53".parse().unwrap();
        let large = encode_udp_packet(&target(other), 53, &vec![7; MAX_UDP_PAYLOAD]).unwrap();
        server.write_all(&large).await.unwrap();
        server.write_all(&large).await.unwrap();
        let first = stream.receive(&invalid).await.unwrap();
        assert_eq!(first, (source, b"abc".to_vec()));
        for _ in 0..2 {
            let event = stream.receive(&invalid).await.unwrap();
            assert_eq!(event, (other, vec![7; MAX_UDP_PAYLOAD]));
        }
    }

    /// # Cancel safety:
    /// cancel-safe: all pending IO belongs to this local stream pair.
    #[tokio::test]
    async fn pending_receive_does_not_block_a_send() {
        let (client, mut server) = tokio::io::duplex(64);
        let stream = DatagramStream::new(client);
        let invalid = CancellationToken::new();
        let target = "192.0.2.53:53".parse::<SocketAddr>().unwrap();
        let timeout = Duration::from_secs(1);
        let receive = stream.receive(&invalid);
        tokio::pin!(receive);
        tokio::select! {
            biased;
            _ = &mut receive => panic!("no reply yet"),
            result = tokio::time::timeout(timeout, stream.send(target, b"query", timeout, &invalid)) => {
                result.expect("write behind pending read").unwrap();
            }
        }
        let mut request = [0; 16];
        server.read_exact(&mut request).await.unwrap();
        server.write_all(&request).await.unwrap();
        let event = tokio::time::timeout(timeout, receive).await.unwrap().unwrap();
        assert_eq!(event, (target, b"query".to_vec()));
    }

    /// # Cancel safety:
    /// cancel-safe: cancellation retires the partially written session and the local test peer.
    #[tokio::test]
    async fn interrupted_write_retires_stream_but_oversize_send_does_not() {
        let (client, _server) = tokio::io::duplex(1);
        let stream = DatagramStream::new(client);
        let invalid = CancellationToken::new();
        let target = "[2001:db8::1]:53".parse::<SocketAddr>().unwrap();
        let timeout = Duration::from_secs(1);
        let err = stream.send(target, &vec![0; MAX_UDP_PAYLOAD + 1], timeout, &invalid).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(!invalid.is_cancelled());
        tokio::select! {
            biased;
            _ = stream.send(target, b"query", timeout, &invalid) => panic!("write must block"),
            _ = std::future::ready(()) => {}
        }
        assert!(invalid.is_cancelled());
        let err = stream.send(target, b"next", timeout, &invalid).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }

    /// # Cancel safety:
    /// cancel-safe: the local test stream is dropped with its receive future.
    #[tokio::test]
    async fn domain_and_oversized_replies_retire_the_numeric_association() {
        for frame in [
            encode_udp_packet(&TrojanAddr::Domain("resolver.test".into()), 53, b"reply").unwrap(),
            encode_udp_packet(&TrojanAddr::Ipv4(std::net::Ipv4Addr::LOCALHOST), 53, &vec![0; MAX_UDP_PAYLOAD + 1])
                .unwrap(),
        ] {
            let (client, mut server) = tokio::io::duplex(MAX_FRAME);
            let stream = DatagramStream::new(client);
            let invalid = CancellationToken::new();
            server.write_all(&frame).await.unwrap();
            assert_eq!(stream.receive(&invalid).await.unwrap_err().kind(), io::ErrorKind::InvalidData);
            assert!(invalid.is_cancelled());
        }
    }
}
