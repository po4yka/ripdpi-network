use std::future::poll_fn;
use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::task::{Poll, ready};
use std::time::Duration;

use ripdpi_trojan::{MAX_UDP_PAYLOAD, TrojanAddr, TrojanError, TrojanUdpReader, encode_udp_packet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, Take};
use tokio_util::sync::CancellationToken;

use super::TargetAddr;
use super::udp::UdpSessionEvent;

pub(super) fn target(address: &TargetAddr) -> io::Result<(TrojanAddr, u16)> {
    match address {
        TargetAddr::Ip(SocketAddr::V4(addr)) => Ok((TrojanAddr::Ipv4(*addr.ip()), addr.port())),
        TargetAddr::Ip(SocketAddr::V6(addr)) => Ok((TrojanAddr::Ipv6(*addr.ip()), addr.port())),
        TargetAddr::Domain(name, port) if !name.is_empty() => Ok((TrojanAddr::Domain(name.clone()), *port)),
        // The wire format cannot preserve both a name and its pinned IP.
        TargetAddr::ResolvedDomain(..) | TargetAddr::Domain(..) => Err(io::ErrorKind::InvalidInput.into()),
    }
}

pub(super) fn error(err: TrojanError) -> io::Error {
    match err {
        TrojanError::Io(err) => err,
        _ => io::ErrorKind::InvalidData.into(),
    }
}

// ATYP, domain length, domain, port, payload length and CRLF.
const MAX_FRAME: u64 = (1 + 1 + 255 + 2 + 2 + 2 + MAX_UDP_PAYLOAD) as u64;

struct ReceiveState {
    stream: Take<Box<dyn AsyncRead + Unpin + Send>>,
    reader: TrojanUdpReader,
}

// The worker can interrupt a read to send a datagram. Keep the decoder and
// read budget across polls, and never lock a stream across a suspension.
pub(super) struct DatagramStream {
    input: Mutex<ReceiveState>,
    output: Mutex<Option<Box<dyn AsyncWrite + Unpin + Send>>>,
}

impl DatagramStream {
    pub(super) fn new(stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static) -> Self {
        let (read, write) = tokio::io::split(stream);
        let read: Box<dyn AsyncRead + Unpin + Send> = Box::new(read);
        Self {
            input: Mutex::new(ReceiveState { stream: read.take(MAX_FRAME), reader: TrojanUdpReader::default() }),
            output: Mutex::new(Some(Box::new(write))),
        }
    }

    /// # Cancel safety:
    /// cancel-safe: cancellation drops the owned writer and invalidates the association.
    pub(super) async fn send(
        &self,
        address: &TargetAddr,
        payload: &[u8],
        timeout: Duration,
        invalidated: &CancellationToken,
    ) -> io::Result<()> {
        if payload.len() > MAX_UDP_PAYLOAD {
            return Err(ripdpi_socket_errors::OsError::MessageTooLong.into());
        }
        let (addr, port) = target(address)?;
        let frame = encode_udp_packet(&addr, port, payload).map_err(error)?;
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
    }

    /// # Cancel safety:
    /// cancel-safe: interrupted reads leave all partial frame bytes in the session reader.
    pub(super) async fn receive(&self, invalidated: &CancellationToken) -> io::Result<UdpSessionEvent> {
        let read = poll_fn(|cx| {
            let mut state = self.input.lock().map_err(|_| io::ErrorKind::BrokenPipe)?;
            let ReceiveState { stream, reader } = &mut *state;
            let result = std::pin::pin!(reader.read_packet(stream)).poll(cx);
            let packet = ready!(result).map_err(|err| {
                invalidated.cancel();
                error(err)
            })?;
            if packet.payload.len() > MAX_UDP_PAYLOAD {
                invalidated.cancel();
                return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
            }
            let (target, header) = match packet.addr {
                TrojanAddr::Ipv4(ip) => (TargetAddr::Ip(SocketAddr::new(ip.into(), packet.port)), 11),
                TrojanAddr::Ipv6(ip) => (TargetAddr::Ip(SocketAddr::new(ip.into(), packet.port)), 23),
                TrojanAddr::Domain(name) => {
                    let len = name.len();
                    (TargetAddr::Domain(name, packet.port), 8 + len)
                }
            };
            // Credit the decoded frame only. The reader can already hold bytes of the next one.
            stream.set_limit(stream.limit() + (header + packet.payload.len()) as u64);
            Poll::Ready(Ok(UdpSessionEvent::Datagram { payload: packet.payload, target }))
        });
        tokio::select! {
            biased;
            _ = invalidated.cancelled() => Err(io::ErrorKind::ConnectionAborted.into()),
            result = read => result,
        }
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
        let source = TargetAddr::Ip("192.0.2.53:53".parse().unwrap());
        let first = b"\x01\xc0\x00\x02\x35\x00\x35\x00\x03\r\nabc";
        server.write_all(&first[..6]).await.unwrap();
        tokio::select! {
            biased;
            _ = stream.receive(&invalid) => panic!("partial frame delivered"),
            _ = std::future::ready(()) => {}
        }
        stream.send(&source, b"query", Duration::from_secs(1), &invalid).await.unwrap();
        let mut request = [0; 16];
        server.read_exact(&mut request).await.unwrap();
        assert_eq!(&request, b"\x01\xc0\x00\x02\x35\x00\x35\x00\x05\r\nquery");
        server.write_all(&first[6..]).await.unwrap();
        let large = encode_udp_packet(&TrojanAddr::Domain("a".repeat(255)), 53, &vec![7; MAX_UDP_PAYLOAD]).unwrap();
        server.write_all(&large).await.unwrap();
        server.write_all(&large).await.unwrap();
        let first = stream.receive(&invalid).await.unwrap();
        assert!(
            matches!(first, UdpSessionEvent::Datagram { target, payload } if target == source && payload == b"abc")
        );
        for _ in 0..2 {
            let event = stream.receive(&invalid).await.unwrap();
            assert!(matches!(event, UdpSessionEvent::Datagram { payload, .. } if payload == vec![7; MAX_UDP_PAYLOAD]));
        }
    }

    /// # Cancel safety:
    /// cancel-safe: all pending IO belongs to this local stream pair.
    #[tokio::test]
    async fn pending_receive_does_not_block_a_send() {
        let (client, mut server) = tokio::io::duplex(64);
        let stream = DatagramStream::new(client);
        let invalid = CancellationToken::new();
        let target = TargetAddr::Ip("192.0.2.53:53".parse().unwrap());
        let timeout = Duration::from_secs(1);
        let receive = stream.receive(&invalid);
        tokio::pin!(receive);
        tokio::select! {
            biased;
            _ = &mut receive => panic!("no reply yet"),
            result = tokio::time::timeout(timeout, stream.send(&target, b"query", timeout, &invalid)) => {
                result.expect("write behind pending read").unwrap();
            }
        }
        let mut request = [0; 16];
        server.read_exact(&mut request).await.unwrap();
        server.write_all(&request).await.unwrap();
        let event = tokio::time::timeout(timeout, receive).await.unwrap().unwrap();
        assert!(matches!(event, UdpSessionEvent::Datagram { payload, .. } if payload == b"query"));
    }

    /// # Cancel safety:
    /// cancel-safe: cancellation retires the partially written session and the local test peer.
    #[tokio::test]
    async fn interrupted_write_retires_stream_but_oversize_send_does_not() {
        let (client, _server) = tokio::io::duplex(1);
        let stream = DatagramStream::new(client);
        let invalid = CancellationToken::new();
        let target = TargetAddr::Ip("[2001:db8::1]:53".parse().unwrap());
        let timeout = Duration::from_secs(1);
        let err = stream.send(&target, &vec![0; MAX_UDP_PAYLOAD + 1], timeout, &invalid).await.unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMSGSIZE));
        assert!(!invalid.is_cancelled());
        tokio::select! {
            biased;
            _ = stream.send(&target, b"query", timeout, &invalid) => panic!("write must block"),
            _ = std::future::ready(()) => {}
        }
        assert!(invalid.is_cancelled());
        let err = stream.send(&target, b"next", timeout, &invalid).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::ConnectionAborted);
    }
}
