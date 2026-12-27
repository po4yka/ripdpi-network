//! Nonblocking I/O for an owned descriptor that carries raw IP packets.

use ripdpi_packet_io::PacketIo;
use std::fs::File;
use std::io::{self, IoSliceMut, Read, Write};
use std::os::fd::OwnedFd;
use std::sync::Mutex;

use tokio::io::Interest;
use tokio::io::unix::AsyncFd;

// The largest non-jumbo IPv6 packet includes its 40-byte header.
const MAX_PACKET: usize = u16::MAX as usize + 40;

struct ReceiveBuffer {
    bytes: Box<[u8]>,
    pending: usize,
}

/// Owns a raw packet descriptor without creating or configuring an interface.
///
/// The descriptor must carry one raw IP packet per read/write, without a PI or
/// virtual-network header. Android VpnService and the socketpair harness use
/// this framing. Construct this adapter inside a Tokio runtime.
pub struct PacketFd {
    io: AsyncFd<File>,
    receive: Mutex<ReceiveBuffer>,
}

impl PacketFd {
    pub fn new(fd: OwnedFd) -> io::Result<Self> {
        let file = File::from(fd);
        ripdpi_runtime_platform::socket::set_nonblocking(&file)?;
        // SAFETY: File owns a stable open descriptor. The private AsyncFd keeps
        // File alive, and no method exposes or replaces its owned descriptor.
        let io = unsafe { AsyncFd::register(file) }.map_err(io::Error::from)?;
        let receive = Mutex::new(ReceiveBuffer { bytes: vec![0; MAX_PACKET].into_boxed_slice(), pending: 0 });
        Ok(Self { io, receive })
    }

    fn read_packet(&self, mut read: impl FnMut(&File) -> io::Result<usize>) -> io::Result<usize> {
        let result = self.io.try_io(Interest::READABLE, &mut read);
        // A deleted Linux TUN can report only ERROR. Check each interest alone.
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if matches!(&result, Err(error) if error.kind() == io::ErrorKind::WouldBlock) {
            return self.io.try_io(Interest::ERROR, read);
        }
        result
    }
}

impl PacketIo for PacketFd {
    /// # Cancel safety
    ///
    /// cancel-safe: this waits for readiness without reading a packet.
    async fn readable(&self) -> io::Result<()> {
        if self.receive.lock().map_err(|_| io::ErrorKind::Other)?.pending != 0 {
            return Ok(());
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let interest = Interest::READABLE | Interest::ERROR;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let interest = Interest::READABLE;
        self.io.ready(interest).await.map(|_| ())
    }

    /// # Cancel safety
    ///
    /// cancel-safe: this waits for readiness without writing a packet.
    async fn writable(&self) -> io::Result<()> {
        self.io.writable().await.map(|_| ())
    }

    fn try_recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        let mut receive = self.receive.lock().map_err(|_| io::ErrorKind::Other)?;
        if receive.pending != 0 {
            let n = receive.pending;
            if packet.len() < n {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            packet[..n].copy_from_slice(&receive.bytes[..n]);
            receive.pending = 0;
            return Ok(n);
        }

        // One readv consumes one packet. Use the caller's slice first so the
        // normal path needs no copy. Keep both parts for a larger retry.
        let capacity = packet.len();
        if capacity >= MAX_PACKET {
            return self.read_packet(|mut file| file.read(packet));
        }
        let n = self.read_packet(|mut file| {
            file.read_vectored(&mut [IoSliceMut::new(packet), IoSliceMut::new(&mut receive.bytes[capacity..])])
        })?;
        if n > capacity {
            receive.bytes[..capacity].copy_from_slice(packet);
            receive.pending = n;
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(n)
    }

    fn try_send(&self, packet: &[u8]) -> io::Result<usize> {
        self.io.try_io(Interest::WRITABLE, |mut file| file.write(packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::AsRawFd;
    use std::os::unix::net::UnixDatagram;
    use std::time::Duration;

    /// # Cancel safety
    /// The endpoints own all queued packets until the test returns.
    #[tokio::test]
    async fn short_reads_preserve_the_whole_packet_on_both_adapters() {
        async fn check(port: &impl PacketIo) {
            for capacity in [16, 0, 127] {
                tokio::time::timeout(Duration::from_secs(1), port.readable()).await.unwrap().unwrap();
                let error = port.try_recv(&mut vec![0; capacity]).unwrap_err();
                assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            }
            let mut bytes = [0; 128];
            assert_eq!(port.try_recv(&mut bytes).unwrap(), 128);
            assert_eq!(bytes, std::array::from_fn(|i| i as u8));
            assert_eq!(port.try_recv(&mut bytes).unwrap(), 3);
            assert_eq!(&bytes[..3], b"end");
        }
        let packet: [u8; 128] = std::array::from_fn(|i| i as u8);
        let (device, peer) = UnixDatagram::pair().unwrap();
        let fd = PacketFd::new(device.into()).unwrap();
        let (pipe, other) = ripdpi_packet_io::PacketPipe::pair(128, 2).unwrap();
        for bytes in [packet.as_slice(), b"end"] {
            peer.send(bytes).unwrap();
            other.try_send(bytes).unwrap();
        }
        check(&fd).await;
        check(&pipe).await;
    }

    #[tokio::test]
    /// # Cancel safety
    ///
    /// cancel-safe: all descriptor ownership is local; readiness waits consume no packet.
    async fn packet_bytes_and_readiness_survive_empty_reads() {
        let (device, peer) = UnixDatagram::pair().expect("socketpair");
        peer.set_read_timeout(Some(Duration::from_secs(1))).expect("peer timeout");
        let packet_fd = PacketFd::new(device.into()).expect("adopt packet descriptor");
        let mut buffer = [0; 64];
        assert_eq!(packet_fd.try_recv(&mut buffer).expect_err("empty input").kind(), io::ErrorKind::WouldBlock);

        for packet in [&b"\x45\x00\x00\x14ipv4"[..], &b"\x60\x00\x00\x00ipv6"[..]] {
            peer.send(packet).expect("inject packet");
            tokio::time::timeout(Duration::from_secs(1), packet_fd.readable())
                .await
                .expect("readiness deadline")
                .expect("readiness");
            let len = packet_fd.try_recv(&mut buffer).expect("read packet");
            assert_eq!(&buffer[..len], packet);
            assert_eq!(packet_fd.try_recv(&mut buffer).expect_err("drained input").kind(), io::ErrorKind::WouldBlock);
            packet_fd.writable().await.expect("write readiness");
            assert_eq!(packet_fd.try_send(packet).expect("write packet"), packet.len());
            let len = peer.recv(&mut buffer).expect("capture packet");
            assert_eq!(&buffer[..len], packet);
        }
    }

    #[tokio::test]
    /// # Cancel safety
    ///
    /// cancel-safe: this test has no await point and owns both packet endpoints.
    async fn adoption_preserves_flags_and_drop_closes_the_endpoint() {
        let (device, peer) = UnixDatagram::pair().expect("socketpair");
        // SAFETY: device owns an open descriptor; F_GETFL only reads its flags.
        let before = unsafe { libc::fcntl(device.as_raw_fd(), libc::F_GETFL) };
        assert_ne!(before, -1);
        let packet_fd = PacketFd::new(device.into()).expect("adopt packet descriptor");
        // SAFETY: the adapter owns this open File; F_GETFL only reads its flags.
        let after = unsafe { libc::fcntl(packet_fd.io.get_ref().as_raw_fd(), libc::F_GETFL) };
        assert_eq!(after, before | libc::O_NONBLOCK);
        drop(packet_fd);
        assert!(peer.send(b"closed").is_err(), "the owned endpoint must close on drop");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    /// # Cancel safety
    ///
    /// cancel-safe: the readiness wait consumes no data, and the test owns both endpoints.
    async fn error_only_readiness_returns_the_descriptor_error() {
        let destination = std::net::UdpSocket::bind("127.0.0.1:0").expect("destination");
        let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("sender");
        sender.connect(destination.local_addr().expect("destination address")).expect("connect");
        drop(destination);
        let packet_fd = PacketFd::new(sender.into()).expect("adopt packet descriptor");
        packet_fd.writable().await.expect("write readiness");
        assert_eq!(packet_fd.try_send(b"probe").expect("send probe"), 5);
        tokio::time::timeout(Duration::from_secs(2), packet_fd.readable())
            .await
            .expect("error-only readiness deadline")
            .expect("error readiness");
        let error = packet_fd.try_recv(&mut [0; 16]).expect_err("closed peer must report its error");
        assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    }
}
