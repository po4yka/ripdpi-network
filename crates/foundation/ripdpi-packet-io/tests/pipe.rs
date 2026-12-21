use std::io::{self, ErrorKind};
use std::ops::ControlFlow;
use std::time::Duration;

use ripdpi_packet_io::{PacketIo, PacketLoop, PacketPipe, run};
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

#[tokio::test]
async fn bounds_do_not_truncate_or_reorder_datagrams() {
    assert!(PacketPipe::pair(0, 1).is_err());
    assert!(PacketPipe::pair(64, 0).is_err());
    let (host, tunnel) = PacketPipe::pair(4, 1).unwrap();
    let mut packet = [0; 4];
    assert_eq!(host.try_send(&[]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(host.try_send(&[1; 5]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(tunnel.try_recv(&mut packet).unwrap_err().kind(), ErrorKind::WouldBlock);
    host.try_send(b"abcd").unwrap();
    assert_eq!(host.try_send(b"e").unwrap_err().kind(), ErrorKind::WouldBlock);
    tunnel.readable().await.unwrap();
    assert_eq!(tunnel.try_recv(&mut [0; 2]).unwrap_err().kind(), ErrorKind::InvalidInput);
    assert_eq!(tunnel.try_recv(&mut packet).unwrap(), 4);
    assert_eq!(&packet, b"abcd");
    host.writable().await.unwrap();
    host.try_send(b"e").unwrap();
    drop(host);
    assert_eq!(tunnel.try_recv(&mut packet).unwrap(), 1);
    assert_eq!(packet[0], b'e');
    assert_eq!(tunnel.try_recv(&mut packet).unwrap(), 0);
    assert_eq!(tunnel.try_send(b"x").unwrap_err().kind(), ErrorKind::BrokenPipe);
}

#[tokio::test]
async fn peer_close_wakes_both_waits() {
    let (host, tunnel) = PacketPipe::pair(32, 1).unwrap();
    host.try_send(b"pending").unwrap();
    let pending = async {
        tokio::join!(host.readable(), host.writable(), async {
            tokio::task::yield_now().await;
            drop(tunnel);
        })
    };
    let (rx, tx, ()) = timeout(Duration::from_secs(1), pending).await.unwrap();
    rx.unwrap();
    assert_eq!(tx.unwrap_err().kind(), ErrorKind::BrokenPipe);
}

struct Session<'a> {
    token: CancellationToken,
    events: &'a mut Vec<&'static str>,
}

impl PacketLoop for Session<'_> {
    fn cancellation(&self) -> &CancellationToken {
        &self.token
    }

    /// # Cancel safety:
    /// cancel-safe: only waits on the token or the packet source.
    async fn cycle(&mut self, io: &impl PacketIo) -> io::Result<ControlFlow<()>> {
        self.events.push("cycle");
        tokio::select! {
            () = self.token.cancelled() => Ok(ControlFlow::Break(())),
            result = io.readable() => {
                result?;
                Err(ErrorKind::UnexpectedEof.into())
            }
        }
    }

    /// # Cancel safety:
    /// NOT cancel-safe: the owner must wait for cleanup.
    async fn shutdown(&mut self) {
        assert!(self.token.is_cancelled());
        tokio::task::yield_now().await;
        self.events.push("retired");
    }
}

#[tokio::test]
async fn setup_cancellation_and_terminal_errors_drain_before_return() {
    let (host, port) = PacketPipe::pair(1280, 2).unwrap();
    let mut events = Vec::new();
    let mut ready = 0;
    let token = CancellationToken::new();
    token.cancel();
    run(Session { token, events: &mut events }, &port, || ready += 1).await.unwrap();
    assert_eq!(ready, 0);
    drop(host);
    let result = run(Session { token: CancellationToken::new(), events: &mut events }, &port, || ready += 1).await;
    assert_eq!(result.unwrap_err().kind(), ErrorKind::UnexpectedEof);
    assert_eq!(ready, 1);
    assert_eq!(events, ["retired", "cycle", "retired"]);
}

#[tokio::test]
async fn concurrent_waiters_observe_available_packets_and_slots() {
    let (host, tunnel) = PacketPipe::pair(64, 1).unwrap();
    timeout(Duration::from_secs(2), async {
        let (a, b, ()) = tokio::join!(tunnel.readable(), tunnel.readable(), async {
            tokio::task::yield_now().await;
            host.try_send(b"a").unwrap();
        });
        a.unwrap();
        b.unwrap();
        let (a, b, ()) = tokio::join!(host.writable(), host.writable(), async {
            tokio::task::yield_now().await;
            assert_eq!(tunnel.try_recv(&mut [0; 64]).unwrap(), 1);
        });
        a.unwrap();
        b.unwrap();
    })
    .await
    .unwrap();
}
