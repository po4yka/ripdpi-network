use super::{AnyTlsError, AnyTlsStream, Command, Frame, Outbound, Owner};
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::watch;
use tokio::task::AbortHandle;

const LOCAL_FIN_DRAIN_IDLE: Duration = Duration::from_secs(3);

pub struct AnyTlsIo {
    io: DuplexStream,
    abort: AbortHandle,
    reset: Arc<AtomicBool>,
    _owner: Arc<Owner>,
}
impl AnyTlsStream {
    /// # Cancel safety
    /// Conversion has no await. Pump cancellation ends only this logical stream;
    /// partially forwarded writes are not resumed. The client retains its join.
    /// Uplink and downlink run concurrently, so a stall in one direction does
    /// not stop the other; the pump ends when either direction fails or the
    /// downlink ends. A FIN closes the whole stream and the peer does not answer
    /// it, so after a local FIN the downlink ends once no data arrives for
    /// `LOCAL_FIN_DRAIN_IDLE`.
    pub fn into_io(mut self) -> Result<AnyTlsIo, AnyTlsError> {
        let owner = self.owner.take().ok_or(AnyTlsError::SessionClosed)?;
        let tasks = Arc::clone(&self.session.tasks);
        let (io, relay) = tokio::io::duplex(65_536);
        let reset = Arc::new(AtomicBool::new(false));
        let pump_reset = Arc::clone(&reset);
        let abort = tasks.spawn(async move {
            let (mut app_read, mut app_write) = tokio::io::split(relay);
            let outbound = self.session.outbound.clone();
            let stream_id = self.stream_id;
            let leftover: Vec<u8> = self.read_buffer.drain(..).collect();
            let inbound = &mut self.inbound;
            let fin_queued = &mut self.fin_queued;
            let peer_fin = Arc::clone(&self.peer_fin);
            let uplink_reset = Arc::clone(&pump_reset);
            let (local_fin, mut local_fin_seen) = watch::channel(false);
            let uplink = async {
                let mut buffer = [0; 16 * 1024];
                loop {
                    match app_read.read(&mut buffer).await {
                        Ok(0) => {
                            let fin = Frame::control(Command::Fin, stream_id);
                            if outbound.send(Outbound::Batch(vec![fin])).await.is_err() {
                                uplink_reset.store(true, Ordering::Release);
                                return;
                            }
                            *fin_queued = true;
                            local_fin.send_replace(true);
                            std::future::pending::<()>().await;
                        }
                        Ok(read) => {
                            let frame = Frame::with_data(Command::Psh, stream_id, buffer[..read].to_vec());
                            if outbound.send(Outbound::Batch(vec![frame])).await.is_err() {
                                uplink_reset.store(true, Ordering::Release);
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            };
            let downlink = async {
                if !leftover.is_empty() && app_write.write_all(&leftover).await.is_err() {
                    return;
                }
                loop {
                    let received = tokio::select! {
                        biased;
                        chunk = inbound.recv() => chunk,
                        () = drained_after_local_fin(&mut local_fin_seen) => return,
                    };
                    let Some(chunk) = received else { break };
                    if app_write.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                if !peer_fin.load(Ordering::Acquire) {
                    pump_reset.store(true, Ordering::Release);
                }
            };
            tokio::select! {
                () = uplink => {}
                () = downlink => {}
            }
        })?;
        Ok(AnyTlsIo { io, abort, reset, _owner: owner })
    }
}
/// # Cancel safety
/// cancel-safe: cancellation discards only the idle timer.
async fn drained_after_local_fin(local_fin: &mut watch::Receiver<bool>) {
    if local_fin.wait_for(|sent| *sent).await.is_err() {
        std::future::pending::<()>().await;
    }
    tokio::time::sleep(LOCAL_FIN_DRAIN_IDLE).await;
}
impl Drop for AnyTlsIo {
    fn drop(&mut self) {
        self.abort.abort();
    }
}
impl AsyncRead for AnyTlsIo {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(poll, Poll::Ready(Ok(()))) && buf.filled().len() == before && self.reset.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionReset, "AnyTLS session closed")));
        }
        poll
    }
}
impl AsyncWrite for AnyTlsIo {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
