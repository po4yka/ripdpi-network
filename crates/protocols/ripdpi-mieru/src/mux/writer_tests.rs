use std::pin::Pin;
use std::task::{Context, Poll, Waker};

use tokio::io::ReadBuf;

use super::*;
use crate::cipher;

const NOW: i64 = 1_700_000_000;

#[derive(Default)]
struct BlockingWriteState {
    bytes: Vec<u8>,
    released: bool,
    waker: Option<Waker>,
    flushes: usize,
}

struct BlockingTransport {
    state: Arc<StdMutex<BlockingWriteState>>,
    blocked: Arc<Notify>,
}

impl AsyncRead for BlockingTransport {
    fn poll_read(self: Pin<&mut Self>, _cx: &mut Context<'_>, _buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for BlockingTransport {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let mut state = self.state.lock().expect("blocking writer state");
        if state.bytes.len() >= 8 && !state.released {
            state.waker = Some(cx.waker().clone());
            self.blocked.notify_one();
            return Poll::Pending;
        }
        let count = buf.len().min(4);
        state.bytes.extend_from_slice(&buf[..count]);
        Poll::Ready(Ok(count))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.state.lock().expect("blocking writer state").flushes += 1;
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// # Cancel safety:
/// NOT cancel-safe: the test joins the carrier after exercising a cancelled frame waiter.
#[tokio::test]
async fn cancelling_frame_waiter_does_not_cancel_partial_carrier_write() {
    let key = cipher::derive_key(b"correct-horse-battery", b"alice", NOW).expect("fixture clock");
    let state = Arc::new(StdMutex::new(BlockingWriteState::default()));
    let blocked = Arc::new(Notify::new());
    let transport = BlockingTransport { state: Arc::clone(&state), blocked: Arc::clone(&blocked) };
    let table: DemuxTable = Arc::new(StdMutex::new(HashMap::new()));
    let (tx, rx) = mpsc::channel(WRITER_QUEUE_DEPTH);
    let mut pattern = crate::traffic_pattern::tests::pattern();
    pattern.fragment = true;
    pattern.fragment_max_sleep_ms = 1;
    let writer = run_writer(
        MuxWriter {
            enc: Encryptor::with_pattern(key, b"alice".to_vec(), Some(pattern)),
            writer: Box::new(transport),
            time: Arc::new(NetworkTimeProvider::fixed(NOW)),
        },
        rx,
        Arc::clone(&table),
    );
    let carrier = Arc::new(OwnedTasks::spawn(std::future::pending(), writer));
    let handle = MuxWriteQueue { tx, carrier: Arc::clone(&carrier), table, limit: Arc::new(Semaphore::new(1)) };
    let first = {
        let handle = handle.clone();
        tokio::spawn(async move { handle.send_open(1).await })
    };
    blocked.notified().await;
    first.abort();
    let _ = first.await;
    if let Some(waker) = {
        let mut state = state.lock().expect("blocking writer state");
        state.released = true;
        state.waker.take()
    } {
        waker.wake();
    }

    timeout(Duration::from_secs(1), handle.send_open(2))
        .await
        .expect("writer must finish the abandoned frame and accept the next one")
        .expect("second frame write");
    assert_eq!(state.lock().expect("blocking writer state").flushes, 2);
    let written = state.lock().expect("blocking writer state").bytes.clone();
    let mut remaining = written.as_slice();
    let mut decoder = Decryptor::new(key);
    for expected in [1, 2] {
        let (meta, payload) = decoder.read_segment(&mut remaining).await.expect("complete authenticated frame");
        assert_eq!(session_id_of(&meta), expected);
        assert!(payload.is_none());
    }
    assert!(remaining.is_empty());

    drop(handle);
    carrier.close().await.expect("writer task");
}
