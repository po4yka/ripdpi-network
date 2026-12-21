use std::collections::VecDeque;
use std::io::{self, ErrorKind};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

use crate::PacketIo;

#[derive(Default)]
struct State {
    packets: VecDeque<Vec<u8>>,
    closed: bool,
}

#[derive(Default)]
struct Queue {
    state: Mutex<State>,
    readable: Notify,
    writable: Notify,
}

pub struct PacketPipe {
    input: Arc<Queue>,
    output: Arc<Queue>,
    mtu: usize,
    capacity: usize,
}

impl PacketPipe {
    pub fn pair(mtu: usize, capacity: usize) -> io::Result<(Self, Self)> {
        if !(1..=65535).contains(&mtu) || capacity == 0 || mtu.checked_mul(capacity).is_none() {
            return Err(ErrorKind::InvalidInput.into());
        }
        let a = Self { input: Arc::default(), output: Arc::default(), mtu, capacity };
        let b = Self { input: a.output.clone(), output: a.input.clone(), mtu, capacity };
        Ok((a, b))
    }
}

impl Drop for PacketPipe {
    fn drop(&mut self) {
        for queue in [&self.input, &self.output] {
            queue.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner).closed = true;
            queue.readable.notify_waiters();
            queue.writable.notify_waiters();
        }
    }
}

impl PacketIo for PacketPipe {
    fn try_recv(&self, packet: &mut [u8]) -> io::Result<usize> {
        let mut state = self.input.state.lock().map_err(|_| ErrorKind::Other)?;
        let Some(front) = state.packets.front() else {
            return if state.closed { Ok(0) } else { Err(ErrorKind::WouldBlock.into()) };
        };
        let len = front.len();
        if packet.len() < len {
            return Err(ErrorKind::InvalidInput.into());
        }
        packet[..len].copy_from_slice(front);
        state.packets.pop_front();
        drop(state);
        self.input.writable.notify_waiters();
        Ok(len)
    }

    fn try_send(&self, packet: &[u8]) -> io::Result<usize> {
        if packet.is_empty() || packet.len() > self.mtu {
            return Err(ErrorKind::InvalidInput.into());
        }
        let mut state = self.output.state.lock().map_err(|_| ErrorKind::Other)?;
        if state.closed {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if state.packets.len() == self.capacity {
            return Err(ErrorKind::WouldBlock.into());
        }
        state.packets.push_back(packet.to_vec());
        drop(state);
        self.output.readable.notify_waiters();
        Ok(packet.len())
    }

    /// # Cancel safety:
    /// cancel-safe: the packet stays in the queue until try_recv.
    async fn readable(&self) -> io::Result<()> {
        loop {
            let ready = self.input.readable.notified();
            {
                let state = self.input.state.lock().map_err(|_| ErrorKind::Other)?;
                if state.closed || !state.packets.is_empty() {
                    return Ok(());
                }
            }
            ready.await;
        }
    }

    /// # Cancel safety:
    /// cancel-safe: the wait never reserves a queue slot.
    async fn writable(&self) -> io::Result<()> {
        loop {
            let ready = self.output.writable.notified();
            {
                let state = self.output.state.lock().map_err(|_| ErrorKind::Other)?;
                if state.closed {
                    return Err(ErrorKind::BrokenPipe.into());
                }
                if state.packets.len() < self.capacity {
                    return Ok(());
                }
            }
            ready.await;
        }
    }
}
