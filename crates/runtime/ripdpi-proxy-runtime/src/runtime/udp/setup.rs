//! Keep blocking SOCKS5 control setup off the association's datagram pump.
//! Only one worker owns a given flow. The pump continues to service other
//! sockets and buffers a bounded FIFO behind each outstanding selection.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::thread::{Builder, JoinHandle};
use std::time::Instant;

use ripdpi_proxy_runtime_adapter::udp_desync::QuicClientHello;

use super::feedback::note_udp_flow_timeout_failure;
use super::flow::{UdpClientPacket, UdpFlowActivationState, UdpFlowKey};
use super::flow_selection::try_advance_udp_preferred_target;
use crate::runtime::state::RuntimeState;
use crate::runtime_api::RuntimeEvent;
use crate::sync::{Arc, AtomicBool, Ordering};

pub(super) const MAX_SETUPS: usize = 4;
const MAX_QUEUED_PACKETS: usize = 16;
const MAX_QUEUED_BYTES: usize = 128 * 1024;

pub(super) struct Datagram<'a> {
    pub(super) packet: UdpClientPacket<'a>,
    pub(super) hello: Option<QuicClientHello>,
    pub(super) held: Vec<Vec<u8>>,
    pub(super) id: Option<u64>,
}

pub(super) struct QueuedDatagram {
    payload: Vec<u8>,
    host: Option<String>,
    cache_host: bool,
    quic_sni: Option<String>,
    hello: Option<QuicClientHello>,
    held: Vec<Vec<u8>>,
    id: Option<u64>,
}

impl Datagram<'_> {
    pub(super) fn into_queued(self) -> QueuedDatagram {
        QueuedDatagram {
            payload: self.packet.payload.to_vec(),
            host: self.packet.host,
            cache_host: self.packet.cache_host,
            quic_sni: self.packet.quic_sni,
            hello: self.hello,
            held: self.held,
            id: self.id,
        }
    }
}

impl QueuedDatagram {
    pub(super) fn packet(&self, key: &UdpFlowKey) -> UdpClientPacket<'_> {
        UdpClientPacket {
            sender: key.client,
            original_target: key.target,
            preserve_host_in_response: key.preserve_host_in_response,
            host_is_authoritative: key.authoritative_host.is_some(),
            payload: &self.payload,
            host: self.host.clone(),
            cache_host: self.cache_host,
            quic_sni: self.quic_sni.clone(),
        }
    }

    pub(super) fn as_datagram(&mut self, key: &UdpFlowKey) -> Datagram<'_> {
        Datagram {
            hello: self.hello.take(),
            held: std::mem::take(&mut self.held),
            packet: self.packet(key),
            id: self.id,
        }
    }
}

type Selected = io::Result<Option<(UdpFlowActivationState, Option<QueuedDatagram>)>>;

struct Job {
    running: Arc<AtomicBool>,
    worker: JoinHandle<Selected>,
    queue: VecDeque<QueuedDatagram>,
    bytes: usize,
}

pub(super) struct Completion {
    pub(super) key: UdpFlowKey,
    pub(super) entry: UdpFlowActivationState,
    pub(super) first: Option<QueuedDatagram>,
    pub(super) queue: VecDeque<QueuedDatagram>,
}

#[derive(Default)]
pub(super) struct PendingSetups {
    jobs: HashMap<UdpFlowKey, Job>,
}

impl PendingSetups {
    pub(super) fn len(&self) -> usize {
        self.jobs.len()
    }

    pub(super) fn enqueue<'a>(
        &mut self,
        key: &UdpFlowKey,
        datagram: Datagram<'a>,
        state: &RuntimeState,
    ) -> Option<Datagram<'a>> {
        let Some(job) = self.jobs.get_mut(key) else { return Some(datagram) };
        let bytes = datagram.packet.payload.len() + datagram.held.iter().map(Vec::len).sum::<usize>();
        if job.queue.len() >= MAX_QUEUED_PACKETS || job.bytes + bytes > MAX_QUEUED_BYTES {
            state.control.observe(RuntimeEvent::ClientSlotExhausted);
        } else {
            job.queue.push_back(datagram.into_queued());
            job.bytes += bytes;
        }
        None
    }

    pub(super) fn start(
        &mut self,
        state: &RuntimeState,
        key: UdpFlowKey,
        running: Arc<AtomicBool>,
        work: impl FnOnce() -> Selected + Send + 'static,
    ) -> bool {
        if self.jobs.len() >= MAX_SETUPS {
            state.control.observe(RuntimeEvent::ClientSlotExhausted);
            return false;
        }
        debug_assert!(!self.jobs.contains_key(&key));
        match Builder::new().name("udp-socks-setup".into()).spawn(work) {
            Ok(worker) => {
                self.jobs.insert(key, Job { running, worker, queue: VecDeque::new(), bytes: 0 });
                true
            }
            Err(err) => {
                tracing::warn!(io_error_kind = ?err.kind(), "could not start UDP setup");
                state.control.observe(RuntimeEvent::ClientSlotExhausted);
                false
            }
        }
    }

    pub(super) fn take_completed(&mut self) -> io::Result<Option<Completion>> {
        while let Some(key) = self.jobs.iter().find_map(|(key, job)| job.worker.is_finished().then(|| key.clone())) {
            let Some(job) = self.jobs.remove(&key) else { continue };
            let selected = job.worker.join().map_err(|_| io::Error::other("UDP setup worker panicked"))??;
            if let Some((entry, first)) = selected {
                return Ok(Some(Completion { key, entry, first, queue: job.queue }));
            }
        }
        Ok(None)
    }

    pub(super) fn advance(
        &mut self,
        state: &RuntimeState,
        flows: &mut HashMap<UdpFlowKey, UdpFlowActivationState>,
        key: &UdpFlowKey,
        mut entry: UdpFlowActivationState,
        protect_path: Option<&str>,
        now: Instant,
    ) -> io::Result<()> {
        if entry.target_index + 1 < entry.target_candidates.len() && state.udp.may_use_socks(entry.destination_egress) {
            let worker_state = state.clone();
            let path = protect_path.map(str::to_owned);
            let abandoned = entry.evolution_attempt;
            if !self.start(state, key.clone(), entry.running.clone(), move || {
                if try_advance_udp_preferred_target(&worker_state, path.as_deref(), &mut entry, now)? {
                    return Ok(Some((entry, None)));
                }
                if entry.is_active(&worker_state) {
                    note_udp_flow_timeout_failure(&worker_state, &entry)?;
                }
                Ok(None)
            }) {
                state.control.adaptive().discard_evolver_attempt(abandoned);
            }
        } else if try_advance_udp_preferred_target(state, protect_path, &mut entry, now)? {
            flows.insert(key.clone(), entry);
        } else {
            note_udp_flow_timeout_failure(state, &entry)?;
        }
        Ok(())
    }
}

impl Drop for PendingSetups {
    fn drop(&mut self) {
        for job in self.jobs.values() {
            job.running.store(false, Ordering::Relaxed);
        }
        for (_, job) in self.jobs.drain() {
            let _ = job.worker.join();
        }
    }
}

#[cfg(all(test, not(feature = "loom")))]
mod tests {
    use super::*;
    use crate::runtime::state::model::config::RuntimeConfig;
    use std::time::Duration;

    #[test]
    fn queued_datagrams_respect_both_limits_and_charge_the_held_prefix() {
        let state = RuntimeState::test(RuntimeConfig::default());
        let key = UdpFlowKey {
            client: "127.0.0.1:1337".parse().unwrap(),
            target: "127.0.0.1:443".parse().unwrap(),
            preserve_host_in_response: false,
            authoritative_host: None,
        };
        for check_bytes in [false, true] {
            let (tx, rx) = std::sync::mpsc::channel::<()>();
            let mut pending = PendingSetups::default();
            assert!(pending.start(&state, key.clone(), Arc::new(AtomicBool::new(true)), move || {
                let _ = rx.recv_timeout(Duration::from_secs(3));
                Ok(None)
            }));
            let payload = vec![0; if check_bytes { 32 * 1024 } else { 1 }];
            let expected_count = if check_bytes { MAX_QUEUED_BYTES / (2 * payload.len()) } else { MAX_QUEUED_PACKETS };
            for i in 0..=expected_count {
                let packet = UdpClientPacket {
                    sender: key.client,
                    original_target: key.target,
                    payload: &payload,
                    host: None,
                    preserve_host_in_response: false,
                    cache_host: false,
                    host_is_authoritative: false,
                    quic_sni: None,
                };
                let datagram = Datagram { packet, held: vec![payload.clone()], hello: None, id: Some(i as u64) };
                assert!(pending.enqueue(&key, datagram, &state).is_none());
            }
            let job = &pending.jobs[&key];
            assert_eq!(job.queue.len(), expected_count);
            assert_eq!(job.bytes, 2 * payload.len() * expected_count);
            assert_eq!(job.queue.front().unwrap().id, Some(0));
            assert_eq!(job.queue.back().unwrap().id, Some(expected_count as u64 - 1));
            drop(tx);
        }
    }
}
