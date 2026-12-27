use crate::runtime_api::RuntimeEvent;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use ripdpi_proxy_runtime_adapter::model::config::QuicInitialMode;
use ripdpi_proxy_runtime_adapter::udp_desync::{QuicClientHello, QuicClientHelloTracker};

use super::flow::{UdpClientPacket, UdpFlowActivationState, UdpFlowKey, drain_errors};
use super::flow_selection::{
    build_initial_udp_flow_entry, ensure_udp_flow_selected, retire_failed_udp_flow, update_udp_flow_selection,
};
use super::parse_socks5_udp_packet_with_host;
use super::remote_feedback::{FeedbackBudget, Nonce, udp_feedback};
use super::setup::{Datagram, PendingSetups};
use super::sockets::ClientDatagrams;
use super::upstream_send::send_udp_flow_payload_with_host;
use crate::runtime::state::model::destination_routing::DestinationEgress;
use crate::runtime::state::model::types::RuntimeTransportProtocol;
use crate::runtime::state::{RuntimeState, UDP_FLOW_IDLE_TIMEOUT, is_device_local_target_for, is_ip_literal};
use crate::runtime_api::AttemptCorrelationId;
use crate::sync::{Arc, AtomicBool, Ordering};

pub(super) struct UdpClientReceiveConfig<'a> {
    pub(super) running: Arc<AtomicBool>,
    pub(super) pending: &'a mut PendingSetups,
    pub(super) control_peer_ip: IpAddr,
    pub(super) requested_udp_source: SocketAddr,
    pub(super) flow_limit: usize,
    pub(super) feedback_nonce: Option<&'a Nonce>,
    pub(super) feedback_budget: FeedbackBudget,
    pub(super) quic_hellos: &'a mut QuicClientHelloTracker<UdpFlowKey>,
    pub(super) policy_memory: &'a mut UdpPolicyMemory,
    pub(super) last_feedback_id: &'a mut u64,
}

pub(super) fn receive_and_forward_udp_client_packet(
    client_relay: &impl ClientDatagrams,
    client_buffer: &mut [u8],
    udp_client_addr: &mut Option<SocketAddr>,
    mut config: UdpClientReceiveConfig<'_>,
    flow_state: &mut HashMap<UdpFlowKey, UdpFlowActivationState>,
    state: &RuntimeState,
    protect_path: Option<&str>,
    attempt_token: Option<&AttemptCorrelationId>,
) -> io::Result<bool> {
    if let Some(completed) = config.pending.take_completed()? {
        let key = completed.key;
        if !completed.entry.is_active(state) {
            state.control.adaptive().discard_evolver_attempt(completed.entry.evolution_attempt);
            return Ok(true);
        }
        flow_state.insert(key.clone(), completed.entry);
        if let Some(mut first) = completed.first {
            forward_datagram(
                client_relay,
                &mut config,
                flow_state,
                state,
                protect_path,
                attempt_token,
                first.as_datagram(&key),
                true,
            )?;
        }
        for mut queued in completed.queue {
            forward_datagram(
                client_relay,
                &mut config,
                flow_state,
                state,
                protect_path,
                attempt_token,
                queued.as_datagram(&key),
                false,
            )?;
        }
        return Ok(true);
    }
    match client_relay.recv_client(client_buffer) {
        Ok((n, sender)) => {
            let now = Instant::now();
            let (packet_bytes, datagram_id) = if let Some(nonce) = config.feedback_nonce {
                let Ok(udp_feedback::Frame::Request { id, payload }) = udp_feedback::decode(&client_buffer[..n], nonce)
                else {
                    return Ok(true);
                };
                if id <= *config.last_feedback_id {
                    return Ok(true);
                }
                (payload, Some(id))
            } else {
                (&client_buffer[..n], None)
            };
            let Some(mut packet) = decode_udp_client_packet(
                packet_bytes,
                sender,
                config.control_peer_ip,
                config.requested_udp_source,
                udp_client_addr,
                state,
                &config.running,
            ) else {
                return Ok(true);
            };
            if let Some(id) = datagram_id {
                *config.last_feedback_id = id;
            }
            let flow_key = packet.flow_key();
            let buffer = !packet.host_is_authoritative
                && state.routes.may_need_host()
                && flow_state.get(&flow_key).is_none_or(|flow| flow.host.is_none());
            let (hello, held) = match packet.observe_host(state, config.quic_hellos, now, buffer) {
                Some((hello, held)) => (packet.apply_hello(state, hello), held),
                None if buffer
                    && (config.quic_hellos.is_pending(&flow_key)
                        || (packet.has_long_header()
                            && config.quic_hellos.is_full()
                            && !flow_state.contains_key(&flow_key)
                            && !config.policy_memory.hosts.contains_key(&flow_key))) =>
                {
                    return Ok(true);
                }
                None => (None, Vec::new()),
            };
            config.policy_memory.apply(state, &mut packet, &flow_key, now);
            forward_datagram(
                client_relay,
                &mut config,
                flow_state,
                state,
                protect_path,
                attempt_token,
                Datagram { packet, hello, held, id: datagram_id },
                false,
            )?;
            Ok(true)
        }
        Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(false),
        Err(err) => Err(err),
    }
}

pub(super) fn forward_datagram(
    client_relay: &impl ClientDatagrams,
    config: &mut UdpClientReceiveConfig<'_>,
    flow_state: &mut HashMap<UdpFlowKey, UdpFlowActivationState>,
    state: &RuntimeState,
    protect_path: Option<&str>,
    attempt_token: Option<&AttemptCorrelationId>,
    datagram: Datagram<'_>,
    selected: bool,
) -> io::Result<()> {
    let now = Instant::now();
    let key = datagram.packet.flow_key();
    let Some(datagram) = config.pending.enqueue(&key, datagram, state) else { return Ok(()) };
    if !selected {
        let existing = flow_state.get(&key);
        let active_limit = config.flow_limit.saturating_sub(config.pending.len());
        if existing.is_none() && flow_state.len() >= active_limit {
            state.control.observe(RuntimeEvent::ClientSlotExhausted);
            return Ok(());
        }
        let packet = &datagram.packet;
        let reselect = existing.is_none_or(|entry| {
            !entry.is_active(state) || packet.host.is_some() && (packet.host != entry.host || packet.quic_sni.is_some())
        });
        if reselect
            && state.udp.may_use_socks(state.routes.destination_egress(
                packet.original_target,
                packet.host.as_deref(),
                RuntimeTransportProtocol::Udp,
            ))
        {
            // Transfer ownership only after admission and a successful spawn.
            // Saturation cannot evict the live socket or send this packet on it.
            let (tx, rx) = std::sync::mpsc::sync_channel::<Option<UdpFlowActivationState>>(1);
            let first = datagram.into_queued();
            let running = config.running.clone();
            let worker_state = state.clone();
            let path = protect_path.map(str::to_owned);
            let token = attempt_token.cloned();
            let job_key = key.clone();
            let admitted = config.pending.start(state, job_key.clone(), running.clone(), move || {
                let Ok(previous) = rx.recv() else { return Ok(None) };
                let packet = first.packet(&job_key);
                let entry = if let Some(mut entry) = previous.filter(|flow| flow.is_active(&worker_state)) {
                    if !update_udp_flow_selection(&worker_state, path.as_deref(), &mut entry, &packet)? {
                        return Ok(None);
                    }
                    Some(entry)
                } else {
                    build_initial_udp_flow_entry(
                        &worker_state,
                        path.as_deref(),
                        &packet,
                        Instant::now(),
                        token.as_ref(),
                        &running,
                    )?
                };
                Ok(entry.map(|entry| (entry, Some(first))))
            });
            if admitted && let Err(error) = tx.send(flow_state.remove(&key)) {
                if let Some(entry) = error.0 {
                    flow_state.insert(key, entry);
                }
                return Err(io::Error::other("UDP setup worker stopped before handoff"));
            }
            return Ok(());
        }
        if !reselect && existing.is_some_and(|entry| entry.destination_egress == DestinationEgress::Block) {
            return Ok(());
        }
        if reselect
            && !ensure_udp_flow_selected(
                state,
                protect_path,
                flow_state,
                active_limit,
                packet,
                now,
                attempt_token,
                &config.running,
            )?
        {
            return Ok(());
        }
    }
    if !config.running.load(Ordering::Relaxed) || state.control.shutdown_requested() {
        return Ok(());
    }
    let entry = flow_state.get_mut(&key).ok_or_else(|| io::Error::other("udp flow entry missing after selection"))?;
    let Datagram { packet, hello, held, id } = datagram;
    for payload in held {
        match send_udp_flow_payload_with_host(state, entry, &payload, now, protect_path, None, packet.host.as_deref()) {
            Ok(true) => {
                state.control.observe(RuntimeEvent::ApplicationTraffic { sent: payload.len() as u64, received: 0 })
            }
            Ok(false) | Err(_) => {
                // The remainder cannot form a complete flight on its own.
                state.control.adaptive().discard_evolver_attempt(entry.evolution_attempt.take());
                flow_state.remove(&key);
                return Ok(());
            }
        }
    }
    if id.is_some() && !entry.socks_framed() {
        entry.remote_feedback.begin(&entry.upstream, id, &config.feedback_budget);
        drain_errors(state, client_relay, &key, entry, config.feedback_nonce)?;
    }
    match send_udp_flow_payload_with_host(
        state,
        entry,
        packet.payload,
        now,
        protect_path,
        hello.as_ref(),
        packet.host.as_deref(),
    ) {
        Ok(true) => {
            state.control.observe(RuntimeEvent::ApplicationTraffic { sent: packet.payload.len() as u64, received: 0 })
        }
        Ok(false) => {}
        Err(err) => {
            if drain_errors(state, client_relay, &key, entry, config.feedback_nonce)? {
                return Ok(());
            }
            tracing::debug!(io_error_kind = ?err.kind(), os_error_code = err.raw_os_error(), "UDP flow send failed");
            if err.kind() != io::ErrorKind::WouldBlock {
                retire_failed_udp_flow(state, flow_state, &key, protect_path, now, config.pending)?;
            }
        }
    }
    Ok(())
}

fn decode_udp_client_packet<'a>(
    packet: &'a [u8],
    sender: SocketAddr,
    control_peer_ip: IpAddr,
    requested_udp_source: SocketAddr,
    udp_client_addr: &mut Option<SocketAddr>,
    state: &RuntimeState,
    running: &AtomicBool,
) -> Option<UdpClientPacket<'a>> {
    // For an unspecified port, retain the first-valid-datagram pinning policy.
    if sender.ip() != control_peer_ip
        || (!requested_udp_source.ip().is_unspecified() && sender.ip() != requested_udp_source.ip())
        || (requested_udp_source.port() != 0 && sender.port() != requested_udp_source.port())
        || udp_client_addr.is_some_and(|known| known != sender)
    {
        return None;
    }

    let cancelled = || !running.load(Ordering::Relaxed) || state.control.shutdown_requested();
    if cancelled() {
        return None;
    }
    let parsed = parse_socks5_udp_packet_with_host(packet, state, &cancelled)?;
    // Same rule as TCP targets: an off-device client may not reach device-local services.
    if is_device_local_target_for(control_peer_ip, parsed.target.ip()) {
        return None;
    }
    *udp_client_addr = Some(sender);
    let host = parsed.host.filter(|host| !is_ip_literal(host));
    let authoritative_host = host.is_some();
    Some(UdpClientPacket {
        sender,
        original_target: parsed.target,
        payload: parsed.payload,
        host,
        quic_sni: None,
        preserve_host_in_response: parsed.preserve_host_in_response && authoritative_host,
        cache_host: false,
        host_is_authoritative: authoritative_host,
    })
}

impl UdpClientPacket<'_> {
    fn has_long_header(&self) -> bool {
        self.payload.first().is_some_and(|byte| byte & 0xc0 == 0xc0)
    }

    fn observe_host(
        &mut self,
        state: &RuntimeState,
        tracker: &mut QuicClientHelloTracker<UdpFlowKey>,
        now: Instant,
        buffer: bool,
    ) -> Option<(QuicClientHello, Vec<Vec<u8>>)> {
        if self.has_long_header() {
            if buffer {
                return tracker.observe_buffered(self.flow_key(), self.payload, now);
            }
            if state.quic_observation_enabled() || state.routes.may_need_host() {
                return tracker.observe(self.flow_key(), self.payload, now).map(|hello| (hello, Vec::new()));
            }
        } else if !self.host_is_authoritative {
            let observed = state.udp.classify_udp_payload(self.payload);
            self.host = observed.host;
            self.cache_host = observed.cache_host;
        }
        None
    }

    fn apply_hello(&mut self, state: &RuntimeState, hello: QuicClientHello) -> Option<QuicClientHello> {
        let mode = state.udp.quic_mode(hello.version);
        if mode == QuicInitialMode::Disabled
            && !self.host_is_authoritative
            && let Ok(sni) = std::str::from_utf8(hello.host())
            && state
                .routes
                .destination_egress(self.original_target, Some(sni), RuntimeTransportProtocol::Udp)
                .fails_closed()
        {
            self.host = Some(sni.to_owned());
        }
        if mode == QuicInitialMode::Disabled && !state.desync.has_socket_lua() {
            return None;
        }
        if mode != QuicInitialMode::Disabled
            && let Ok(sni) = std::str::from_utf8(hello.host())
            && !sni.is_empty()
        {
            self.quic_sni = Some(sni.to_owned());
            if !self.host_is_authoritative {
                self.host.clone_from(&self.quic_sni);
                self.cache_host = mode == QuicInitialMode::RouteAndCache;
            }
        }
        Some(hello)
    }
}

const MAX_REMEMBERED_HOSTS: usize = 1024;

struct RuleHost {
    host: String,
    egress: DestinationEgress,
    last_used: Instant,
}

#[derive(Default)]
pub(super) struct UdpPolicyMemory {
    hosts: HashMap<UdpFlowKey, RuleHost>,
}

impl UdpPolicyMemory {
    pub(super) fn apply(
        &mut self,
        state: &RuntimeState,
        packet: &mut UdpClientPacket<'_>,
        key: &UdpFlowKey,
        now: Instant,
    ) {
        if packet.host_is_authoritative || !state.routes.may_need_host() {
            return;
        }
        if let Some(host) = &packet.host {
            let egress =
                state.routes.destination_egress(packet.original_target, Some(host), RuntimeTransportProtocol::Udp);
            if egress.fails_closed() {
                self.remember(key, RuleHost { host: host.clone(), egress, last_used: now });
                return;
            }
            let on_active_server = self.hosts.get(key).is_some_and(|rule| {
                matches!(rule.egress, DestinationEgress::Upstream(_))
                    && now.saturating_duration_since(rule.last_used) < UDP_FLOW_IDLE_TIMEOUT
            });
            if !on_active_server {
                self.hosts.remove(key);
            }
        }
        if let Some(rule) = self.hosts.get_mut(key) {
            rule.last_used = now;
            packet.host = Some(rule.host.clone());
            packet.quic_sni = None;
            packet.cache_host = false;
        }
    }

    fn remember(&mut self, key: &UdpFlowKey, rule: RuleHost) {
        if self.hosts.len() >= MAX_REMEMBERED_HOSTS
            && !self.hosts.contains_key(key)
            && let Some(oldest) = self.hosts.iter().min_by_key(|(_, rule)| rule.last_used).map(|(key, _)| key.clone())
        {
            self.hosts.remove(&oldest);
        }
        self.hosts.insert(key.clone(), rule);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::state::model::config::RuntimeConfig;
    use std::net::{IpAddr, Ipv4Addr};

    #[test]
    fn udp_client_pins_only_valid_packet_from_control_peer() {
        let state = RuntimeState::test_with_context(RuntimeConfig::default(), None);
        let target = SocketAddr::from(([127, 0, 0, 1], 53));
        let valid = RuntimeState::encode_socks5_udp_packet(target, b"dns");
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let legitimate = SocketAddr::from(([127, 0, 0, 1], 4000));
        let spoofed = SocketAddr::from(([127, 0, 0, 2], 4001));
        let mut pinned = None;
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 0));
        assert!(
            decode_udp_client_packet(
                b"bad",
                legitimate,
                peer_ip,
                wildcard,
                &mut pinned,
                &state,
                &AtomicBool::new(true)
            )
            .is_none()
        );
        assert_eq!(pinned, None);
        assert!(
            decode_udp_client_packet(&valid, spoofed, peer_ip, wildcard, &mut pinned, &state, &AtomicBool::new(true))
                .is_none()
        );
        assert_eq!(pinned, None);
        assert!(
            decode_udp_client_packet(
                &valid,
                legitimate,
                peer_ip,
                wildcard,
                &mut pinned,
                &state,
                &AtomicBool::new(true)
            )
            .is_some()
        );
        assert_eq!(pinned, Some(legitimate));
    }

    #[test]
    fn udp_client_rejects_same_ip_wrong_declared_port() {
        let state = RuntimeState::test_with_context(RuntimeConfig::default(), None);
        let valid = RuntimeState::encode_socks5_udp_packet(SocketAddr::from(([127, 0, 0, 1], 53)), b"dns");
        let peer_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let declared = SocketAddr::from(([127, 0, 0, 1], 4000));
        let wrong_port = SocketAddr::from(([127, 0, 0, 1], 4001));
        let mut pinned = None;
        assert!(
            decode_udp_client_packet(
                &valid,
                wrong_port,
                peer_ip,
                declared,
                &mut pinned,
                &state,
                &AtomicBool::new(true)
            )
            .is_none()
        );
        assert_eq!(pinned, None);
        let wrong_ip = SocketAddr::from(([127, 0, 0, 2], 4000));
        assert!(
            decode_udp_client_packet(&valid, declared, peer_ip, wrong_ip, &mut pinned, &state, &AtomicBool::new(true))
                .is_none()
        );
        assert!(
            decode_udp_client_packet(&valid, declared, peer_ip, declared, &mut pinned, &state, &AtomicBool::new(true))
                .is_some()
        );
    }

    #[test]
    fn lan_udp_client_cannot_reach_device_local_targets() {
        let state = RuntimeState::test_with_context(RuntimeConfig::default(), None);
        let lan_peer = SocketAddr::from(([192, 168, 1, 20], 4000));
        let wildcard = SocketAddr::from(([0, 0, 0, 0], 0));
        for target in ["127.0.0.1:53", "0.0.0.0:53", "169.254.1.1:53", "[::1]:53", "[fe80::1]:53"] {
            let packet = RuntimeState::encode_socks5_udp_packet(target.parse().expect("target"), b"dns");
            let mut pinned = None;
            let decoded = decode_udp_client_packet(
                &packet,
                lan_peer,
                lan_peer.ip(),
                wildcard,
                &mut pinned,
                &state,
                &AtomicBool::new(true),
            );
            assert!(decoded.is_none(), "{target} must be refused");
            assert_eq!(pinned, None, "a refused datagram must not pin the client");
        }
        let public = RuntimeState::encode_socks5_udp_packet(SocketAddr::from(([93, 184, 216, 34], 53)), b"dns");
        let mut pinned = None;
        assert!(
            decode_udp_client_packet(
                &public,
                lan_peer,
                lan_peer.ip(),
                wildcard,
                &mut pinned,
                &state,
                &AtomicBool::new(true)
            )
            .is_some()
        );
    }
}
