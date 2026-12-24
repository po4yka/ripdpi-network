use crate::runtime_api::RuntimeEvent;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::time::Instant;

use ripdpi_proxy_runtime_adapter::model::config::QuicInitialMode;
use ripdpi_proxy_runtime_adapter::udp_desync::{QuicClientHello, QuicClientHelloTracker};

use super::flow::{UdpClientPacket, UdpFlowActivationState, UdpFlowKey, drain_errors};
use super::flow_selection::{ensure_udp_flow_selected, retire_failed_udp_flow};
use super::parse_socks5_udp_packet_with_host;
use super::remote_feedback::{FeedbackBudget, Nonce, udp_feedback};
use super::sockets::ClientDatagrams;
use super::upstream_send::send_udp_flow_payload_with_host;
use crate::runtime::state::model::destination_routing::DestinationEgress;
use crate::runtime::state::model::types::RuntimeTransportProtocol;
use crate::runtime::state::{RuntimeState, UDP_FLOW_IDLE_TIMEOUT, is_device_local_target_for, is_ip_literal};
use crate::runtime_api::AttemptCorrelationId;
use crate::sync::{Arc, AtomicBool, Ordering};

pub(super) struct UdpClientReceiveConfig<'a> {
    pub(super) running: Arc<AtomicBool>,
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
    config: UdpClientReceiveConfig<'_>,
    flow_state: &mut HashMap<UdpFlowKey, UdpFlowActivationState>,
    state: &RuntimeState,
    protect_path: Option<&str>,
    attempt_token: Option<&AttemptCorrelationId>,
) -> io::Result<bool> {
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
            let hello = packet.observe_host(state, config.quic_hellos, now);
            if let Some(id) = datagram_id {
                *config.last_feedback_id = id;
            }
            let flow_key = packet.flow_key();
            if config.policy_memory.holds(state, &packet, &flow_key, flow_state, config.quic_hellos) {
                return Ok(true);
            }
            config.policy_memory.apply(state, &mut packet, &flow_key, now);
            let held = config.policy_memory.take_held(&flow_key);
            if !ensure_udp_flow_selected(
                state,
                protect_path,
                flow_state,
                config.flow_limit,
                &packet,
                now,
                attempt_token,
                &config.running,
            )? {
                return Ok(true);
            }
            if !config.running.load(Ordering::Relaxed) || state.control.shutdown_requested() {
                return Ok(false);
            }
            let entry = flow_state
                .get_mut(&packet.flow_key())
                .ok_or_else(|| io::Error::other("udp flow entry missing after selection"))?;
            for payload in held {
                state.control.observe(RuntimeEvent::ApplicationTraffic { sent: payload.len() as u64, received: 0 });
                if let Err(err) = send_udp_flow_payload_with_host(
                    state,
                    entry,
                    &payload,
                    now,
                    protect_path,
                    None,
                    packet.host.as_deref(),
                ) {
                    tracing::debug!(io_error_kind = ?err.kind(), "held QUIC datagram was not sent");
                }
            }
            if datagram_id.is_some() && !entry.socks_framed() {
                entry.remote_feedback.begin(&entry.upstream, datagram_id, &config.feedback_budget);
                drain_errors(state, client_relay, &packet.flow_key(), entry, config.feedback_nonce)?;
            }
            let send_result = send_udp_flow_payload_with_host(
                state,
                entry,
                packet.payload,
                now,
                protect_path,
                hello.as_ref(),
                packet.host.as_deref(),
            );
            if send_result.is_ok() {
                state
                    .control
                    .observe(RuntimeEvent::ApplicationTraffic { sent: packet.payload.len() as u64, received: 0 });
            }
            if let Err(err) = send_result {
                if drain_errors(state, client_relay, &packet.flow_key(), entry, config.feedback_nonce)? {
                    return Ok(true);
                }
                // A send error belongs to this flow only (EAGAIN on a saturated uplink, a
                // pending ICMP error): drop the datagram and keep the other flows going.
                tracing::debug!(io_error_kind = ?err.kind(), os_error_code = err.raw_os_error(), "UDP flow send failed");
                if err.kind() != io::ErrorKind::WouldBlock {
                    retire_failed_udp_flow(state, flow_state, &packet.flow_key(), protect_path, now)?;
                }
            }
            Ok(true)
        }
        Err(err) if matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Ok(false),
        Err(err) => Err(err),
    }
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
    fn observe_host(
        &mut self,
        state: &RuntimeState,
        tracker: &mut QuicClientHelloTracker<UdpFlowKey>,
        now: Instant,
    ) -> Option<QuicClientHello> {
        if self.payload.first().is_some_and(|byte| byte & 0xc0 == 0xc0) {
            if state.quic_observation_enabled() || state.routes.may_need_host() {
                let hello = tracker.observe(self.flow_key(), self.payload, now)?;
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
                return Some(hello);
            }
        } else if !self.host_is_authoritative {
            let observed = state.udp.classify_udp_payload(self.payload);
            self.host = observed.host;
            self.cache_host = observed.cache_host;
        }
        None
    }
}

const MAX_HELD_DATAGRAMS: usize = 64;
const MAX_REMEMBERED_HOSTS: usize = 1024;

struct RuleHost {
    host: String,
    egress: DestinationEgress,
    last_used: Instant,
}

#[derive(Default)]
pub(super) struct UdpPolicyMemory {
    held: Vec<(UdpFlowKey, Vec<u8>)>,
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

    pub(super) fn holds(
        &mut self,
        state: &RuntimeState,
        packet: &UdpClientPacket<'_>,
        key: &UdpFlowKey,
        flows: &HashMap<UdpFlowKey, UdpFlowActivationState>,
        hellos: &QuicClientHelloTracker<UdpFlowKey>,
    ) -> bool {
        if packet.host.is_some()
            || packet.payload.first().is_none_or(|byte| byte & 0xc0 != 0xc0)
            || !state.routes.may_need_host()
            || flows.get(key).is_some_and(|flow| flow.host.is_some())
        {
            return false;
        }
        if !hellos.is_pending(key) {
            return hellos.is_full() && !flows.contains_key(key) && !self.hosts.contains_key(key);
        }
        self.held.retain(|(held, _)| hellos.is_pending(held));
        if self.held.len() < MAX_HELD_DATAGRAMS {
            self.held.push((key.clone(), packet.payload.to_vec()));
        }
        true
    }

    pub(super) fn take_held(&mut self, key: &UdpFlowKey) -> Vec<Vec<u8>> {
        self.held.extract_if(.., |(held, _)| held == key).map(|(_, payload)| payload).collect()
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
