use super::super::client_receive::{UdpClientReceiveConfig, UdpPolicyMemory, receive_and_forward_udp_client_packet};
use super::super::flow_selection::try_advance_udp_preferred_target;
use super::super::remote_feedback::new_budget;
use super::*;
use crate::sync::{Arc, AtomicBool};
use ripdpi_proxy_runtime_adapter::udp_desync::QuicClientHello;

const COALESCED: &[u8] = ripdpi_packets::test_support::quic_initial::COALESCED_V1;

#[test]
fn split_quic_sni_reselects_the_udp_group_without_moving_the_upstream_port() {
    for (mode, v1, expect_host, cache) in [
        (QuicInitialMode::RouteAndCache, true, true, true),
        (QuicInitialMode::Route, true, true, false),
        (QuicInitialMode::Disabled, true, false, false),
        (QuicInitialMode::RouteAndCache, false, false, false),
    ] {
        let mut scoped = DesyncGroup::new(0);
        scoped.matches.filters.hosts.push("example.com".into());
        let mut config = RuntimeConfig { groups: vec![scoped, DesyncGroup::new(1)], ..Default::default() };
        config.quic.initial_mode = mode;
        config.quic.support_v1 = v1;
        let state = test_runtime_state(config);
        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let (client, relay, receiver) = (bind(), bind(), bind());
        receiver.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        relay.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut flows = HashMap::new();
        let mut policy_memory = UdpPolicyMemory::default();
        let mut tracker = QuicClientHelloTracker::default();
        let mut pinned = None;
        let mut buffer = [0u8; 2048];
        let mut source = None;
        let start = Instant::now();
        for (i, piece) in COALESCED.as_chunks::<600>().0.iter().enumerate() {
            let message = encode_socks5_udp_packet(receiver.local_addr().unwrap(), piece);
            client.send_to(&message, relay.local_addr().unwrap()).unwrap();
            receive_and_forward_udp_client_packet(
                &relay,
                &mut buffer,
                &mut pinned,
                UdpClientReceiveConfig {
                    pending: &mut PendingSetups::default(),
                    running: Arc::new(AtomicBool::new(true)),
                    control_peer_ip: Ipv4Addr::LOCALHOST.into(),
                    requested_udp_source: client.local_addr().unwrap(),
                    flow_limit: 4,
                    feedback_nonce: None,
                    feedback_budget: new_budget(),
                    last_feedback_id: &mut 0,
                    quic_hellos: &mut tracker,
                    policy_memory: &mut policy_memory,
                },
                &mut flows,
                &state,
                None,
                None,
            )
            .unwrap();
            let (n, from) = receiver.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], piece);
            assert_eq!(*source.get_or_insert(from), from);
            let entry = flows.values().next().unwrap();
            let recognized = i == 1 && expect_host;
            assert_eq!(entry.host.as_deref(), recognized.then_some("example.com"));
            assert_eq!(entry.route.group_index, usize::from(!recognized));
            assert_eq!(entry.cache_host, i == 1 && cache);
            assert_eq!(
                entry.session.retry_hello().map(QuicClientHello::host),
                recognized.then_some(b"example.com".as_slice())
            );
        }
        let fallback = bind();
        fallback.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let entry = flows.values_mut().next().unwrap();
        entry.target_candidates.push(fallback.local_addr().unwrap());
        assert!(try_advance_udp_preferred_target(&state, None, entry, start + UDP_FLOW_IDLE_TIMEOUT).unwrap());
        let (n, first_sender) = fallback.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..n], &COALESCED[..600]);
        let (n, last_sender) = fallback.recv_from(&mut buffer).unwrap();
        assert_eq!(first_sender, last_sender);
        assert_eq!(&buffer[..n], &COALESCED[600..]);
        assert_eq!(entry.route.group_index, usize::from(!expect_host));

        let second = bind();
        second.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        entry.target_candidates.push(second.local_addr().unwrap());
        assert!(
            try_advance_udp_preferred_target(
                &state,
                None,
                entry,
                start + UDP_FLOW_IDLE_TIMEOUT + Duration::from_secs(2)
            )
            .unwrap()
        );
        for part in COALESCED.as_chunks::<600>().0 {
            let (n, _) = second.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], part);
        }
        let expired = bind();
        expired.set_nonblocking(true).unwrap();
        entry.target_candidates.push(expired.local_addr().unwrap());
        assert!(
            !try_advance_udp_preferred_target(&state, None, entry, Instant::now() + UDP_FLOW_IDLE_TIMEOUT * 2).unwrap()
        );
        assert_eq!(expired.recv_from(&mut buffer).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
}

#[test]
fn a_datagram_without_a_host_never_leaves_the_rule_server() {
    let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let pieces = COALESCED.as_chunks::<600>().0;
    let split: Vec<&[u8]> = pieces.iter().map(<[u8; 600]>::as_slice).collect();
    let short_header: &[u8] = &[0x40; 40];
    let mut resumed = split.clone();
    resumed.push(short_header);
    let as_name = |target: SocketAddr, payload: &[u8]| {
        let name = target.ip().to_string();
        let mut packet = vec![0, 0, 0, 3, u8::try_from(name.len()).unwrap()];
        packet.extend_from_slice(name.as_bytes());
        packet.extend_from_slice(&target.port().to_be_bytes());
        packet.extend_from_slice(payload);
        packet
    };
    let cases = [
        ("example.com", QuicInitialMode::RouteAndCache, split.clone(), 0),
        ("example.com", QuicInitialMode::Disabled, split.clone(), 0),
        ("other.example", QuicInitialMode::RouteAndCache, split.clone(), split.len()),
        ("example.com", QuicInitialMode::RouteAndCache, resumed, 0),
        ("example.com", QuicInitialMode::RouteAndCache, vec![split[0], short_header, split[1]], 0),
        ("example.com", QuicInitialMode::RouteAndCache, vec![short_header], 1),
    ];
    for ((rule_host, mode, packets, delivered), named) in cases.iter().flat_map(|case| [(case, false), (case, true)]) {
        let (client, relay, receiver) = (bind(), bind(), bind());
        receiver.set_read_timeout(Some(Duration::from_millis(200))).unwrap();
        relay.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let target = receiver.local_addr().unwrap();
        let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap().local_addr().unwrap();
        let mut config = RuntimeConfig {
            groups: vec![DesyncGroup::new(0)],
            destination_routing: udp_policy_for_host(DestinationRoutingAction::Upstream(server), rule_host),
            ..Default::default()
        };
        config.quic.initial_mode = *mode;
        let state = test_runtime_state(config);
        let mut policy_memory = UdpPolicyMemory::default();
        let mut flows = HashMap::new();
        let mut tracker = QuicClientHelloTracker::default();
        let mut pinned = None;
        let mut buffer = [0u8; 2048];
        for packet in packets {
            let request = if named { as_name(target, packet) } else { encode_socks5_udp_packet(target, packet) };
            client.send_to(&request, relay.local_addr().unwrap()).unwrap();
            let _ = receive_and_forward_udp_client_packet(
                &relay,
                &mut buffer,
                &mut pinned,
                UdpClientReceiveConfig {
                    pending: &mut PendingSetups::default(),
                    running: Arc::new(AtomicBool::new(true)),
                    control_peer_ip: Ipv4Addr::LOCALHOST.into(),
                    requested_udp_source: client.local_addr().unwrap(),
                    flow_limit: 4,
                    feedback_nonce: None,
                    feedback_budget: new_budget(),
                    last_feedback_id: &mut 0,
                    quic_hellos: &mut tracker,
                    policy_memory: &mut policy_memory,
                },
                &mut flows,
                &state,
                None,
                None,
            );
        }
        for packet in packets.iter().take(*delivered) {
            let (n, _) = receiver.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..n], *packet);
        }
        assert!(receiver.recv_from(&mut buffer).is_err(), "rule for {rule_host} leaked a datagram");
    }
}

#[test]
fn a_different_host_does_not_move_an_active_flow_off_the_rule_server() {
    let server = SocketAddr::from((Ipv4Addr::LOCALHOST, 20443));
    let state = test_runtime_state(RuntimeConfig {
        destination_routing: udp_policy_for_host(DestinationRoutingAction::Upstream(server), "rule.example"),
        ..Default::default()
    });
    let started = Instant::now();
    let mut policy_memory = UdpPolicyMemory::default();
    let mut routed_host = |host: Option<&str>, elapsed: u64| {
        let mut packet = UdpClientPacket {
            sender: SocketAddr::from((Ipv4Addr::LOCALHOST, 53000)),
            original_target: SocketAddr::from((Ipv4Addr::LOCALHOST, 443)),
            payload: b"payload",
            host: host.map(str::to_owned),
            preserve_host_in_response: false,
            cache_host: false,
            quic_sni: host.map(str::to_owned),
            host_is_authoritative: false,
        };
        let key = packet.flow_key();
        policy_memory.apply(&state, &mut packet, &key, started + Duration::from_secs(elapsed));
        packet.host
    };
    assert_eq!(routed_host(Some("main.example"), 0).as_deref(), Some("main.example"));
    assert_eq!(routed_host(None, 0), None);
    assert_eq!(routed_host(Some("rule.example"), 0).as_deref(), Some("rule.example"));
    assert_eq!(routed_host(Some("main.example"), 1).as_deref(), Some("rule.example"));
    assert_eq!(routed_host(None, 120).as_deref(), Some("rule.example"));
    assert_eq!(routed_host(Some("main.example"), 240).as_deref(), Some("main.example"));
    assert_eq!(routed_host(None, 240), None);
}

#[test]
fn a_new_host_reuses_the_socket_but_gets_its_own_response_tracking() {
    let state = test_runtime_state(RuntimeConfig::default());
    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = receiver.local_addr().unwrap();
    let mut packet = UdpClientPacket {
        sender: "127.0.0.1:53000".parse().unwrap(),
        original_target: target,
        payload: b"request",
        host: Some("first.example".into()),
        preserve_host_in_response: false,
        cache_host: false,
        host_is_authoritative: false,
        quic_sni: None,
    };
    let running = Arc::new(AtomicBool::new(true));
    let mut flows = HashMap::new();
    let now = Instant::now();
    assert!(ensure_udp_flow_selected(&state, None, &mut flows, 1, &packet, now, None, &running).unwrap());
    let entry = flows.get_mut(&packet.flow_key()).unwrap();
    let source = entry.upstream.local_addr().unwrap();
    entry.answered = true;
    entry.awaiting_response = false;
    entry.session.observe_committed_datagram(COALESCED, true);
    entry.session.observe_upstream_response(b"response");
    assert!(entry.session.has_quic_response_context());
    packet.host = Some("second.example".into());
    assert!(ensure_udp_flow_selected(&state, None, &mut flows, 1, &packet, now, None, &running).unwrap());
    let entry = flows.get_mut(&packet.flow_key()).unwrap();
    assert_eq!(entry.upstream.local_addr().unwrap(), source);
    assert!(!entry.session.has_quic_response_context());
    assert!(!entry.answered);
    super::super::upstream_send::send_udp_flow_payload(&state, entry, packet.payload, now, None).unwrap();
    assert!(entry.awaiting_response);
}
