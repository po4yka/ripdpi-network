use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

use super::*;
use crate::sync::{Arc, AtomicBool, Ordering};

fn greeting(listener: &TcpListener) -> TcpStream {
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut stream = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(5));
            }
            err => panic!("missing setup connection: {err:?}"),
        }
    };
    stream.set_nonblocking(false).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    let mut bytes = [0; 3];
    stream.read_exact(&mut bytes).unwrap();
    assert_eq!(bytes, [5, 1, 0]);
    stream
}

fn grant(stream: &mut TcpStream, relay: &UdpSocket) {
    stream.write_all(&[5, 0]).unwrap();
    let mut request = [0; 10];
    stream.read_exact(&mut request).unwrap();
    assert_eq!(request, [5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
    reply.extend_from_slice(&relay.local_addr().unwrap().port().to_be_bytes());
    stream.write_all(&reply).unwrap();
}

#[test]
fn delayed_associate_keeps_other_udp_flows_live_and_queues_in_order() {
    let bind = || {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        socket
    };
    let (client, relay, upstream_a, upstream_b) = (bind(), bind(), bind(), bind());
    relay.set_nonblocking(true).unwrap();
    let address = relay.local_addr().unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut config = RuntimeConfig::default();
    config.network.max_open = 2;
    config.groups[0].policy.ext_socks = Some(UpstreamSocksConfig { addr: listener.local_addr().unwrap(), auth: None });
    let running = Arc::new(AtomicBool::new(true));
    let active = running.clone();
    let source = client.local_addr().unwrap();
    let state = test_runtime_state(config);
    let worker = std::thread::spawn(move || {
        super::super::udp_associate_loop(relay, source.ip(), source, None, state, active, None, None)
    });
    let _cancel = super::super::StopControlOnExit(running.clone());
    let a = SocketAddr::from(([192, 0, 2, 1], 4444));
    let b = SocketAddr::from(([192, 0, 2, 2], 4444));
    let c = SocketAddr::from(([192, 0, 2, 3], 4444));
    let send = |target, bytes: &[u8]| client.send_to(&encode_socks5_udp_packet(target, bytes), address).unwrap();
    send(a, b"first");
    let mut first = greeting(&listener);
    grant(&mut first, &upstream_a);
    let mut bytes = [0; 512];
    let (n, sender_a) = upstream_a.recv_from(&mut bytes).unwrap();
    assert_eq!(&bytes[..n], encode_socks5_udp_packet(a, b"first"));
    send(b, b"pending");
    let mut second = greeting(&listener);
    // B has not received even the method selection. Its slot already counts.
    send(b, b"queued");
    send(c, b"over limit");
    let reply = encode_socks5_udp_packet(a, b"ready");
    upstream_a.send_to(&reply, sender_a).unwrap();
    let n = client.recv(&mut bytes).expect("A must be serviced while B is still waiting");
    assert_eq!(&bytes[..n], reply);
    grant(&mut second, &upstream_b);
    for expected in [b"pending".as_slice(), b"queued"] {
        let n = upstream_b.recv(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], encode_socks5_udp_packet(b, expected));
    }
    assert_eq!(listener.accept().unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    drop(second);
    // The control FIN frees B's slot. Send again if the pump has not yet seen the FIN.
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stopped = loop {
        send(c, b"cancel me");
        std::thread::sleep(Duration::from_millis(20));
        if let Ok((stream, _)) = listener.accept() {
            break stream;
        }
        assert!(Instant::now() < deadline);
    };
    stopped.set_nonblocking(false).unwrap();
    stopped.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    stopped.read_exact(&mut bytes[..3]).unwrap();
    running.store(false, Ordering::Relaxed);
    assert_eq!(stopped.read(&mut bytes).unwrap(), 0, "pending control must be cancelled");
    worker.join().unwrap().unwrap();
}

#[test]
fn saturated_setup_retains_the_active_socket_and_still_blocks_disallowed_routes() {
    use super::super::client_receive::{UdpClientReceiveConfig, forward_datagram};
    use super::super::setup::{Datagram, MAX_SETUPS, PendingSetups};

    let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    receiver.set_nonblocking(true).unwrap();
    let relay = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let target = receiver.local_addr().unwrap();
    let mut policy = udp_policy_for_host(DestinationRoutingAction::Upstream(target), "proxied.test");
    policy.rules.extend(udp_policy_for_host(DestinationRoutingAction::Block, "blocked.test").rules);
    let state = test_runtime_state(RuntimeConfig { destination_routing: policy, ..Default::default() });
    let running = Arc::new(AtomicBool::new(true));
    let mut flows = HashMap::new();
    let packet = |name: &str| UdpClientPacket {
        sender: relay.local_addr().unwrap(),
        original_target: target,
        payload: b"request",
        host: Some(name.to_owned()),
        preserve_host_in_response: false,
        cache_host: false,
        host_is_authoritative: false,
        quic_sni: None,
    };
    let first = packet("allowed.test");
    let key = first.flow_key();
    assert!(ensure_udp_flow_selected(&state, None, &mut flows, 8, &first, Instant::now(), None, &running).unwrap());
    let source = flows[&key].upstream.local_addr().unwrap();
    let mut pending = PendingSetups::default();
    let mut release = Vec::new();
    for i in 0..MAX_SETUPS {
        let mut other = key.clone();
        other.target.set_port(1000 + i as u16);
        let (tx, rx) = std::sync::mpsc::channel::<()>();
        release.push(tx);
        assert!(pending.start(&state, other, running.clone(), move || {
            let _ = rx.recv_timeout(Duration::from_secs(3));
            Ok(None)
        }));
    }
    let mut config = UdpClientReceiveConfig {
        running,
        pending: &mut pending,
        control_peer_ip: Ipv4Addr::LOCALHOST.into(),
        requested_udp_source: first.sender,
        flow_limit: MAX_SETUPS + 1,
        feedback_nonce: None,
        feedback_budget: super::super::remote_feedback::new_budget(),
        quic_hellos: &mut QuicClientHelloTracker::default(),
        policy_memory: &mut Default::default(),
        last_feedback_id: &mut 0,
    };
    for name in ["proxied.test", "blocked.test"] {
        forward_datagram(
            &relay,
            &mut config,
            &mut flows,
            &state,
            None,
            None,
            Datagram { packet: packet(name), held: Vec::new(), id: None, hello: None },
            false,
        )
        .unwrap();
        assert_eq!(flows[&key].upstream.local_addr().unwrap(), source);
        assert_eq!(config.pending.len(), MAX_SETUPS);
        assert_eq!(receiver.recv(&mut [0; 64]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
    assert_eq!(flows[&key].destination_egress, DestinationEgress::Block);
    drop(release);
}
