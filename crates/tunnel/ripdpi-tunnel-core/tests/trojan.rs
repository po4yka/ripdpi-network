//! The packet engine must carry application traffic through the selected Trojan TLS connection.

mod support;

use std::io;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use local_network_fixture::TrojanLoopback;
use ripdpi_native_protect::SocketProtectionPolicy;
use ripdpi_packet_io::{PacketIo, PacketPipe};
use ripdpi_trojan::TrojanClientConfig;
use ripdpi_tunnel_core::{Stats, UdpFailure, run_packet_tunnel_with_relay};
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use support::config::test_tunnel_config;
use support::packets::{
    TCP_ACK, TCP_RST, TCP_SYN, build_tcp_ack, build_tcp_psh, build_tcp_syn, build_udp_packet, tcp_flags, tcp_payload,
    tcp_seq_ack,
};

const PASSWORD: &str = "packet-test";
const CLIENT: [u8; 4] = [10, 0, 0, 99];
const LOCAL: [u8; 4] = Ipv4Addr::LOCALHOST.octets();

fn client(port: u16, name: &str, certificate: &str) -> TrojanClientConfig {
    TrojanClientConfig {
        server_host: Ipv4Addr::LOCALHOST.to_string(),
        server_port: port,
        server_name: name.to_owned(),
        password: PASSWORD.to_owned(),
        tls_fingerprint_profile: "chrome_stable".to_owned(),
        root_certificate_pem: Some(certificate.to_owned()),
        socket_protection: SocketProtectionPolicy::Inactive,
        outbound_bind_ip: None,
    }
}

fn loopback(server: &TrojanLoopback) -> TrojanClientConfig {
    client(server.port(), server.server_name(), server.certificate_pem())
}

/// # Cancel safety:
/// NOT cancel-safe: the packet engine must finish shutdown before the test releases its peer.
async fn exercise(trojan: TrojanClientConfig, stats: Arc<Stats>, exchange: impl AsyncFnOnce(&PacketPipe)) {
    let config = test_tunnel_config((Ipv4Addr::LOCALHOST, trojan.server_port).into());
    let (host, peer) = PacketPipe::pair(1500, 16).unwrap();
    let cancel = CancellationToken::new();
    let (ready, started) = tokio::sync::oneshot::channel();
    let engine = run_packet_tunnel_with_relay(config, peer, cancel.clone(), stats, trojan, || {
        ready.send(()).unwrap();
    });
    let driver = async {
        started.await.unwrap();
        let exchange = timeout(Duration::from_secs(8), exchange(&host)).await;
        cancel.cancel();
        exchange
    };
    let (result, exchange) = timeout(Duration::from_secs(12), async { tokio::join!(engine, driver) })
        .await
        .expect("Trojan worker did not stop");
    result.expect("packet engine stopped cleanly");
    exchange.expect("packet exchange timed out");
    assert_eq!(host.try_send(&[1]).unwrap_err().kind(), io::ErrorKind::BrokenPipe);
}

/// # Cancel safety:
/// cancel-safe: no packet is removed until the synchronous receive.
async fn receive(host: &PacketPipe) -> Vec<u8> {
    host.readable().await.unwrap();
    let mut packet = vec![0; 1500];
    let size = host.try_recv(&mut packet).unwrap();
    packet.truncate(size);
    packet
}

fn assert_tuple(packet: &[u8], protocol: u8, remote: [u8; 4], remote_port: u16, local_port: u16) {
    assert_eq!(packet[0], 0x45);
    assert_eq!(packet[9], protocol);
    assert_eq!(packet[12..16], remote);
    assert_eq!(packet[16..20], CLIENT);
    assert_eq!(packet[20..22], remote_port.to_be_bytes());
    assert_eq!(packet[22..24], local_port.to_be_bytes());
}

#[tokio::test]
/// # Cancel safety:
/// NOT cancel-safe: exercise joins the tunnel after the echo.
async fn tcp_payload_reaches_the_requested_target_over_tls() {
    let server = TrojanLoopback::start(PASSWORD).await.unwrap();
    let port = server.target_port();
    let payload = b"packet engine TCP echo";
    exercise(loopback(&server), Arc::new(Stats::new()), async |host| {
        host.try_send(&build_tcp_syn(CLIENT, LOCAL, 41000, port)).unwrap();
        let syn_ack = receive(host).await;
        assert_tuple(&syn_ack, 6, LOCAL, port, 41000);
        assert_eq!(tcp_flags(&syn_ack), TCP_SYN | TCP_ACK);
        let (seq, ack) = tcp_seq_ack(&syn_ack);
        assert_eq!(ack, 1);
        let next = seq.wrapping_add(1);
        host.try_send(&build_tcp_ack(CLIENT, LOCAL, 41000, port, ack, next)).unwrap();
        host.try_send(&build_tcp_psh(CLIENT, LOCAL, 41000, port, ack, next, payload)).unwrap();
        let mut echoed = Vec::new();
        while echoed.len() < payload.len() {
            let packet = receive(host).await;
            assert_tuple(&packet, 6, LOCAL, port, 41000);
            assert_eq!(tcp_flags(&packet) & TCP_RST, 0);
            echoed.extend_from_slice(tcp_payload(&packet));
        }
        assert_eq!(echoed, payload);
    })
    .await;
    let observed = server.observed();
    assert_eq!(observed.command, Some(1));
    assert_eq!(observed.sni.as_deref(), Some(server.server_name()));
    assert_eq!(observed.target_addr, Some(Ipv4Addr::LOCALHOST.into()));
    assert_eq!(observed.target_port, Some(port));
}

#[tokio::test]
/// # Cancel safety:
/// NOT cancel-safe: exercise joins the tunnel with a live UDP association.
async fn udp_retains_packet_boundaries_up_to_the_tunnel_mtu() {
    let server = TrojanLoopback::start(PASSWORD).await.unwrap();
    let port = server.udp_target_port();
    exercise(loopback(&server), Arc::new(Stats::new()), async |host| {
        for payload in [b"first".as_slice(), &[0xa5; 1472], b"last"] {
            host.try_send(&build_udp_packet(CLIENT, LOCAL, 41001, port, payload)).unwrap();
            let reply = receive(host).await;
            assert_tuple(&reply, 17, LOCAL, port, 41001);
            assert_eq!(&reply[28..], payload);
        }
    })
    .await;
    let observed = server.observed();
    assert_eq!(observed.command, Some(3));
    assert_eq!(observed.sni.as_deref(), Some(server.server_name()));
}

#[tokio::test]
/// # Cancel safety:
/// NOT cancel-safe: exercise waits for a failure event and joins the worker.
async fn udp_rejects_untrusted_certificate_wrong_name_and_wrong_password() {
    let server = TrojanLoopback::start(PASSWORD).await.unwrap();
    let mut untrusted = loopback(&server);
    untrusted.root_certificate_pem = None;
    let mut wrong_name = loopback(&server);
    wrong_name.server_name = "wrong.fixture.test".into();
    let mut wrong_password = loopback(&server);
    wrong_password.password = "wrong".into();
    for (trojan, expected) in [
        (untrusted, UdpFailure::SetupFailed),
        (wrong_name, UdpFailure::SetupFailed),
        (wrong_password, UdpFailure::ControlClosed),
    ] {
        let stats = Arc::new(Stats::new());
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        stats.callbacks.set_udp_failure_observer(Arc::new(move |failure| {
            tx.send(failure).unwrap();
        }));
        exercise(trojan, stats, async |host| {
            host.try_send(&build_udp_packet(CLIENT, LOCAL, 41002, server.udp_target_port(), b"private")).unwrap();
            assert_eq!(rx.recv().await, Some(expected));
            assert_eq!(host.try_recv(&mut [0; 1500]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        })
        .await;
        assert_eq!(server.observed().command, None);
    }
}

#[tokio::test]
/// # Cancel safety:
/// NOT cancel-safe: the TLS peer and the tunnel must stay up until the DNS answer arrives.
async fn dns_uses_the_configured_resolver_on_port_53_and_discards_an_unrelated_source() {
    // The TLS peer answers for a documentation address. No port 53 bind or external resolver is needed.
    let resolver = [192, 0, 2, 53];
    let query = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03ios\x04test\x00\x00\x01\x00\x01";
    let mut answer = query.to_vec();
    answer[2..4].copy_from_slice(&[0x81, 0x80]);
    answer[7] = 1;
    answer.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);

    let name = "resolver.fixture.test";
    let certificate = rcgen::generate_simple_self_signed(vec![name.into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(certificate.signing_key.serialize_der());
    let tls = rustls::ServerConfig::builder_with_provider(rustls::crypto::aws_lc_rs::default_provider().into())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![certificate.cert.der().clone()], key.into())
        .unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let trojan = client(listener.local_addr().unwrap().port(), name, &certificate.cert.pem());
    exercise(trojan, Arc::new(Stats::new()), async |host| {
        host.try_send(&build_udp_packet(CLIENT, resolver, 41003, 53, query)).unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        let mut stream = tokio_rustls::TlsAcceptor::from(Arc::new(tls)).accept(tcp).await.unwrap();
        // Verify the whole wire request independently of the client codec.
        let mut expected =
            b"f07ca4545f340ddbb04393032ded3ee33310e46d5b7c347c7daf6e58\r\n\x03\x01\0\0\0\0\0\0\r\n".to_vec();
        expected.extend_from_slice(&[1, 192, 0, 2, 53, 0, 53, 0, 26, 13, 10]);
        expected.extend_from_slice(query);
        let mut request = vec![0; expected.len()];
        stream.read_exact(&mut request).await.unwrap();
        assert_eq!(request, expected);
        let mut replies = Vec::new();
        let mut unrelated = answer.clone();
        *unrelated.last_mut().unwrap() = 99;
        for (source, body) in [(54, &unrelated), (53, &answer)] {
            replies.extend_from_slice(&[1, 192, 0, 2, source, 0, 53, 0, 42, 13, 10]);
            replies.extend_from_slice(body);
        }
        stream.write_all(&replies).await.unwrap();
        let reply = receive(host).await;
        assert_tuple(&reply, 17, resolver, 53, 41003);
        assert_eq!(&reply[28..], &answer);
    })
    .await;
}

#[tokio::test]
/// # Cancel safety:
/// cancel-safe: invalid routes must fail before the engine starts any session.
async fn refuses_a_different_server_route_or_mixed_authentication_before_ready() {
    let server = TrojanLoopback::start(PASSWORD).await.unwrap();
    let route = test_tunnel_config((Ipv4Addr::LOCALHOST, server.port()).into());
    let mut invalid_name = loopback(&server);
    invalid_name.server_name = "edge.123".into();
    let mut mismatched = route.clone();
    Arc::make_mut(&mut mismatched).socks5.address = "192.0.2.1".into();
    let mut mixed = route.clone();
    let socks = &mut Arc::make_mut(&mut mixed).socks5;
    socks.username = Some("other".into());
    socks.password = Some("other".into());
    for (config, client) in [(route, invalid_name), (mismatched, loopback(&server)), (mixed, loopback(&server))] {
        let (_host, peer) = PacketPipe::pair(1500, 1).unwrap();
        let result = run_packet_tunnel_with_relay(
            config,
            peer,
            CancellationToken::new(),
            Arc::new(Stats::new()),
            client,
            || panic!("invalid route became ready"),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }
}
