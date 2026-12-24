use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::time::Duration;

use ripdpi_proxy_runtime_adapter::model::config::{
    DETECT_TCP_RESET, DestinationDomainMatcher, DestinationDomainMatcherKind, DestinationRoutingAction,
    DestinationRoutingNetwork, DestinationRoutingPolicy, DestinationRoutingRule, DesyncGroup,
};

use super::ClientStream;
use super::RelayFlow;
use super::failure_retry::prepare_relay;
use crate::runtime::state::RuntimeState;
use crate::runtime::state::model::config::RuntimeConfig;
use crate::runtime::state::model::types::RuntimeConnectionRoute;

fn pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind owned pair");
    let first = TcpStream::connect(listener.local_addr().expect("address")).expect("connect");
    let second = listener.accept().expect("accept").0;
    for stream in [&first, &second] {
        stream.set_read_timeout(Some(Duration::from_secs(2))).expect("bound read");
    }
    (first, second)
}

fn stopped_server() -> SocketAddr {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind").local_addr().expect("address")
}

fn state_for(server: SocketAddr) -> RuntimeState {
    let mut fallback = DesyncGroup::new(1);
    fallback.matches.detect = DETECT_TCP_RESET;
    RuntimeState::test(RuntimeConfig {
        groups: vec![DesyncGroup::new(0), fallback],
        destination_routing: DestinationRoutingPolicy {
            rules: vec![DestinationRoutingRule {
                action: DestinationRoutingAction::Upstream(server),
                network: DestinationRoutingNetwork::Tcp,
                domains: vec![DestinationDomainMatcher {
                    kind: DestinationDomainMatcherKind::Exact,
                    value: "fixture.test".into(),
                }],
                ip_ranges: vec![],
                destination_ports: vec![],
                app_tags: vec![],
            }],
            ..Default::default()
        },
        ..Default::default()
    })
}

fn route() -> RuntimeConnectionRoute {
    RuntimeConnectionRoute { group_index: 0, attempted_mask: 1, route_advances: 0 }
}

#[test]
fn a_host_named_after_the_connect_never_reaches_the_main_route() {
    for hint in [None, Some("telegram-dc2"), Some("198.51.100.7"), Some("other.test")] {
        let (client, mut app) = pair();
        let mut client = ClientStream::Tcp(client);
        let (upstream, mut origin) = pair();
        let target = upstream.peer_addr().expect("target");
        app.write_all(b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n").expect("request");

        let flow = RelayFlow { host_hint: hint.map(str::to_owned), ..RelayFlow::default() };
        let state = state_for(stopped_server());
        let result = prepare_relay(&mut client, upstream, &state, target, route(), None, flow, None);

        assert!(result.is_err());
        let mut leaked = Vec::new();
        origin.read_to_end(&mut leaked).expect("the first upstream closes");
        assert!(leaked.is_empty());
    }
}

#[test]
fn a_retry_without_a_payload_host_stays_on_the_rule_server() {
    let main = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind main target");
    let target = main.local_addr().expect("target");
    main.set_nonblocking(true).expect("nonblocking");
    let (client, mut app) = pair();
    let mut client = ClientStream::Tcp(client);
    let (upstream, origin) = pair();
    app.write_all(b"opaque request").expect("request");
    let server = std::thread::spawn(move || {
        let mut first = [0; 1];
        (&origin).read_exact(&mut first).expect("first byte");
        socket2::SockRef::from(&origin).set_linger(Some(Duration::ZERO)).expect("linger");
        drop(origin);
    });

    let state = state_for(stopped_server());
    let flow = RelayFlow { host_hint: Some("fixture.test".into()), ..RelayFlow::default() };
    let result = prepare_relay(&mut client, upstream, &state, target, route(), None, flow, None);
    server.join().expect("server");

    assert!(result.is_err());
    assert_eq!(main.accept().expect_err("no direct connect").kind(), std::io::ErrorKind::WouldBlock);
}
