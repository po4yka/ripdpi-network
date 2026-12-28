use crate::config::mapdns_resolver_protocol;

use super::registry::lookup_tunnel_session;
use super::stats::stats_snapshots_for_state;
use super::{SessionError, TunnelSessionId};

pub fn session_telemetry_json(handle: TunnelSessionId) -> Result<String, SessionError> {
    let session = lookup_tunnel_session(handle).map_err(SessionError::invalid_argument)?;
    let (traffic_stats, dns_stats) = {
        let state = session.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        stats_snapshots_for_state(&state)
    };
    let resolver_id = session.config.mapdns.as_ref().and_then(|mapdns| mapdns.resolver_id.clone());
    let resolver_protocol = session.config.mapdns.as_ref().and_then(mapdns_resolver_protocol);
    serde_json::to_string(&session.telemetry.snapshot(traffic_stats, dns_stats, resolver_id, resolver_protocol))
        .map_err(|err| SessionError::Runtime(err.to_string()))
}

#[cfg(all(test, not(feature = "loom")))]
mod tests {
    use super::session_telemetry_json;

    #[test]
    fn doh_session_json_omits_private_url_on_success_and_failure() {
        use crate::{create_session, destroy_session, start_session, stop_session};
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixDatagram;
        use std::time::{Duration, Instant};

        let server = TcpListener::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let port = server.local_addr().unwrap().port();
        let origin = format!("http://127.0.0.1:{port}");
        let config = serde_json::json!({
            "schemaVersion": 4, "tunnelIpv4": "10.0.0.1/24", "socks5Address": "127.0.0.1", "socks5Port": 1080,
            "mapdnsAddress": "198.18.0.53", "mapdnsPort": 53, "encryptedDnsProtocol": "doh",
            "encryptedDnsHost": "127.0.0.1", "encryptedDnsPort": port, "encryptedDnsBootstrapIps": ["127.0.0.1"],
            "encryptedDnsDohUrl": format!("{origin}/private-path?token=private-query")
        });
        let (tun, client) = UnixDatagram::pair().unwrap();
        let limit = Duration::from_secs(5);
        client.set_read_timeout(Some(limit)).unwrap();
        let handle = create_session(&config.to_string()).unwrap();
        start_session(handle, tun.as_raw_fd()).unwrap();

        for (index, label) in [b'a', b'b'].into_iter().enumerate() {
            let mut packet = vec![
                69, 0, 0, 52, 0, 1, 0, 0, 64, 17, 170, 111, 10, 0, 0, 2, 198, 18, 0, 53, 156, 187, 0, 53, 0, 32, 0, 0,
            ];
            packet.extend_from_slice(b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01");
            packet.push(label);
            packet.extend_from_slice(b"\x04test\x00\x00\x01\x00\x01");
            client.send(&packet).unwrap();
            let deadline = Instant::now() + limit;
            let mut stream = loop {
                match server.accept() {
                    Ok((stream, _)) => break stream,
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock && Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(err) => panic!("expected a DoH request: {err}, {:?}", session_telemetry_json(handle)),
                }
            };
            stream.set_read_timeout(Some(limit)).unwrap();
            let mut reader = BufReader::new(&stream);
            let mut lines = reader.by_ref().lines();
            assert_eq!(lines.next().unwrap().unwrap(), "POST /private-path?token=private-query HTTP/1.1");
            let headers = lines.map(Result::unwrap).take_while(|line| !line.is_empty()).collect::<Vec<_>>();
            let length = headers
                .iter()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .unwrap()
                .1
                .trim()
                .parse::<usize>()
                .unwrap();
            assert!((24..=1500).contains(&length));
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            assert_eq!(&body[12..24], &packet[40..]);
            if index == 0 {
                let mut response = body[..24].to_vec();
                response[2..12].copy_from_slice(&[0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
                response.extend_from_slice(&[192, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 7]);
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", response.len()).unwrap();
                stream.write_all(&response).unwrap();
            } else {
                stream
                    .write_all(b"HTTP/1.1 503 Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .unwrap();
            }
            drop(stream);
            let mut reply = [0; 1500];
            assert!(client.recv(&mut reply).unwrap() >= 40);
            assert_eq!(&reply[28..30], &[0x12, 0x34]);
            let json = session_telemetry_json(handle).unwrap();
            assert!(!json.contains("private-path") && !json.contains("private-query"));
            let snapshot: serde_json::Value = serde_json::from_str(&json).unwrap();
            assert_eq!(reply[31] & 15, if index == 0 { 0 } else { 2 }, "DNS error: {}", snapshot["lastDnsError"]);
            assert_eq!(snapshot["resolverEndpoint"], origin);
            assert_eq!(snapshot["dnsQueriesTotal"], index + 1);
            assert_eq!(snapshot["dnsFailuresTotal"], index);
            assert_eq!(snapshot["lastDnsError"].is_string(), index == 1);
        }
        stop_session(handle).unwrap();
        destroy_session(handle).unwrap();
    }
}
