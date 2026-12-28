# RIPDPI network

This Cargo workspace contains the network protocols, proxy, tunnel, diagnostics and runtime libraries used by [RIPDPI](https://github.com/po4yka/RIPDPI). Platform applications own JNI, platform services and application configuration.

Use the toolchain in `rust-toolchain.toml`. The workspace includes the tested dependency lock, local forks, contract fixtures and licenses.

```sh
cargo metadata --locked --format-version 1 > /dev/null
python3 test_workspace.py
cargo nextest run --locked --workspace
cargo test --locked --workspace --doc
```

On Linux, the socket filter tests require CAP_NET_ADMIN. See the separate test commands in the [workflow](.github/workflows/ci.yml). The application checks the runtime test inputs in `contract-fixtures/runtime` against its contracts and Android library version.

## Mobile protocol profiles

See `workspace.metadata.ripdpi.protocol-profiles` in `Cargo.toml`. Enable the listed features on `ripdpi-relay-session`. Android uses `snell` and `tor`. iOS uses `tor`. Add standalone crates as direct dependencies when necessary. Run `python3 test_workspace.py` to compare each profile with its Cargo dependency graph.

On macOS with the iOS SDK, run the commands below. The check compiles each supported crate separately for an ARM64 device and simulator. It rejects Android, JNI, privileged operations and file descriptor drivers in the iOS graph.

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
python3 check_ios_crates.py
```

### Mobile runtime checks

Run `python3 ci/ios-consumer.py` after the iOS checks on an Apple silicon Mac.
It builds a separate Cargo consumer with the workspace patches and rejects
dependency versions outside the lock file. A disposable simulator runs the
packet tests with backpressure, cancellation, restart and a changed interface
address. The script shuts down and deletes only the simulator it creates.

The Android CI job builds the ARM64 relay profile and tunnel. It runs a DoQ
exchange on an Android 14 x86_64 emulator and checks the size of every client
datagram. See `ci/android.sh` for the Linux host requirements and test name.
Physical device checks and network handover in the app remain separate.

## Integration

Use a fixed revision. Cargo consumers must apply the patches from this workspace at their own workspace root. A dependency cannot set patches for its caller. The RIPDPI application imports the source tree at `native/rust/network`.

The release version comes from `workspace.package.version` in `Cargo.toml`. Update the workspace lock with each version change. The Android libraries and application have independent versions.

The runtime crates were imported from RIPDPI at [7d0b2e5](https://github.com/po4yka/RIPDPI/tree/7d0b2e5acc59b1a83b202fa39826126a4a700ce0/native/rust/crates). The original network history was extracted from RIPDPI through commit `cbd0aef467b7c32b53ea3bc34c01acf7512c2975`. The `Upstream-Commit` trailer identifies the original commit, including changes before the workspace moved to its own directory.

## Packet runtime

Use `ripdpi-packet-io` with a Tokio runtime. Each successful read or write
transfers one raw IP packet. Use `WouldBlock` to request a readiness wait.
A read of zero bytes signals a closed input. The adapter must keep the packet
intact if the read buffer is too small. A short write is a terminal error.

`PacketPipe::pair(mtu, capacity)` creates two connected endpoints. Each
direction has a separate packet limit. A full queue rejects the next write.
Drop one endpoint to wake its peer and let the peer drain the input queue.
The stack device also limits its transmit queue to 4096 packets and 8 MiB.
Use the queue observer to count drops.

Call `run` with the session state and port after setup. Signal the session
token to stop. Keep polling until the loop returns and shutdown completes.
Start the next session with a fresh token, state and port.

### Trojan packet sessions

Enable the optional `packet-relay` feature of `ripdpi-trojan` and pass its
client configuration to `ripdpi_tunnel_core::run_packet_tunnel_with_relay`.
The packet loop uses the `PacketRelay` interface in `ripdpi-packet-io`.
Use the same numeric address and port for the
excluded route and the Trojan server. Supply the TLS name and password in
memory. Do not set SOCKS credentials, a Unix socket, a separate UDP route,
map DNS or split DNS. The engine sends TCP and UDP (including DNS) over TLS.
It does not open a local proxy. Readiness does not verify the password.

The platform selects the relay before the packet loop starts. The client
checks the TLS name and the server route before it reports readiness.
The packet loop owns the connections. If a connection attempt stops,
close the pending socket. Discard the UDP association after an incomplete
write. Keep partial frames and buffered bytes if a send interrupts a read.
Flush the first write to send the Trojan header with the first datagram.
Accept only numeric addresses in packet replies.

Run `cargo test --locked -p ripdpi-tunnel-core --test trojan`
to check packet delivery and failure handling with local TLS peers.

## UDP worker diagnostics

Use `Stats.callbacks.set_udp_failure_observer` to receive `UdpFailure` events.
The callback runs on the worker. Do not block it or perform I/O. It receives
only a category. The worker distinguishes a rejected UDP ASSOCIATE, a relay
outside the permitted route, a setup timeout, other setup errors and loss of
an active control connection. Cancellation and idle expiry do not count.
The consumer owns the timestamp, counters and session lifetime.


## Runtime contracts

- Keep the selected direct or explicit upstream exit on TCP retries. Before
  the first byte, a silent connection can wait for up to 600 seconds. A
  60-second poll lets a preconnected client stay idle. Deferred TCP Fast Open
  uses a separate 300 ms probe for a server greeting.
- Use `dns_query_timeout_ms` as a total budget for each tunnel DNS exchange.
  An active split policy also selects SOCKS5 for encrypted DNS. The tunnel
  rejects DoQ through SOCKS5 before it starts.
- Use the public resolver label for diagnostics. A DoH label contains only
  the origin. Custom resolvers share the `custom` metric label.
- Read proxy and tunnel events from the owning session. Process queues retain
  events without a registered owner. Error totals include all starts of a
  handle. Health and link quality describe the current run.

- Run the platform callback without the monitor locks. Check for teardown
  again under the worker lock before you publish the worker. A readiness
  observer can also request a stop before startup returns.
- Keep one event queue per runtime. A full queue can evict only its own
  records. Reset the run before the worker can publish an observation.
- Close packet capture admission before you drain accepted callbacks.
  Reserve the directory until the writer finishes. Sample active IDs under
  the storage lock before pruning. Release the lock before you wait for the
  writer to rename the file.
- Cache a DNS batch only after all queries finish. A zero TTL permits use
  in the original transaction only. A private DoH path can select a different
  resolver at the same origin. A retry during DoQ backoff preserves the
  original failure.
- Keep the SOCKS authority on a TCP retry. On Darwin, read buffered bytes
  after both peers send FIN even if the receive timeout option fails.
- Use one setup worker per pending UDP flow. Queue datagrams in order
  within the flow limit. Keep other sockets active during SOCKS5 setup.
  If the worker pool is full, keep the current socket and drop the new
  request. Do not send it through the current socket.
- Replay only verified QUIC Initial packets for the same connection and
  version. Keep the original deadline across retries. Discard the whole
  flight if it exceeds the byte limit. A new endpoint needs new response
  evidence. An ordinary UDP reply does not confirm a QUIC exchange.
- Read a TUN packet in one operation. Retain both parts if the caller needs
  a larger buffer. Weight TCP loss by the number of segments in each
  interval. Idle intervals do not contribute a sample.

## Additional checks

The Android check uses a disposable emulator. The iOS consumer resolves
its lock file offline and rejects new dependencies. The API check uses
the same paths as the application. The peer check takes only the test
scripts from the pinned application revision. It builds this checkout
and rejects missing or duplicate test results.

Run `python3 ci/check-waivers.py` and
`cargo deny --locked --all-features check advisories licenses sources`.
Each advisory exception needs an owner, a tracking URL, a reason in
`deny.toml`, and a future UTC expiry date in `advisory-waivers.toml`.

On Linux, run `python3 ci/check-api.py` with cargo-public-api 0.52.0 and
`RUSTUP_TOOLCHAIN=nightly-2026-11-13`. The Network workflow also runs
the Loom concurrency models with the `loom` feature.

Run `python3 ci/run-outbound-interop.py` to test the current checkout against
loopback VLESS, SSH, Mieru and AnyTLS peers. On this Mac use
`build-gate --max 60 -- python3 ci/run-outbound-interop.py`. The script
fetches the [pinned application runner](https://github.com/po4yka/RIPDPI/tree/d43cc8f4aa576cfae6fe910750d297dc111aaeda/scripts/tests)
and checks its test list against the ignored peer tests. It requires Git,
Python 3.11 or later, Go with toolchain downloads enabled and network access
to the pinned sources. CI saves the results in the `upstream-interop` artifact.
