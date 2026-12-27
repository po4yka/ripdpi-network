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
