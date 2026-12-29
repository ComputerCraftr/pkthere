# pkthere

pkthere forwards UDP datagrams and ICMP Echo traffic between a listener and
one upstream endpoint. It retains one client flow until its idle policy drops
the flow or exits. Multiple worker pairs can share a flow or own separate flows.

ICMP uses a session protocol with negotiated reply identities. Socket types
and privileges depend on the operating system and its configuration. See the
[usage guide](docs/usage.md) before using ICMP or synchronized transmission.

## Quickstart

Use Rust and Cargo 1.97 or newer and a checkout with its submodules initialized.
From the repository root, build the native executable and inspect its options.

```sh
git submodule update --init --recursive
cargo build --locked --release
./target/release/pkthere --help
```

On Windows the executable is `target/release/pkthere.exe`.

If you already have a UDP service listening on loopback port 9001, start
pkthere in another terminal with a separate local port.

```sh
./target/release/pkthere --here UDP:127.0.0.1:9000 --there UDP:127.0.0.1:9001
```

Point your local client at port 9000. Replies arrive from that same port.
With an echo service on 9001, the client should receive its original datagram.
If the listener cannot bind, check that the chosen local port is free.
If there is no reply, first confirm that the service answers directly.

## Read next

- [Usage](docs/usage.md) explains endpoint IDs, idle behavior and diagnostics.
- [Documentation](docs/README.md) links to architecture, builds and testing.
- [License](LICENSE) covers distribution and reuse.
