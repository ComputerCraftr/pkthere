# pkthere

pkthere forwards UDP datagrams and ICMP Echo traffic between a listener and
one upstream endpoint. It retains one client flow until its idle policy drops
the flow or exits. Multiple worker pairs can share a flow or own separate flows.

ICMP uses a session protocol with negotiated reply identities. Socket types
and privileges depend on the operating system and its configuration. See the
[usage guide](docs/usage.md) before using ICMP or synchronized transmission.

## Prerequisites and install

- Rust and Cargo 1.98 or newer.
- Git with submodule support. Python 3 is needed for the local example;
  Python 3.14 is used by the CI tools.

```sh
git submodule update --init --recursive
cargo build --locked --release
./target/release/pkthere --help
```

The executable is at `target/release/pkthere` (or
`target/release/pkthere.exe` on Windows). Use `--help` for current options.

## Quickstart

Run a loopback UDP echo server in one terminal:

```sh
python3 -B -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 9001)); exec("while True:\n data, peer = s.recvfrom(65535)\n s.sendto(data, peer)")'
```

In a second terminal, start the forwarder:

```sh
./target/release/pkthere --here UDP:127.0.0.1:9000 --there UDP:127.0.0.1:9001
```

In a third terminal, send a datagram and print the reply:

```sh
python3 -B -c 'import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"hello", ("127.0.0.1", 9000)); print(s.recvfrom(1024)[0].decode())'
```

Stop the forwarder and echo server with Ctrl-C. Use unused local ports if
9000 or 9001 is already occupied.

## Documentation

- [Usage and endpoint identities](docs/usage.md)
- [Architecture overview](docs/architecture.md)
- [Documentation index](docs/README.md)
- [Testing and development](docs/testing.md)
