# Usage

Run `pkthere --help` for all options, defaults and validation rules. Both
endpoints are required and use `PROTOCOL:host:id`, where the protocol is UDP
or ICMP. For IPv6, use a bracketed address such as `UDP:[::1]:9000`.

For UDP, the ID is a port. A listener port of zero asks the kernel to select
one. The upstream UDP destination requires a nonzero port. The optional
`--there-source-id 0` requests an ephemeral upstream source port.

For ICMP, the ID identifies the Echo endpoint. `--here-source-id`,
`--here-reply-id`, `--there-source-id` and `--there-reply-id` control the
logical source and negotiated reply identities. A zero listener ICMP ID uses
wildcard learning. Socket policy and operating-system permissions determine
whether a requested identity can be realized. DGRAM sockets can require
collapsed identities, while RAW sockets can support disjoint identities.

For the local forwarding example see the [quickstart](../README.md#quickstart).
A peer using the ICMP session protocol must understand the negotiated IDs.
Socket permissions and reply routing are separate requirements. A successful
socket open alone does not establish that a particular route works.

## Sessions and timing

- `--icmp-handshake-timeout-secs` sets the negotiation deadline. When omitted,
  it follows the idle timeout.
- `--icmp-session-pool-size` overrides the automatic reserve per transmit leg.
  Ordinary ICMP requires at least four ready sessions. Synchronized mode sizes
  the minimum from the configured rate and handshake timeout. At 1,000 PPS
  with a ten-second timeout, the minimum is three. The maximum is 63.
- `--icmp-sync-pps` controls the best-effort synchronized request rate.
  Zero disables synchronization. The maximum is 1,000 packets per second.
  This setting does not cap ordinary forwarding.

## Client lifetime and diagnostics

- `--timeout-secs` controls idle expiry. With `--on-timeout drop`, a new client
  can take the released flow. With `--on-timeout exit`, the program exits.
- `--max-payload` sets the payload limit. Oversized packets are dropped.
- `--reresolve-secs` and `--reresolve-mode` control periodic name resolution.
- `--stats-interval-mins` sets the JSON statistics interval. Zero disables
  periodic reporting. Check `worker_flows` for the locked client and addresses.
- Repeat `--debug-log` with one category per flag. Start with `drops` for
  discarded packets or `handshake` for session transitions. Packet dumps
  can contain sensitive data. Limit access to captured output.
- On Unix, `--user` and `--group` select the identity to use after binding
  when started with sufficient privilege.

See [architecture](architecture.md) for flow ownership and [testing](testing.md)
for platform-specific evidence.
