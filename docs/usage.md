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

The [README](../README.md#quickstart) contains a loopback UDP example. The
following example selects an ICMP upstream. The remote peer must understand
the pkthere ICMP session protocol, and the host must permit the socket mode:

```sh
pkthere --here UDP:127.0.0.1:9000 --there ICMP:127.0.0.1:1234
```

## Sessions and timing

`--icmp-sync-pps` enables the UTC-phased ICMP schedule for an ICMP upstream.
The configured rate is per sequence owner. Shared-flow workers use one owner;
disjoint single-flow owners each receive the configured rate. Startup prepares
the usable reserve and runs two seconds of calibration before assigning service
slots. Active misses are counted, and the schedule does not catch up.

`--icmp-session-pool-size` overrides automatic ready-session sizing. A
synchronized configuration below its derived minimum is rejected. Ordinary
ICMP uses its own reserve policy. `--icmp-handshake-timeout-secs` overrides
the default handshake timeout. `--buffered-datagram-freshness-ms` limits the
age of retained UDP or ICMP datagrams, including without synchronized sending.

The release timing profile targets 1,000 sequence-consuming packets per second
per synchronized owner and a 250-microsecond submission window. This is a
qualification target, not a guarantee for every machine or virtualized host.

## Operations and diagnostics

`--timeout-secs` controls the client idle timeout. `--on-timeout drop` releases
the flow, while `exit` terminates normally. `--workers` and
`--worker-flow-mode` select the worker topology. `--stats-interval-mins`
controls JSON statistics, with zero disabling periodic output.

`--debug-log` is repeatable with one category per flag: `drops`, `handshake`,
`sockets`, `packets` or `packet-dump`. Packet diagnostics may expose traffic
details, so choose their destination and retention accordingly.

On Unix, `--user` and `--group` select the post-bind privilege identity when
started with sufficient privilege. SIGINT, SIGTERM and SIGHUP request shutdown;
after cleanup their usual signal exit statuses are preserved. SIGHUP does not
reload configuration. A runtime failure during shutdown exits with failure.
