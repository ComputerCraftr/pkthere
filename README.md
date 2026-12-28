# pkthere

- Purpose: single-client UDP and ICMP forwarding to one upstream endpoint.
- Privilege boundary: bind the listening socket, drop privileges, then admit
  the first client.
- Flow lifetime: retain that client until the idle policy drops the flow or
  exits the process.

## Behavior at a glance

- UDP datagrams are forwarded unchanged.
- ICMP Echo traffic uses the V1 session protocol, nonwrapping sequence
  generations, bounded completion/replay storage, and negotiated reply IDs.
- Retained UDP and ICMP datagrams share
  `--buffered-datagram-freshness-ms`; retries never renew receive freshness.
- `shared-flow` owns one process-wide flow; `single-flow` gives each worker pair
  an independent flow and ICMP session owner.
- Synchronized ICMP never catches up after a missed slot. It records the miss
  and terminalizes that slot once.
- Synchronized startup builds its usable reserve, then completes two seconds
  of pre-service calibration. No user-data or cadence slots exist before the
  consuming activation; every assigned slot counts afterward.
- At the release rate, two preparation failures within sixteen slots advance preparation from a quarter to
  at most half a slot period; lower-rate retention is capped at that bound.
  Updates apply between slots; guards, windows and recorded misses never change.
- The release contract is 1,000 sequence-consuming PPS per session owner,
  with a derived 250-µs submission window and no catch-up. Platform semantic
  tests use that same rate; timing certification requires measured evidence.
- Runtime socket availability is measured by exact operations. Unsupported or
  permission-denied cases are recorded as `Unavailable`, never as passes.

## Common options

- `--here PROTO:HOST:ID`: listening endpoint.
- `--there PROTO:HOST:ID`: upstream endpoint.
- `--timeout-secs N`: idle and default handshake timeout.
- `--on-timeout drop|exit`: release the client or terminate successfully.
- Unix shutdown preserves signal status after cleanup: SIGINT exits 130,
  SIGTERM 143, and SIGHUP 129. SIGHUP requests shutdown, not configuration reload.
  Normal timeout completion exits 0; a runtime failure during shutdown exits 1.
- `--workers N`: forwarding worker pairs.
- `--worker-flow-mode shared-flow|single-flow`: flow ownership topology.
- `--max-payload N`: maximum admitted user payload.
- `--buffered-datagram-freshness-ms N`: original receive-age limit for every
  retained UDP or ICMP datagram.
- `--icmp-sync-pps N`: requested synchronized rate per sequence owner. Shared-flow
  workers partition one timeline; disjoint single-flow owners each receive `N`.
- `--icmp-handshake-timeout-secs N`: session-control timeout override.
- `--icmp-session-pool-size N`: explicit ready-session target; synchronized
  service rejects values below its derived runway.
- `--debug-log drops|handshake|sockets|packets|packet-dump`: repeatable,
  bounded diagnostic categories.
- `--help`: authoritative option, default, and validation reference.

Synchronized runway is derived per sequence owner:

```text
ceil(owner PPS × (handshake timeout + 250 ms replacement bound)
     / usable nonwrapping sequence cardinality) + 2
```

At the 1,000-PPS release rate the derived minimum is three ready sessions with
either a ten-second or one-second timeout. Ordinary ICMP independently defaults
to four; its sizing does not consume synchronized cadence. Ready generations are compact;
completion and replay windows are independent workspace dimensions.

## Endpoint identity

- Endpoint IDs are the final component of `UDP:host:id` or `ICMP:host:id`.
- `--here-source-id` and `--there-source-id` select logical sender IDs.
- `--here-reply-id` and `--there-reply-id` select negotiated local reply
  destinations.
- Explicit zero requests wildcard realization; omitted values use the normal
  realized endpoint identity.
- ICMP DGRAM sockets may require collapsed identities. RAW sockets preserve
  disjoint identities when the measured platform policy supports them.
- `--there UDP:host:port --there-source-id 0` requests an ephemeral upstream
  UDP source port.

## Build

Native development build (not candidate certification):

```bash
cargo build --locked --release
```

- Release builds use an isolated Git candidate tree, locked dependencies and
  the portable target baseline; host-only `target-cpu=native` is not portable
  evidence.
- The builder atomically publishes to canonical `.artifacts/alpine`. Alternate
  evidence directories are archives, never image inputs.
- The runtime image binds the candidate and runtime Git trees plus external
  archive/executable digests. Compose runs the verified immutable image ID.
- Use the [commit and CI runbook](docs/testing.md#commit-and-ci-order)
  for local verification, exact-tree staging and post-commit platform checks.

## Test and quality commands

Initialize the pinned [BSD tooling dependency](https://github.com/ComputerCraftr/verified-tooling)
after checkout. Keep its worktree clean. Candidate capture verifies the gitlink
and the files used by the Python runner.

```bash
git submodule update --init --recursive
python3 -B -m ci.pkthere_ci bootstrap-quality-tools --log quality-bootstrap.log
python3 -B -m ci.pkthere_ci quality --log quality.log
```

CI checks conventional commit subjects, adjacent duplicates and linear history
across the proposed range. To opt in to the same local commit-msg and pre-push
hooks, run `python3 -B -m verified_tooling.git_support.commit_policy install` after all linked
worktrees have initialized the submodule. Hooks are shared across worktrees.

Follow the [testing runbook](docs/testing.md) for native, allocation, and Loom checks.

Privileged socket tests use an isolated copy of the application/test binary;
the canonical platform runner creates, fingerprints, and destroys that copy.
Do not grant privileges to Cargo's mutable build output.

Focused integration targets:

- `cargo test --test cli`
- `cargo test --test integration`
- `cargo test --test icmp_integration`
- `cargo test --test socket_reality -- --ignored`
- `cargo test --test worker_modes`
- `cargo test --test stress -- --ignored`

## Evidence and documentation

- [Testing and evidence](docs/testing.md)
- [Source-layout contract](docs/source_layout.md)
- New machine evidence belongs under ignored `.artifacts/`; older ignored
  artifact directories are historical, not current-candidate authority.
- Reusable procedures and source-enforced invariants belong in the repository;
  generated host evidence does not.
- Verify local changes, then commit; GitHub CI checks the committed source on
  the supported platforms. Missing future CI results are not staging prerequisites.
- Handwritten finding ledgers and release receipts are historical artifacts,
  not repository inputs. Actual assertions and source-driven test discovery remain.
- Git staging/attestation helpers check tree identity only. They do not certify
  a release, and nothing stages, commits or pushes automatically.

## Examples

```bash
./target/release/pkthere \
  --here UDP:0.0.0.0:5354 \
  --there UDP:1.1.1.1:53

./target/release/pkthere \
  --here ICMP:0.0.0.0:1234 \
  --there ICMP:8.8.8.8:33434 \
  --debug-log sockets

./target/release/pkthere \
  --here UDP:127.0.0.1:5354 \
  --there ICMP:8.8.8.8:0 \
  --icmp-sync-pps 1000
```
