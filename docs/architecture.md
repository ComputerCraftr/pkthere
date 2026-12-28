# Architecture

pkthere binds a listener and forwards traffic between an admitted client and
the configured upstream endpoint. UDP payloads are forwarded as datagrams.
ICMP Echo forwarding uses a session protocol to negotiate identities and track
sequence generations and replies.

Worker pairs perform forwarding while the control plane manages session and
socket publication. `shared-flow` uses one process-wide flow. `single-flow`
gives each worker pair its own flow and ICMP session owner. Buffered packets
retain their original receive time when freshness is checked.

Synchronized ICMP establishes its reserve and performs calibration before
service begins. Assigned slots follow an absolute schedule. A missed slot is
counted once and is never replayed as a catch-up send. Timing behavior depends
on the execution environment and requires measurement.

Socket-reality checks record whether a specific operation executed or was
unavailable. See [testing procedures](testing.md) for evidence and platform
verification, and [source layout](source_layout.md) for code organization.
