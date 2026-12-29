# Architecture

## Forwarding a datagram

1. The listener admits a client and establishes a flow to the configured upstream.
2. A worker forwards accepted payloads to the other endpoint. Replies use the
   listener socket so the source port stays consistent for the client.
3. The configured idle policy releases the flow or stops the process.

With `shared-flow`, worker pairs serve one locked flow. With `single-flow`,
each pair owns its flow. A single worker pair provides no distribution benefit.

## ICMP sessions

ICMP Echo forwarding uses a session protocol to negotiate reply identities.
A session has a finite sequence space. The sender negotiates reserve sessions
so it can switch to a ready session when the active sequence space runs out.
Receive replay history belongs to the session. A sequence number already
seen in that session remains a duplicate across promotion.

## Platform evidence

The available socket operations depend on the OS and the privileges of the
running process. Creating a socket, receiving a reply and forwarding through
a particular topology are distinct checks. See [testing](testing.md) for
verification and [usage](usage.md) for operational settings.
