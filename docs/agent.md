# Agent

The agent (`agent/`, its own Go module, like `anchor/`) follows the chain with the light client, keeps the node fresh and, from stage 4.4 on, owns the tunnel. This file describes what is built; the rules are in `docs/architecture.md` (Freshness, Data plane) and the model of the data plane is `model/dataplane.qnt`.

## Following the chain (`agent/follow`)

The light client (CometBFT `light`, trust level 2/3, trusting period P, a goleveldb store in the agent's directory) verifies only the head of the chain, forward from its trusted header, with the other anchors as witnesses. Its backward verification is never used: below the head, the follower walks the hash chain itself, accepting the header at height k only if its hash is the `LastBlockID` of the header at k + 1, and keeps the verified hashes by height. Blocks are then applied upward: a block is accepted only if it passes CometBFT's basic validation, the hash of its transactions computed by the follower equals its DataHash, and its hash equals the verified one; its AppHash must equal the state after the previous block (so the genesis or base, and every applied block, is confirmed by the next header). A mismatch stops the follower (`follow.Fatal`); a source that gives a wrong header or block is skipped and the next anchor is asked.

The light client's primary rotates over the anchors, and after any error it is rebuilt from its store with the next primary and all witnesses. Every RPC answer is read through a bound (`MaxAnswer`) and a per-request timeout. The light client never wipes its store on a conflict.

## Data plane (`dataplane`)

`dataplane.Build(state, access table, node)` is a pure function of the applied state: it refuses a node that is not in force, and otherwise gives the node's addresses and its peers — the nodes in force with a permitted flow to or from it, each with its WireGuard key and its own addresses (IPv6 from the network prefix, IPv4 if enrolled with one) — and a lookup from an address to the peer that owns it, a sorted slice. A node's IPv6 address is the network prefix (`network_prefix`, a ULA /48) followed by the first 80 bits of SHA-256("writ/address" 0x00 ‖ node key). A peer's AllowedIPs are only its own addresses; gateway routes are stage 5.

## Filter (`filter`)

The filter sits between WireGuard and the node's network stack and decides each packet against a view: the access table, the peers' addresses, the node and its own addresses. Without a view (a stale node) every packet is dropped and no flow is kept. A flow is keyed by the remote address, the protocol and both ports (for ICMP echo, its identifier) and remembers the remote node and its direction.

- An inbound packet must be addressed to the node and come from an address of the peer whose WireGuard key delivered it. It passes on an open flow of that peer; otherwise it opens an inbound flow if the access table permits the remote node to reach the node on the destination port.
- An outbound packet must come from the node's own address to an address of a peer. It passes on an open flow; otherwise it opens an outbound flow only if the access table permits the node to reach that peer on the destination port, so a peer can answer only into flows the node had a right to start.
- An echo reply never opens a flow; on an echo flow only requests travel in the direction that opened it and only replies in the other. IPv4 fragments, IPv6 extension headers, IPv6 packets with IPv4-mapped addresses, ICMP other than echo and other protocols are dropped.
- A new view is installed while every shard is locked, after every open flow, inbound and outbound, is rechecked in its original direction against it; a packet sees either the old view and its flows or the new view and the rechecked ones.
- Flows idle longer than `idle_tcp`, `idle_udp` or `idle_icmp` are swept; a full table refuses new flows, and so does a peer that already has `per_peer` flows, so one peer cannot take the table from the others.

The flow table is a fixed open-addressing array in 16 locked shards, hashed with a random seed chosen at start; the packet path does not allocate.

## Freshness (`agent/gate`)

A round sends a random nonce to the freshness endpoint of every anchor, reads the continuous clock at the send, collects the answers (`fresh.Collect`) for the anchor set of the node's own state, and passes only if more than 2/3 answered with headers the light client verified and the log is applied up to the highest of them; `fresh.Node` then applies the rule. The saved round is written atomically whenever it changes and rewritten on the next round if a write failed; a damaged file is treated as no saved round. Rounds are serialized. The light client's `now` is the policy in `docs/freshness.md`. The light client verifies freshness heads only at or above its first trusted height.

## Clock (`agent/clock`)

| Platform | Continuous clock | Boot id |
| --- | --- | --- |
| Linux | `CLOCK_BOOTTIME` | `/proc/sys/kernel/random/boot_id` |
| macOS | `CLOCK_MONOTONIC` (counts sleep on Darwin) | `kern.bootsessionuuid` |
| other | refused | refused |

## Tests

`cd agent && go test -short ./...` runs the unit tests; without `-short` the tests in `agent/follow` build `writ-anchor` and run four anchors (`anchor/anchortest`): a lying anchor's blocks are refused, the agent joins from genesis while trusting only the current head, and it is fresh with a quorum and stale within TTL without one.
