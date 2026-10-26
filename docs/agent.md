# Agent

The agent (`agent/`, its own Go module, like `anchor/`) follows the chain with the light client, keeps the node fresh and, from stage 4.4 on, owns the tunnel. This file describes what is built; the rules are in `docs/architecture.md` (Freshness, Data plane) and the model of the data plane is `model/dataplane.qnt`.

## Following the chain (`agent/follow`)

The light client (CometBFT `light`, trust level 2/3, trusting period P, a goleveldb store in the agent's directory) verifies only the head of the chain, forward from its trusted header, with the other anchors as witnesses. Its backward verification is never used: below the head, the follower walks the hash chain itself, accepting the header at height k only if its hash is the `LastBlockID` of the header at k + 1, and keeps the verified hashes by height. Blocks are then applied upward: a block is accepted only if it passes CometBFT's basic validation, the hash of its transactions computed by the follower equals its DataHash, and its hash equals the verified one; its AppHash must equal the state after the previous block (so the genesis or base, and every applied block, is confirmed by the next header). A mismatch stops the follower (`follow.Fatal`); a source that gives a wrong header or block is skipped and the next anchor is asked.

The light client's primary rotates over the anchors, and after any error it is rebuilt from its store with the next primary and all witnesses. Every RPC answer is read through a bound (`MaxAnswer`) and a per-request deadline carried in the request's context (not `http.Client.Timeout`, whose error makes CometBFT's light provider retry with sleeps that ignore the context, holding the caller for about 30 s on one silent anchor). The light client never wipes its store on a conflict.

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

## Tunnel (`agent/tunnel`)

The tunnel is a wireguard-go device over a TUN device wrapped by the filter: packets read from the node's stack pass `Outbound`, packets delivered by WireGuard pass `Received`. wireguard-go accepts a decrypted packet only if its source address is in the AllowedIPs of the peer whose key delivered it, and a peer's AllowedIPs are only its own addresses, so the filter takes the peer from the source address. A WireGuard key is taken in the state forever and a node's addresses never change, so a peer is identified by its node.

`Apply` installs a data plane: it first removes the peers that are gone or whose record changed (wireguard-go waits for a removed peer's received packets to drain), then installs the new view in the filter, then adds the new peers with their AllowedIPs and known endpoints. An invalid endpoint is ignored, so a forged one denies only that peer; any error, and peers not sorted by node, leave the tunnel stale. `Stale` drops the view and every peer. `Apply`, `Stale` and `Close` are serialized. The device lives in the agent's process, so a dead agent leaves no tunnel. The end-to-end tests run on the wireguard-go netstack, so gVisor is a dependency of the tests only.

## Daemon (`agent/daemon`)

The daemon runs one loop every `tick`: it steps the follower until the log is applied up to the light client's head, checking freshness before every step and giving each step at most `step` (the header walk resumes on the next one), so a long catch-up keeps the loop responsive (an error that `follow.Fatal` accepts stops the daemon); it runs a freshness round when one is due, and then decides the data plane. A stale node has a stale tunnel. A fresh node takes the access table the fold built for the last applied block (`Chain.Table`, at that block's time, so its decisions are the log's); when the table's generation changes — the builder rebuilt it because the state changed or a deadline passed, not on every block — it builds the data plane for its own node, found by its node key, and installs it. A node that is not enrolled or not in force has a stale tunnel. A failed build or install, a fatal follower error, unreadable anchor keys or a cancelled run tear the tunnel down and stop the daemon. Flows idle past their limits are swept every `sweep`. A watchdog goroutine checks freshness every `tick` on its own and tears the tunnel down, so a loop blocked on the network cannot keep a stale tunnel up; a node turns stale at most one `tick` after its freshness ends. The watchdog is the guarantee: one wait inside the CometBFT light client ignores the context (its divergence detector sleeps 2 × `clock_drift` + `block_lag` when a witness is a block behind), so `block_lag` is set to about one block interval. Peers' endpoints are static for now (stage 4.5 serves them from the anchors).

## Freshness (`agent/gate`)

A round sends a random nonce to the freshness endpoint of every anchor, reads the continuous clock at the send, collects the answers (`fresh.Collect`) for the anchor set of the node's own state, and passes only if more than 2/3 answered with headers the light client verified and the log is applied up to the highest of them; `fresh.Node` then applies the rule. The saved round is written atomically whenever it changes and rewritten on the next round if a write failed; a damaged file is treated as no saved round. Rounds are serialized. The light client's `now` is the policy in `docs/freshness.md`. The light client verifies freshness heads only at or above its first trusted height.

## Clock (`agent/clock`)

| Platform | Continuous clock | Boot id |
| --- | --- | --- |
| Linux | `CLOCK_BOOTTIME` | `/proc/sys/kernel/random/boot_id` |
| macOS | `CLOCK_MONOTONIC` (counts sleep on Darwin) | `kern.bootsessionuuid` |
| other | refused | refused |

## Tests

`cd agent && go test -short ./...` runs the unit tests (the daemon's branches against fakes) and the tunnel tests on netstack (three nodes: permitted and refused flows in both directions over IPv6 and IPv4, a flow cut when its peer is removed, a stale node without peers, a failed `Apply` leaving the node stale, a forged endpoint, and a dishonest peer whose packets carry another peer's address or open flows it has no right to; the recheck of flows on a new view is tested in `filter`); without `-short` the test in `agent/daemon` runs four anchors and three agents on netstack: a permitted flow passes and others are refused, a stopped daemon leaves its tunnel stale even before the device is closed, a restarted agent returns, a retracted Allow cuts an open flow within seconds, and with half of the anchors killed the tunnels are torn down within TTL + TTL/2; without `-short` the tests in `agent/follow` build `writ-anchor` and run four anchors (`anchor/anchortest`): a lying anchor's blocks are refused, the agent joins from genesis while trusting only the current head, and it is fresh with a quorum and stale within TTL without one.
