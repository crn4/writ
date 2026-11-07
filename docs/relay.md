# writ relay

`writ-relay run [-config FILE]` (default `/etc/writ/relay.json`) forwards WireGuard packets between nodes that cannot reach each other directly. Relays are run by anchors, as a process separate from the validator with its own follower and fold of the chain (`agent/chain`), so relayed traffic shares neither CPU nor memory with consensus. It forwards only while its own freshness check passes, exactly like an agent; a stale relay answers nothing, and sessions opened before resume when it is fresh again, if no node in them left force meanwhile.

## Wire format (package `relay`)

All messages are UDP datagrams to the relay's `relay.listen` address; none starts like a WireGuard message.

| Message | Layout | Direction |
| --- | --- | --- |
| hello | `WRHI`, 60 zero bytes | node → relay |
| challenge | `WRCH`, 16-byte nonce, zero padding to 64 bytes | relay → node |
| register | `WRRG`, CBOR `[[1, node key, nonce], signature]` | node → relay |
| ack | `WROK`, the nonce, zero padding to 64 bytes | relay → node |
| data | `WRDT`, 32-byte key id, WireGuard packet | both ways |

The registration is signed by the node key over `"writ/relay-register\x00" ‖ CBOR bytes(chainID) ‖ [1, node key, nonce]`. The nonce is the first 16 bytes of HMAC-SHA256 under a secret the relay draws at start, over the epoch (`relay.epoch`, 30 s, counted on the monotonic clock from the relay's start) and the sender's address and port; a registration counts with the nonce of the current or the previous epoch, so the relay keeps no state for a hello, and a node can only register the address it receives at. No answer to a sender without a session is larger than the message it answers.

## Forwarding (package `agent/relayd`)

A registration of a node in force, from the address the challenge went to, opens a session for that node at that address for `relay.session` (3 min); a node keeps it by registering again. A new address moves the session; an address taken by another node ends that node's session. A data message is forwarded only if it comes from the address of a live session, its packet has the shape of a WireGuard message (type 1, 2 or 3 of exactly 148, 92 or 64 bytes, or type 4 of a multiple of 16 bytes from 32 to `relay.max_packet`, 1500; three zero bytes after the type), the key id names a node with a live session, and the access table has a permitted flow between the two nodes in either direction. The relay replaces the key id with the sender's and sends the message to the destination's session address. Each node may send `relay.node_packets_per_second` (4000) packets and `relay.node_bytes_per_second` (4 MiB) bytes of WireGuard packets per second, with a burst of one second's worth; moving the session to another address keeps the budget. Hellos are limited to `relay.hellos_per_second` (2000) over all senders; registrations to `relay.registrations_per_second` (500), counted only after the node and the nonce matched, so a flood of hellos or of registrations for addresses that got no challenge cannot keep honest nodes from registering. After a block whose access table has a new generation, the sessions of nodes no longer in force are dropped. One forwarded packet takes about 70 ns and no allocation.

The relay sees only WireGuard ciphertext and the pair of nodes; it cannot read or forge traffic, but it can drop it. An attacker who can send from a registered address and port (spoofed source) can spend that node's budget and have the relay send garbage to the node's peers, which WireGuard drops.

## relay.json

Unknown fields and trailing data are refused. `dir`, `genesis`, `anchors`, `light`, `freshness` and `loop` mean the same as in the agent's config (`docs/agent.md`, "agent.json"); the relay keeps its ledger, last verified head (`head`) and saved freshness round (`fresh`) under `dir`.

| Field | Default | Meaning |
| --- | --- | --- |
| `relay.listen` | `0.0.0.0:26662` | UDP address |
| `relay.epoch` | 30s | lifetime of a challenge (one to two epochs) |
| `relay.session` | 3m | lifetime of a registration |
| `relay.max_packet` | 1500 | largest WireGuard packet forwarded, 148 (a handshake initiation) to 65535 |
| `relay.node_packets_per_second`, `relay.node_bytes_per_second` | 4000, 4194304 | limits per node; the byte limit at least `relay.max_packet` |
| `relay.hellos_per_second`, `relay.registrations_per_second` | 2000, 500 | hellos and accepted-for-checking registrations per second over all senders |

## Service

`agent/packaging/linux/writ-relay.service` runs `/usr/local/bin/writ-relay run -config /etc/writ/relay.json` under a dynamic user with no capabilities (the default port is above 1024), its state in `/var/lib/writ-relay` (`StateDirectory`, so `dir` is that path), a read-only file system otherwise and a system call filter. `relay.json` and the genesis it names must be readable by any user (they hold no secret; the HMAC secret is drawn at every start and lives only in memory). On the anchor's host `anchors` can be the anchor's own entry from the agent's config, and the trusted block a recent one of the anchor (CometBFT's `/block` on its local RPC). Open `relay.listen` for UDP in the host firewall and in any provider firewall in front of it, and give agents the address as `relay` in their `anchors` entry and phones as `-relay` of `writ chain bundle`.
