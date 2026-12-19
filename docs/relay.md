# writ relay

`writ-relay run [-config FILE]` (default `/etc/writ/relay.json`) forwards WireGuard packets between nodes that cannot reach each other directly. It holds an exclusive lock on `lock` in its `dir` (created if missing) for as long as it runs; a second relay on the same `dir` stops at once with `another writ-relay holds the lock of its directory`, before it touches the ledger. Relays are run by anchors, as a process separate from the validator with its own follower and fold of the chain (`agent/chain`), so relayed traffic shares neither CPU nor memory with consensus. It forwards only while its own freshness check passes, exactly like an agent; a stale relay answers nothing, and sessions opened before resume when it is fresh again, if no node in them left force meanwhile. When the chain switches to rules this release does not implement, the relay stops relaying, logs `the network runs rules this release does not implement; install a newer writ-relay` and keeps running until it is stopped, so its unit stays active: watch its log, not the unit's state. A relay below its trusted block that meets such rules while it checks a pulse logs `install a newer writ` and, when it may stop as any node that cannot reach its trusted block (`docs/agent.md`), stops after its pause for its supervisor, fetching the blocks from its ledger up to the switch again at each start.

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

A registration of a node in force, from the address the challenge went to, opens a session for that node at that address for `relay.session` (3 min); a node keeps it by registering again. A new address moves the session; an address taken by another node ends that node's session. A data message is forwarded only if it comes from the address of a live session, its packet has the shape of a WireGuard message (type 1, 2 or 3 of exactly 148, 92 or 64 bytes, or type 4 of a multiple of 16 bytes from 32 to `relay.max_packet`, 1500; three zero bytes after the type), the key id names a node with a live session, and the access table has a permitted flow between the two nodes in either direction. The relay replaces the key id with the sender's and sends the message to the destination's session address. Each node may send `relay.node_packets_per_second` (4000) packets and `relay.node_bytes_per_second` (4 MiB) bytes of WireGuard packets per second, with a burst of one second's worth; moving the session to another address keeps the budget. Hellos are limited to `relay.hellos_per_second` (2000) over all senders, plus the per-bucket floors below; registrations to `relay.registrations_per_second` (500), counted only after the node and the nonce matched, so registrations for addresses that got no challenge cost nothing. Sources fall into buckets (`relay.source_buckets`) by a keyed hash. Registrations, which cost a signature check and come only from addresses that got a challenge, take at most `relay.source_share` of the registration rate per bucket, so a registration flood from one address or one IPv6 /48 cannot spend the rate, and they never pass the registration rate in all. Hellos have no share, since anyone can send a hello in another's name and would spend that bucket's share; instead each bucket has a floor (`relay.source_floor_per_second`) used once the global hello rate is spent, so challenges go out at most at the hello rate plus buckets × floor (6096 per second with the defaults, plus a burst of the hello rate and one per bucket after any quiet second; a challenge is no larger than its hello). Limits that remain: a hello flood of N per second, from one address or spoofed over many, spends the global hello rate; an honest source then gets a global token about rate/N of its tries and its floor when its own bucket is not flooded, about 1/(1 + N/(buckets × floor)) of its tries, so a flood spoofed in a node's own address or /48 (or from behind the same IPv4, a carrier NAT) leaves it only the global share, as before the buckets; a registration flood from more than 1/share real buckets spends the registration rate for everyone. After a block whose access table has a new generation, the sessions of nodes no longer in force are dropped. One forwarded packet takes about 70 ns and no allocation.

The relay sees only WireGuard ciphertext and the pair of nodes; it cannot read or forge traffic, but it can drop it. An attacker who can send from a registered address and port (spoofed source) can spend that node's budget and have the relay send garbage to the node's peers, which WireGuard drops.

## relay.json

Unknown fields and trailing data are refused. `dir`, `genesis`, `anchors`, `light`, `freshness` and `loop` mean the same as in the agent's config (`docs/agent.md`, "agent.json"); the relay keeps its ledger, last verified head (`head`), saved freshness round (`fresh`) and its instance lock (`lock`) under `dir`.

| Field | Default | Meaning |
| --- | --- | --- |
| `relay.listen` | `0.0.0.0:26662` | UDP address |
| `relay.epoch` | 30s | lifetime of a challenge (one to two epochs) |
| `relay.session` | 3m | lifetime of a registration |
| `relay.max_packet` | 1500 | largest WireGuard packet forwarded, 148 (a handshake initiation) to 65535 |
| `relay.node_packets_per_second`, `relay.node_bytes_per_second` | 4000, 4194304 | limits per node; the packet limit at least 1, the byte limit at least `relay.max_packet` |
| `relay.hellos_per_second`, `relay.registrations_per_second` | 2000, 500 | hellos and accepted-for-checking registrations per second over all senders (at least 1) |
| `relay.source_buckets`, `relay.source_share`, `relay.source_floor_per_second` | 4096, 0.0625, 1 | sources (an IPv4 address or an IPv6 /48) fall by a keyed hash into this many buckets (1–65536); one bucket takes at most this share of the registration rate (above 0, at most 1, at least one registration per second); a hello whose global rate is spent still gets one from its bucket's floor (buckets × floor at most 4 × the hello rate) |

## Service

`agent/packaging/linux/writ-relay.service` runs `/usr/local/bin/writ-relay run -config /etc/writ/relay.json` under a dynamic user with no capabilities (the default port is above 1024), its state in `/var/lib/writ-relay` (`StateDirectory`, so `dir` is that path), a read-only file system otherwise and a system call filter. `relay.json` and the genesis it names must be readable by any user (they hold no secret; the HMAC secret is drawn at every start and lives only in memory). On the anchor's host `anchors` lists every anchor of the network, as in an agent's config (a relay is fresh only when the anchors it asks cover more than a third of the set, so its own anchor alone is enough only with one or two anchors), and the trusted block can be a recent one of the anchor (CometBFT's `/block` on its local RPC). Open `relay.listen` for UDP in the host firewall and in any provider firewall in front of it, and give agents the address as `relay` in their `anchors` entry and phones as `-relay` of `writ chain bundle`.
