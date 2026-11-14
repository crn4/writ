# writ anchor

An anchor is a CometBFT validator running the writ application in the same process (`anchor/`, a module of its own; the core never imports CometBFT). Build it with `cd anchor && go build ./cmd/writ-anchor`.

```
writ-anchor run HOME
writ-anchor testnet -genesis FILE -dir DIR [-n 4] [-host 127.0.0.1] [-port 26656]
writ-anchor export HOME -out FILE
writ-anchor keys -dir DIR [-n 4]
writ-anchor init HOME -genesis FILE -peers ID@HOST:PORT,... -pulse-peers https://HOST:PORT,... [-p2p ADDR] [-rpc ADDR] [-service ADDR] [-reflect ADDR]
writ-anchor regenesis -record FILE -export FILE -dir DIR [-old HOME,...] [-n 4] [-host 127.0.0.1] [-port 26656]
```

`export`, `keys` and `regenesis` are the anchor side of Regenesis (`docs/regenesis.md`). `keys` prints, for each home, its anchor as `VALIDATOR:FRESHNESS` (the hex validator key and freshness key) and its p2p node ID, then all anchors on one line.

A network of anchors on separate hosts is made from public keys only, so no secret key leaves its host:

1. On each host, `writ-anchor keys -dir DIR -n 1` makes the home `DIR/anchor-0` with its validator, node and freshness keys (kept when they are already there) and prints its anchor and node ID.
2. On the owner's computer, `writ chain genesis -root NAMES -name LABEL -anchors SPECS -out FILE` (`docs/cli.md`) writes the writ genesis with every anchor, in the order given.
3. On each host, `writ-anchor init HOME -genesis FILE -peers … -pulse-peers …` checks that the genesis names this home's validator and freshness keys, writes the CometBFT genesis built from it (the same on every host: the validators in the genesis's order with power 1, the genesis's time) and `node.json` with the listen addresses given (the defaults otherwise), the other anchors' p2p addresses as `peers` and their service URLs as `pulse_peers` — one of each per other anchor, none twice, not this home's own node ID, the service URLs `https://` without a path — and prints the SHA-256 of `config/genesis.json`, which must be the same on every host. It refuses a home without keys, one that already has a genesis or a `node.json`, and one that was used: a validator signing state above zero, anything else in `data/`, or a `writ/` directory (on a host that already runs an anchor, `keys` must be given a new DIR) — and writes nothing then; the genesis is written atomically and removed again when `node.json` cannot be written. The RPC address must be a loopback address, the other anchors' node IDs in lower case and without a scheme, and the p2p address of a genesis with a single anchor (no peers) a loopback address.
4. The owner's CLI takes `config/genesis.json` of any anchor for `writ chain init`.

`testnet` takes a writ genesis (`writ chain genesis`; its anchors are replaced), creates `n` anchor homes under the absolute form of DIR with validator, node and freshness keys (generated, or kept when the files are already there; `keys` does only this step), adds the anchors to the genesis and writes the CometBFT genesis with the writ genesis as its app state. Anchor `i` listens on `port+3i` (p2p), `port+3i+1` (RPC) and `port+3i+2` (the anchor's TLS service over TCP and the reflector over UDP). `-n 1` makes a single anchor, which is trusted entirely (`docs/architecture.md`, number of anchors).

## Service and TLS

An anchor with a `freshness.key` serves, on the `service` address and over TLS 1.3 only, `POST /fresh` (below), `POST /endpoint`, `POST /endpoints` and `POST /member-endpoints` (below), `POST /blocks` and `POST /snapshot` (below), `POST /invite/open`, `/invite/put`, `/invite/get` and `/invite/close` (below), and passes to its CometBFT RPC at `rpc`, which therefore needs to listen only on localhost, only calls of the methods in `rpc_methods`, by path (`GET /status`) or as a single JSON-RPC call (`POST /` with a body of at most `max_rpc_body` bytes whose only key spelled like `method` is `method`); everything else, batches and WebSocket upgrades included, is refused; nodes, relays and the CLI reach the RPC only this way. Its certificate is self-signed for an Ed25519 key drawn in memory at start and carries a binding in an extension: the chain id, the key id of the anchor's freshness key, the SHA-256 of the certificate's SubjectPublicKeyInfo and an expiry (`tls_lifetime_hours`), signed by the freshness key over `"writ/tls" 0x00 ‖ CBOR bytes(chainID) ‖ key id ‖ key hash ‖ CBOR uint(expiry)`. A new certificate replaces it `tls_renew_hours` before it expires, without a restart; a failed renewal is logged and retried every minute. A client (package `anchortls`) accepts a certificate only if its binding is for the client's chain, signed by an anchor of the set in the client's own state, for the certificate's own key, and not expired; nothing falls back to plain HTTP. A node without the key serves nothing there.

## Freshness

An anchor with a `freshness.key` signs the pulse and answers freshness requests at `POST /fresh` on its service (`docs/freshness.md`). Right after it commits a block and every `pulse_seconds`, while its clock is synchronized (on Linux: the kernel's NTP status is not unsynchronized and its maximum error is at most `app.clock_error_seconds`; chrony needs `rtcsync`, which the usual distribution configurations set, for the kernel status to be updated), the pending-operation guard is off, the next height is not above `app.halt_height` and its validator has signed neither a precommit for the next height nor any vote in a later round of it, and it is not catching up with the chain (read under the lock its CometBFT votes are signed under, with the time taken under the same lock), it signs `{prefix, ChainID, height, hash of its last committed block, T}` with its freshness key, T the later of its clock and the last time it signed, in whole seconds; the time it gives out is kept monotone across restarts by a lease one second ahead written to `data/pulse_clock` before use. The guard is on while an operation it accepted has waited more than `app.guard_seconds` without being committed or evicted and is not past its NotAfter, or while a deadline from the state (the death of a fact in force or of its basis, the end of a pool, the renewal) is more than `app.guard_seconds` past by its clock with the head's time still below it. A request of version 2 is answered with the latest pulse, the anchor's monotone clock and its signature over the nonce, the pulse's hash and that clock; an anchor whose clock is not synchronized, or that has signed no pulse yet, answers 503. Anchors listed in `pulse_peers` (their service URLs) exchange pulse signatures: after each step, and up to five times 200 ms apart until its certificate holds signatures of more than 2/3 of the set, an anchor asks each peer with a version 3 request, which is answered with the peer's current certificate, complete or not, and keeps every signature in it that verifies under a key of the current or the previous anchor set for the same head; a version 2 request is answered with the current certificate once it is complete and with the last complete one before that, so nodes never get a certificate they cannot count. One connection per peer, no redirects. With one anchor the certificate is its own signature. A node that is not an anchor (a follower replaying the chain) may run without the key and answers none; a node whose validator key is in the anchor set refuses to start without it — the set of its newest snapshot, or of the genesis when it has none (for a chain started by Regenesis, the set of the record in the genesis), so a removed anchor that erased its key starts, and an anchor added after the newest snapshot is checked from its next snapshot on. Once caught up with the chain, the anchor logs a clock alarm, at most once per `clock_alarm_seconds`, when the time of a block with operations is more than that away from its clock (an empty block after silence carries an old time by design).

## Endpoints

The same listener serves endpoint records (package `endpoint`; soft state, never part of the log or of an access decision). All messages are deterministic CBOR:

```
record   = [[1, node key, seq, height, header hash, [address]], signature]
address  = 16-byte IPv6 (IPv4-mapped for IPv4) ‖ 2-byte port
signed   = "writ/endpoint" 0x00 ‖ bytes(ChainID) ‖ inner array
query    = [[1, node key, height, header hash, [key id]], signature]
signed   = "writ/endpoint-query" 0x00 ‖ bytes(ChainID) ‖ inner array
member   = [[1, bytes(delegation), seq, height, header hash, [key id]], signature]
signed   = "writ/member-query" 0x00 ‖ bytes(ChainID) ‖ inner array
answer   = [record]
```

A record carries at most 8 addresses, none unspecified, multicast, link-local, in 0.0.0.0/8 or 240.0.0.0/4, without a zone or a port, and none twice; key ids in a query are strictly ascending. `POST /endpoint` accepts a record if its node key belongs to a node in force, its block is in the anchor's store with that hash and is the anchor's head or was replaced at most `endpoints.max_age_seconds` ago by the anchor's clock (for a block replaced before the anchor started or while it was catching up, at most that much older in block time than its last block), its sequence number is above the stored one, at least `endpoints.publish_interval_ms` passed since the node's last accepted record, and the node key signed it; the anchor keeps the latest record per node in memory. `POST /endpoints` answers a query signed by a node in force with the same block rule, at most once per `endpoints.query_interval_ms` per node and for at most `endpoints.max_targets` key ids: it returns the stored records of the targets that are in force and have a permitted flow with the asking node in either direction (`access.Table.Linked`), leaving out records whose block has left the window. Replays and rate limits are checked before the signature, but a node's last accepted record or query is set only after a valid signature, so they do not slow forged requests, each of which costs one signature check. A malformed or oversized body (over 512 bytes, or 512 plus 34 per allowed target for a query) is answered 400, a too frequent one 429, a refused one 403, and any request before the anchor has a state 503. An agent's `endpoints.max_targets` must not exceed the anchors', or its queries are refused. The anchor knows the in-force node keys from a directory it rebuilds after a block whose access table has a new generation.

`POST /member-endpoints` answers a pool member, which is in no state: the query carries its delegation (`docs/operations.md`) and is signed by the delegation's member key. Before the body is read, a source (an IPv4 address or an IPv6 /48, by a keyed hash into one of `endpoints.member_buckets` buckets) needs a token of its bucket (`endpoints.member_source_rate` per second, bursts of `endpoints.member_source_burst`), or the request is answered 429. Then, in this order: the body is at most a delegation, the fixed fields and 34 bytes per allowed target; the delegation's chain id is the anchor's; its pool key is the key of a pool in force (a directory of pools built with the node directory and kept apart from it, so a pool key never publishes or asks as a node); the anchor's clock is before NotAfter and NotAfter is at most 24 h after it; the named block is in the window as for a node; its sequence number is above the last one the anchor accepted from that member key (checked here and again after the signatures, before the pool's budget, so a replayed query spends nothing); the pool has a token left (`endpoints.member_pool_rate` per second, bursts of `endpoints.member_pool_burst`, checked here and taken only after both signatures, so forged queries spend nothing of a pool's budget); the pool's signature over the delegation and the member's over the query verify. The anchor then remembers the sequence number and the delegation's NotAfter per member key, for at most `endpoints.member_replay` member keys: when the table is full, entries past their NotAfter are dropped, and if none is, the one with the earliest NotAfter (whose member may then replay its own earlier queries, learning nothing new). The answer is the stored records, still in the window, of the targets that are nodes in force, not personal devices, to which a rule gives the pool a flow (`access.Table.PoolLinked`); nothing is said about any other node. At most `endpoints.max_targets` targets, so the answer is at most that many records. The member checks each record with the node key from its own state. The link is judged by the anchor's current access table, like a node's `Linked`: when a pool's rules end by time without a new block, the table and the pool directory are rebuilt only with the next block, so until then the anchor may still answer with records of the nodes the pool reached (the same window as for nodes). Each source bucket can make the anchor check at most its rate of signatures per second (two per query), so a flood from many sources costs at most `endpoints.member_buckets` × `endpoints.member_source_rate` × 2 signature checks per second (16 384 by default, a few cores' worth); a smaller bucket count or rate bounds it lower at the cost of members behind shared addresses. A wrong chain, an unknown or retired pool, an expired or too long delegation, a stale block, a sequence number that does not rise or a bad signature is answered 403.

`POST /blocks` serves the blocks that carry transactions, so a client skips the empty ones. The query is the CBOR array `[from, to, with_to]` (heights and a bool, at most 32 bytes); the answer is `[last, [[header, commit, [tx…]]…]]`: every block with at least one transaction in (`from`, `last`], at most `blocks.max_blocks` of them and at most `blocks.max_bytes` (always at least one), ascending; `last` is `to` when nothing in the range was left out. With `with_to` true, block `to` is served too even if it has no transactions, whenever the page reaches it (it counts against both limits; when it does not fit, `last` stays below `to`): a client that has a trusted height and hash, or a head from a freshness answer, gets that block's header and commit from the same page. The header and commit are not CometBFT protobuf but the fields CometBFT hashes and signs, in the strict CBOR of `codec` (package `block`): header = `[version.block, version.app, chain_id, height, seconds, nanos, last_block_id, last_commit_hash, data_hash, validators_hash, next_validators_hash, consensus_hash, app_hash, last_results_hash, evidence_hash, proposer_address]` with block id = `[hash, part_set_total, part_set_hash]`; commit = `[height, round, block_id, [signature…]]` with signature = `[1]` for an absent vote or `[flag, validator_address, seconds, nanos, signature]` for flag 2 (commit) or 3 (nil); the commit is the one from the next block, or the anchor's own seen commit for its last block. A time is two unsigned integers: seconds since 0001-01-01T00:00:00Z and nanoseconds below 10⁹, so it covers the whole range of a protobuf Timestamp (years 1 to 9999), the only range CometBFT decodes; a block that cannot be converted is not served (the anchor answers 500). The client recomputes the header hash, the validator set hash and the vote sign bytes from these fields (`docs/agent.md`), so a field changed in transit fails the signatures. The anchor finds them through an index of heights with transactions, built from its block store at start and extended on each query; a block whose transactions were all refused is served too (it changes no state). An empty or reversed range is answered 400, a `to` above the anchor's last block 404, a `from` below the height before its oldest block 410. The client checks every block itself (`docs/agent.md`); `last` is only a hint.

`POST /snapshot` serves the anchor's client snapshots (`docs/state.md`, "Anchor storage") in pieces. The query is the CBOR array `[below, height, offset]` (at most 32 bytes); with `height` 0 the anchor picks its newest served snapshot of a height below `below`, otherwise the snapshot of that height. The answer is `[height, size, piece]`: the snapshot's height, the size of its file and at most `blocks.max_bytes` of its bytes from `offset`, read from the file without parsing; a client fetches the first piece with `height` 0 and the rest by the height it got. The anchor serves only the snapshots it checked in this run: the one it loaded at start (CometBFT then replays the blocks after it against its own block store) and those it has written since, while they are kept; an older file found at start is never served. No snapshot below `below` is answered 404 (so is the path on an anchor that does not serve snapshots), a height not served, or removed between two pieces, 410, and an `offset` at or past the size 400. The bytes of a snapshot at a height are the same in every run, so a client may join pieces fetched across a restart of the anchor; it checks the whole file itself.

`POST /blocks` and `POST /snapshot` share a limit: at most `blocks.max_requests` (16) of them are answered at once, and at most `blocks.max_requests_per_source` (4) from one source (an IPv4 address or an IPv6 /64); a request over either limit is answered 429 before its body is read, so downloads cannot take every connection from `/fresh`.

The `/invite/*` routes are the mailbox for inviting a device (`docs/invite.md`). The anchor keeps the boxes in memory only, and sees mailbox IDs, sealed messages and their sizes, never their contents.

- **`POST /invite/open`.** Takes `[[1, mailbox, key, height, header hash, expiry], signature]`, signed by `key` over `"writ/invite-open" 0x00 ‖ CBOR bytes(chainID) ‖ the inner array`.
  - The key must be a subject or root key in the anchor's state and not revoked. The anchor keeps that set in its directory, rebuilt after every block.
  - The block must be recent, as for an endpoint record.
  - The expiry must be in the future and at most 6 minutes after the anchor's clock.
  - A key holds at most one box, so a new open by the same key drops its earlier box. A mailbox ID held by another key is refused (409), and so is a new box beyond `mailbox.max_boxes` (429).
  - The answer is a random 32-byte token. Only the inviter can then write the host side, read the device's side or close the box.
- **`POST /invite/put`.** Takes `[mailbox, side, slot, token, payload]`, where side is 0 for the device and 1 for the inviter.
  - Each side has two slots, and slot 1 needs slot 0. The inviter refuses or cancels before an offer by closing the box, and the device then gets 410.
  - The payload is at most 64 KiB.
  - Writing the same payload again is accepted.
  - A different payload over a filled device slot closes the box: two devices answered one invitation. A different payload over a filled inviter slot is refused (409).
- **`POST /invite/get`.** Takes `[mailbox, side, slot, token]`. The token is needed only to read the device's side.
  - The anchor answers 200 with the payload as soon as there is one, or 204 after `mailbox.wait_ms`.
  - At most `mailbox.max_waits` reads wait at once across all boxes, and a read over that is answered 429 at once.
  - One read waits per box and reader: a new one ends the old one with 204, and is let in even when the wait table is full. A wait belongs to the box it started on, so a box dropped or opened again ends its waits (410).
  - The boxes hold at most `mailbox.max_boxes` × 4 × 64 KiB: 16 MiB by default.
- **`POST /invite/close`.** Takes the same array and needs the token.
- **Errors.** An unknown, expired or closed box is answered 410, a malformed body 400, a wrong token or a refused open 403, and an open before the anchor has a state 503.

## Reflector

The anchor answers UDP probes on `reflect` with the address and port they came from, so a node behind NAT learns its public mapping from its WireGuard port (package `probe`). A probe is 64 bytes: `WPRQ`, a 16-byte random nonce and zero padding. The answer is 64 bytes too, never larger than the probe: `WPRS`, the nonce, the source address as 16 bytes (IPv4 mapped) and the port, big-endian, and zero padding. Neither starts like a WireGuard message. Anything else is ignored, and answers above `reflect_rate` per second in total are dropped, so a flood from one source silences the reflector for everyone until it stops. The answer is not signed: a forged one only puts a wrong address in the node's record or hides its address (`docs/agent.md`, "Endpoints"), and an endpoint never enters an access decision.

## Home

| Path | Content |
| --- | --- |
| `node.json` | node configuration, below |
| `config/genesis.json` | CometBFT genesis; `app_state` is the writ genesis |
| `config/priv_validator_key.json`, `data/priv_validator_state.json` | validator key and signing state (CometBFT) |
| `config/node_key.json` | p2p key |
| `freshness.key` | freshness response key, `[alg, secret]`, readable only by the owner |
| `data/` | CometBFT block store and state |
| `writ/` | snapshots, see `docs/state.md`, "Anchor storage" |

## node.json

Unknown fields and trailing data are refused.

| Field | Default | Meaning |
| --- | --- | --- |
| `moniker` | home directory name | node name |
| `p2p`, `rpc`, `service` | `tcp://0.0.0.0:26656`, `tcp://127.0.0.1:26657`, `tcp://0.0.0.0:26660` | listen addresses: peer-to-peer, CometBFT RPC, the TLS service |
| `clock_alarm_seconds` | 30 | log an alarm when the time of a block with operations and the anchor's clock differ by more; above `app.wake_bound_seconds` |
| `log_level` | `info` | the least severe log lines written: `debug`, `info` (about 9 lines a block), `error` or `none` |
| `service_timeout_ms` | 30000 | read and write timeout of a request to the service |
| `service_header_timeout_ms` | 5000 | how long a connection may take for its TLS handshake and a request's headers, and stay idle between requests (at most `service_timeout_ms`) |
| `service_max_conns`, `service_max_conns_per_source` | 1024, 16 | open connections to the service in total and from one IP address (an IPv4-mapped IPv6 address counts as its IPv4 address, an IPv6 address counts as its /64: a hard cap shared by a whole /48 would lock out the customers of one provider, unlike the hashed rate buckets of `/member-endpoints`), the TLS handshake included; a connection over either limit is closed at once; per source at least 1 and at most the total, and the total above `mailbox.max_waits`. Clients behind one NAT address share the per-source limit, and each keeps a few idle connections open for up to `service_header_timeout_ms` |
| `tls_lifetime_hours`, `tls_renew_hours` | 720, 168 | lifetime of the service certificate, at most a year; how long before its expiry it is replaced (less than the lifetime) |
| `rpc_methods` | `status`, `block`, `broadcast_tx_commit`, `broadcast_tx_sync` | CometBFT RPC methods the service passes on |
| `max_rpc_body` | 1 MiB | largest JSON-RPC call the service passes on |
| `reflect` | `udp://0.0.0.0:26660` | UDP address of the reflector; empty turns it off |
| `reflect_rate` | 2000 | reflector answers per second, over all sources |
| `endpoints.max_age_seconds` | 600 | how long ago, by the anchor's clock, a block named by a record or query may have been replaced as the head |
| `endpoints.publish_interval_ms`, `endpoints.query_interval_ms` | 10000, 1000 | least time between a node's accepted records and between its queries |
| `endpoints.max_targets` | 256 | key ids in one query |
| `endpoints.member_source_rate`, `endpoints.member_source_burst`, `endpoints.member_buckets` | 2, 8, 4096 | pool member queries per second and in a burst from one source bucket, buckets (1–2^20) |
| `endpoints.member_pool_rate`, `endpoints.member_pool_burst` | 20, 40 | answered pool member queries per second and in a burst per pool |
| `endpoints.member_replay` | 65536 | member keys whose last sequence number is remembered (1–2^22) |
| `blocks.max_blocks`, `blocks.max_bytes` | 512, 4 MiB | blocks and bytes in one `POST /blocks` answer, and the bytes of one `POST /snapshot` piece; agents read at most their `light.max_answer` (64 MiB), so a larger page is refused by every agent |
| `blocks.max_requests`, `blocks.max_requests_per_source` | 16, 4 | `POST /blocks` and `POST /snapshot` requests answered at once, in total (1–4096, below `service_max_conns`) and from one source (at most the total) |
| `mailbox.max_boxes`, `mailbox.max_waits`, `mailbox.wait_ms` | 64, 16, 20000 | open invitation boxes (1–4096); reads waiting at once, below `service_max_conns` so waits never take every connection; longest wait of one read, below `service_timeout_ms` |
| `peers` | — | persistent peers, `ID@host:port`, the node ID in lower case and without a scheme |
| `local_peers` | false | allow several peers on one IP address and inbound p2p connections from any node (local test networks) |
| `redial_seconds` | 30 | how often the anchor dials each of its `peers` it is not connected to (1 to 3600); CometBFT's own reconnection of a persistent peer gives up after about a day, and it is started only by the side that dialed. CometBFT's peer exchange is always off: an anchor dials only its `peers`, tells no one about other addresses and, unless `local_peers` is set, accepts inbound p2p connections only from the node IDs in `peers` (CometBFT caps open inbound p2p connections, handshakes included, at the number of peers, so the firewall must open the p2p port to the other anchors only) |
| `pulse_peers` | — | service URLs of the other anchors to exchange pulse signatures with (`writ-anchor testnet` and `writ-anchor init` fill them) |
| `pulse_seconds` | 5 | pulse period (1–3600); `pulse_seconds` + 2 × `app.clock_error_seconds` must stay below the nodes' LAG (20 s), or honest answers do not count |
| `commit_timeout_ms` | 1000 | CometBFT commit timeout; below 1000 an operation can wait for the next second, since a block carries operations only when its second is later than the previous block's |
| `sig_cache_log` | 16 | signature cache of 2^k entries (k ≤ 24) |
| `app.dir` | `HOME/writ` | snapshot directory (absolute) |
| `app.snapshot_ops` | 5000 | a snapshot is written after the Commit of a block once this many applied operations follow the last attempt… |
| `app.snapshot_seconds` | 86400 | …or once this much block time has passed since it |
| `app.snapshot_min_seconds` | 600 | but never sooner than this much block time after the last attempt (at most `snapshot_seconds`) |
| `app.snapshot_keep` | 2 | snapshots kept (2–64) |
| `app.verify_threads` | 4 | threads of the check of each new snapshot (1–64) |
| `app.block_time_tolerance_seconds` | 60 | refuse a proposal whose time is more than this ahead of the anchor's clock |
| `app.wake_bound_seconds` | 15 | 1000 × this must exceed `commit_timeout_ms` + 2000 × `app.clock_error_seconds`; put operations only into a block whose time is at most this behind the anchor's clock, and refuse a proposal with operations that is further behind; after silence the first block is empty (a wake block) and the operations go into the next |
| `app.clock_error_seconds` | 5 | δ_A (1–3600): CheckTx accepts an operation valid at the anchor's clock or at the clock 2 δ_A earlier or later, never before the head's time |
| `app.guard_seconds` | 30 | the pending-operation guard's X (1–86400); only an anchor that signs the pulse keeps the guard's table |
| `app.renewal_seconds` | 1296000 | a block is made when this much time has passed since the head's (15 days, P/2 of the nodes' default P) |
| `app.halt_height` | 0 | refuse every proposal above this height, propose none and stop rather than apply a block above it (0: none); an anchor of the old set keeps serving the old chain up to H after Regenesis with `halt_height` H |

The chain makes no empty blocks when idle. After every commit the anchor sets CometBFT's empty-block interval to the time left until the next deadline — the earliest death of a fact in force or of its basis or end of a pool by the state, or the renewal — or to 1 ms while a validator update has not taken effect (two blocks after it, also after a start from a snapshot) or the height is below `app.halt_height`, so a block comes at the deadline and none in between; CometBFT adds a proof block after a block that changed the state.

The transaction index is off; the anchor needs none.

The anchor keeps every block: in v1 the CLI and a client that falls back replay from the genesis, and nothing is pruned. Kept blocks grow with the operations, deadlines and renewals, about 2.8 KB each in the block and state stores of a single anchor (measured before LevelDB compaction); an idle chain makes about 48 blocks a year for its renewals (each a pair: the first after silence carries the old time). The snapshots in `app.dir` are the anchor's saved state (`docs/state.md`, "Anchor storage"); there is no state sync: an agent, a relay, a pool member job or a phone joins from a snapshot below its trusted block and the blocks after it, the CLI by replaying the blocks.
