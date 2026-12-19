# State layout

How the fold keeps the state and what the AppHash covers. Rules are in `architecture.md`, wire bytes in `operations.md`. Record schemas, id order and the writes of each kind below are consensus: changing them needs Regenesis.

## Principles

- Primary state is what the AppHash covers; everything else is derived and rebuilt from it after a snapshot.
- Records live in dense slices indexed by ids the fold assigns in order: `kid` for keys, `eid` for eras, `fid` for facts. Ids start at 0, are never reused, and nothing is deleted; a change rewrites the record.
- Records reference each other by these ids. Values interned in memory (paths, labels) are hashed by their bytes, never by an interned number.
- Time-dependent properties (alive, orphan, removed, quarantined, key usable) are computed from records and the block time, never written.
- One writer: the fold owns the state. Readers get immutable views published after each block.
- An operation applies whole or not at all: every write goes through the state's mutators, which record an undo journal.

## Records

Encoded in the deterministic CBOR of `operations.md`; `?` marks a field that may be `null`. A subject is the kid of its only key. Paths are their CBOR bytes.

```
Control = [chainID, Version, regenesis, Params, rootKeys [kid]+, threshold, rootCounter, anchors [Anchor]]
Version = appVersion / [appVersion, next, T]
Params  = [maxList, maxPathDepth, notAfterWindow, orphanWindow, quarantine, dailyOps, networkPrefix(6), networkName(label)]
Anchor  = [validator bytes(32), freshness kid] / [validator bytes(32), freshness kid, Endpoint, since]
          the long form exactly when the anchor has an address (Endpoint of operations.md: `[ip, port, p2pPort, nodeID]`); since is 0 for anchors of a Regenesis record and of a genesis at rules 1
          loading a state (a snapshot, a node's base) refuses a control record whose anchor set is empty, repeats a validator or a freshness key, has a freshness kid that is not a freshness key, has an address while neither appVersion nor next is 1 or above, or has two anchors with an address on one IP or with one node ID (anchors without an address are not compared); a genesis is checked the same way besides its own checks
Key     = [alg, bytes, role, owner, counter, day, dayCount, dead, label?, revokedAt?]
Era     = [refAuthor kid?, refCounter, subject kid, issuer eid?, author kid?, caps [Cap], nodeLimit, deviceLimit, factLimit, term, closedAt?]
Fact    = [kind, refAuthor kid, refCounter, refIndex, basis eid, author kid, goneAt?, body]
```

| Key role | Owner |
|---|---|
| 0 subject | itself |
| 1 node, 2 WireGuard | node fid |
| 4 root, 5 freshness | — (0) |
| 6 pool | pool fid |

Role 3 is not assigned and is rejected.

A `null` author or issuer is the root. `Cap` is the `operations.md` Cap.

| Fact kind | Body |
|---|---|
| 0 node | `[node kid, wireguard kid, owner, name, ipv4?]`, owner `[0, subject kid]` or `[1, Path]` |
| 1 tag | `[node or pool fid, Path]` |
| 2 Allow | `[source, destination, [PortRange], [Prefix]]`, a tag end is `[0, Path]` or `[1, subject kid]` |
| 3 Route | `[node fid, [Prefix]]`, or `[node fid, [Prefix], [Address]]` when the Route names DNS servers |
| 5 pool | `[pool kid, owner Path, memberLimit]`, memberLimit ≥ 1 |

Fact kind 4 is not assigned and is rejected.

`day` is block time / 86400. `label` and `revokedAt` are set on subject keys only. `dead` is set by Revoke of the subject, Retire or replacement of the key's node, Retire of the key's pool and RootKeys; a key is usable when it is not dead and, for a node or pool key, its node or pool is not removed at the block time. A pool is removed like a node: `removal = min(goneAt, death(basis) + orphan window)`; it and its tags are in force by the node rule.

## Writes of each kind

Every operation by a key also rewrites the author's `counter`, `day` and `dayCount` (Revoke: none); the root's counter is in Control. New ids are assigned in the order listed.

| Kind | New records | Rewritten records |
|---|---|---|
| grant | subject key (if new), era | — |
| extend | — | era `term` |
| revoke-era | — | era `closedAt` |
| revoke-subject | — | the subject key `revokedAt` and `dead`; every era of the subject without `closedAt` gets it |
| enroll | node key, WireGuard key, node, tags in body order | on replacement: old node `goneAt`, its tags and Routes `goneAt`, its node key `dead` |
| pool | pool key, pool, tags in body order | — |
| assert | fact | — |
| retract | — | each fact `goneAt` |
| retire | — | node or pool `goneAt`, its tags and Routes `goneAt`, its node or pool key `dead` |
| adopt | — | each era `issuer`, `author`; each fact `basis`, `author` |
| anchor-set | freshness keys in list order | Control; an added anchor with an address gets `since` = the block time |
| root-keys | root keys in list order | Control; old root keys `dead` |
| upgrade | — | Control: `[version(t), version, T]` |

Within one operation the parts apply in the order of `operations.md`; any failure rolls the journal back.

The rules version at time `t` is `next` when `T ≤ t`, else `appVersion`; the switch at T writes nothing, so a block at or after T without operations leaves the AppHash unchanged. `Version` is the plain `appVersion` while no Upgrade was ever applied since the last Regenesis, so a state without one encodes as before. An Upgrade is admitted only from the root, when no switch is pending at `t`, with `version` equal to the rules version at `t` plus one and `t < T ≤ t + 30 days`; it folds a switch that already took effect into `appVersion`. Regenesis keeps the rules version at H (its record must carry it) and clears the switch, so a Regenesis is the way to cancel an Upgrade still pending at H (`regenesis.md`).

## Derived state

| Index | Built from | Used for |
|---|---|---|
| KeyID → kid | keys | resolving authors and keys (Go map; KeyIDs are SHA-256 outputs) |
| key operations: `ops[kid][counter]` = first id, count | ref fields | resolving `EraRef`/`FactRef` without hashing |
| subject → eras | eras | Revoke of a subject |
| path trie (label ids, parent links); caps as (trie node, subtree) | paths in records | area coverage in O(depth) |
| children of an era | eras | limits, Adopt |
| facts by node or pool | facts | Retire, replacement |
| name → node per owner, IPv4 → node | nodes | uniqueness: the node with the highest fid holds it |
| subject label → subject | keys | uniqueness; a revoked subject holds its label until `revokedAt` + quarantine |
| per-era counts of own nodes (a pool counts its memberLimit), devices, facts | facts | limits |

A name or IPv4 is taken while `t < removal + quarantine` for the highest-fid node holding it, where `removal = min(goneAt, death(basis) + orphan window)`. A replacement signed by the old node may take exactly the old node's name and IPv4 at once. A former holder never comes back: death does not move later, and Adopt happens inside the orphan window while the name is still taken.

A limit check for era `x` adds `x`'s own counts and the counts of its children alive at the block time; member eras issue no eras, so this is O(children of x). Live child eras count toward the fact limit.

## Fold

`Block(txs, t)`: a transaction that does not decode is rejected; all Revokes apply in order, then the other operations; a block time before the previous block's refuses the block as a whole, and so does a block whose rules version at its time is above the one the release implements (the release stops instead of applying it; an operation checked at such a time is refused the same way). Under rules version 0 the AnchorSet limit counts against the anchor set at the block start; CheckTx counts it against the committed set, with the pool. Under rules version 1 a block holds at most one AnchorSet (one is refused while the set differs from the block start's) and the rule is checked against the current set (`architecture.md`, Anchors and root). `Apply(envelope, t)`:

1. The decoded envelope borrows the transaction bytes, which stay unchanged until the fold is done.
2. Check ChainID and `0 < t ≤ notAfter ≤ t + window`.
3. Under rules 2, refuse a transaction longer than 163 840 bytes (an envelope not decoded from bytes has no length and is refused). Resolve the author: root, or a usable key; check Counter and the daily counter (`daily_ops`, plus under rules 2 the operation's era node limit up to 10 000; `architecture.md`, Limits).
4. Check the kind's right against the state before the operation (`architecture.md`, Rights) and apply the writes above through the mutators.
5. Verify every signature against the key of its role, the keys the operation introduces included; root signatures against the root keys before the operation. A failure rolls the writes back, so the state is as if the operation had never been applied.

CheckTx, PrepareProposal and ProcessProposal run on a second state whose journal starts at the last committed block. CheckTx applies an operation at the last block time on top of the operations it accepted since (the pool). PrepareProposal and ProcessProposal roll back to the block, run the proposed block at its time, roll back again and replay the pool; a pool that does not replay is a fault. After a block the second state rolls back, applies the block and commits, and sets the pool aside. CometBFT rechecks the rest of the mempool after the block's commit, and the first recheck drops the pool set aside and what CheckTx accepted since, so the rechecks rebuild the pool in mempool order. CometBFT applies the block before it locks the mempool, so a CheckTx can come between the block and its commit: the first CheckTx after a block, before any recheck, first carries the pool set aside onto the new state, each operation at the later of its own time and the block's, dropping those that no longer apply (those of the block among them), so an author's next operation is checked after the ones still waiting. An operation carried once and not checked again by a recheck before the next block is dropped then, so an operation the mempool did not keep does not hold its author's counter. Its AppHash must equal the committed one; a mismatch stops the node.

A journal mark belongs to one generation of the journal; Commit starts the next one. Rolling back to a mark of another generation, or to one ahead of the journal, is a fault, not a no-op.

Verified signatures are cached by SHA-256 of (algorithm, key, signature, message), in a table of 2^k entries set by the node configuration. Only successful checks are cached, so the cache changes no result; both states share it, so FinalizeBlock and replays verify a signature once. A node replaying its block log (and, later, one catching up with the chain) first checks in one batch the block's Ed25519 signatures whose keys are known at the block start or introduced by the operation itself, after refusing small-order keys as a single check does; on success they enter the cache, on failure every signature is checked alone. One goroutine owns both states and the cache, so ABCI calls are serialized (the synchronized local client of CometBFT).

## Publication

After a block the fold builds the access table from the state at the block time — nodes in force, permitted flows with their ports, gateway prefixes — and publishes it through an atomic pointer. Without operations a fact can only leave force, at the death of its basis or of its node's basis, so the table records the earliest such time; a block that leaves the AppHash unchanged before that time republishes the same table with the new block time. A pool in force is in the groups of its tags on the source side of an Allow only: it is never a destination, never a source toward a personal device and never in force as a node, so it is never a peer, a name or a directory entry; a receiving node decides a member's flows as its pool's (`PoolLinked(pool, node)`, `Permitted(pool, node, protocol, port)`). A pool and its tags count toward that time only while the pool is a source of some rule. The table is immutable; readers (data plane, DNS) use only it and never touch the state.

## AppHash

Four Merkle trees (RFC 9162), one per section: control (one leaf), keys, eras, facts. Leaf = `SHA-256(0x00 ‖ section ‖ id ‖ record)`, section root = `SHA-256(0x02 ‖ section ‖ count ‖ tree root)`, AppHash = `SHA-256(0x03 ‖ "writ/apphash/v1" ‖ the four section roots in order)`. `section` is one byte (control 0, keys 1, eras 2, facts 3), `id` and `count` are 4 bytes big-endian, and the root of an empty tree is SHA-256 of the empty string. A rewritten record is re-encoded and its leaf rehashed; parents are recomputed once per block. Tests compare the incremental root after every block with a full rebuild, and snapshot + tail with the full history.

## Snapshot

A snapshot is the records of every section in id order, cut into chunks of 2^k records (k ≤ 14, chosen by the node that takes it). A chunk never spans two sections; the control record is a chunk of its own. A chunk is the CBOR array of its records — the bytes the leaves hash — and its root is the RFC 9162 root of its leaves.

```
Meta = [k, [count]×4, [chunk root]]
```

Roots are in section and chunk order. Chunks are aligned subtrees, so a section root is the RFC 9162 root over its chunk roots: the metadata alone gives the AppHash and is checked against it before any chunk is accepted. Chunks apply in order; each is parsed and checked against its root before it counts, and a rejected chunk leaves no trace, so it can be fetched again. Parsing checks the references between records — ids in range, key roles and owners, issuer depth, reference counters already used by their author — so a malformed snapshot is rejected, never trusted. After the last chunk the derived state is rebuilt from the records and the AppHash is recomputed and compared.

## Anchor storage

An anchor's saved state is a client snapshot (format 2: manifest, state chunks, control part, pages of carried operations), one file per height. After the Commit of block H it writes one when `snapshot_ops` applied operations or `snapshot_seconds` of block time follow the last attempt, and no sooner than `snapshot_min_seconds` after it; and, whatever the schedule, at its first block while it has neither written nor loaded one, and at every block whose AnchorSet changed the validators. The carried operations come from the previous snapshot and the operations the anchor applied since — a refused transaction is not one of them; after a restart CometBFT replays the blocks after the loaded snapshot and the list is rebuilt. The anchor set after H − 1 is the one before block H. The anchor checks the new snapshot as a client would — signatures, rights, the original genesis in its canonical form, ChainID, H, time(H) and the AppHash of H — with the clients' default limits, and only then writes it (temporary file, synced, renamed, directory synced) and removes all but the newest `snapshot_keep` (with `app.retain` also the old snapshot, the rung and the last checked base, `docs/anchor.md`), counting the older snapshots of the new format it found at start; a file it cannot remove is logged and tried again after the next snapshot. A failed build, check or write, or a panic in the Commit goroutine while doing them, is logged with the height and time of the last good snapshot; the block commits, nothing is removed, and the next attempt waits for the policy again. At start the anchor loads the newest snapshot that passes the same check against its own manifest, falling back to older ones and logging each skipped file with the reason, and CometBFT replays the blocks after it; with none, it starts from the genesis and CometBFT replays every block, which it refuses if the block store no longer holds them all. A chain after Regenesis has no snapshots: the operations before it are not on the anchor, so it records none, saves no state and replays from the Regenesis genesis at each start. It serves the snapshot it loaded and those it has written since, while they are kept, never an older file found at start (`POST /snapshot`, `docs/anchor.md`). The anchor prunes no blocks unless `app.retain` is set (`docs/anchor.md`, the retention window), and does not take part in CometBFT's state sync. An anchor set up with `writ-anchor init -join -trust` starts with one snapshot, the one it checked and took from another anchor, CometBFT's state at its height and no blocks below it: it serves blocks from that height on (a request below is answered 410) and keeps the trusted block in `writ/trust.json`, checked when the chain reaches it (`docs/anchor.md`).
