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

Encoded in the deterministic CBOR of `operations.md`; `?` marks a field that may be `null`. A subject is the kid of its first key. Paths are their CBOR bytes.

```
Control = [chainID, appVersion, regenesis, Params, rootKeys [kid]+, threshold, rootCounter, anchors [Anchor]]
Params  = [maxList, maxPathDepth, notAfterWindow, orphanWindow, quarantine, dailyOps, inviteMaxExpiry, nodeLifetimeMax, maxGuards, networkPrefix(6), networkName(label)]
Anchor  = [validator bytes(32), freshness kid]
Key     = [alg, bytes, role, owner, counter, day, dayCount, dead, label?, revokedAt?]
Era     = [refAuthor kid?, refCounter, subject kid, issuer eid?, author kid?, caps [Cap], nodeLimit, deviceLimit, factLimit, term, closedAt?, guards [kid]]
Fact    = [kind, refAuthor kid, refCounter, refIndex, basis eid, author kid, goneAt?, viaInvite, body]
```

| Key role | Owner |
|---|---|
| 0 subject | subject kid (itself for the first key) |
| 1 node, 2 WireGuard | node fid |
| 3 invite | invite fid |
| 4 root, 5 freshness | — (0) |
| 6 pool | pool fid |

A `null` author or issuer is the root. `Cap` is the `operations.md` Cap.

| Fact kind | Body |
|---|---|
| 0 node | `[node kid, wireguard kid, owner, name, ipv4?, lifetimeEnd?]`, owner `[0, subject kid]` or `[1, Path]` |
| 1 tag | `[node or pool fid, Path]` |
| 2 Allow | `[source, destination, [PortRange], [Prefix]]`, a tag end is `[0, Path]` or `[1, subject kid]` |
| 3 Route | `[node fid, [Prefix]]` |
| 4 invite | `[invite kid, tags [Path], owner Path, remaining, expiry, nodeLifetime?]` |
| 5 pool | `[pool kid, owner Path, memberLimit]`, memberLimit ≥ 1; never `viaInvite` |

`day` is block time / 86400. The daily counter of a subject's keys lives on its first key; `label` and `revokedAt` are set on a subject's first key only. `dead` is set by Rotate, Revoke of the subject, Retire or replacement of the key's node, Retire of the key's pool and RootKeys; a key is usable when it is not dead and, for a node or pool key, its node or pool is not removed at the block time. A pool is removed like a node without a lifetime: `removal = min(goneAt, death(basis) + orphan window)`; it and its tags are in force by the node rule.

## Writes of each kind

Every operation by a key also rewrites the author's `counter` and the `day`, `dayCount` of its counter holder (Revoke: none); the root's counter is in Control. New ids are assigned in the order listed.

| Kind | New records | Rewritten records |
|---|---|---|
| grant | subject key (if new), era | — |
| extend | — | era `term` |
| revoke-era | — | era `closedAt` |
| revoke-subject | — | first key `revokedAt`; the current key `dead` (earlier keys already are, by Rotate); every era of the subject without `closedAt` gets it |
| rotate | new key | old key `dead` |
| enroll | node key, WireGuard key, node, tags in body order | invite `remaining`; on replacement: old node `goneAt`, its tags and Routes `goneAt`, its node key `dead` |
| invite | invite key, invite | — |
| pool | pool key, pool, tags in body order | — |
| assert | fact | — |
| retract | — | each fact `goneAt` |
| retire | — | node or pool `goneAt`, its tags and Routes `goneAt`, its node or pool key `dead` |
| adopt | — | each era `issuer`, `author`; every invite whose basis chain contains the era `goneAt`; each fact `basis`, `author`, `viaInvite` = false |
| anchor-set | freshness keys in list order | Control |
| root-keys | root keys in list order | Control; old root keys `dead` |

Within one operation the parts apply in the order of `operations.md`; any failure rolls the journal back.

## Derived state

| Index | Built from | Used for |
|---|---|---|
| KeyID → kid | keys | resolving authors and keys (Go map; KeyIDs are SHA-256 outputs) |
| key operations: `ops[kid][counter]` = first id, count | ref fields | resolving `EraRef`/`FactRef` without hashing |
| subject → current kid, subject → eras | keys, eras | Rotate, Grant to an existing subject, guards, Revoke of a subject |
| path trie (label ids, parent links); caps as (trie node, subtree) | paths in records | area coverage in O(depth) |
| children of an era | eras | limits, Adopt |
| facts by node or pool, invites by basis era | facts | Retire, replacement, Adopt of an era |
| name → node per owner, IPv4 → node | nodes | uniqueness: the node with the highest fid holds it |
| subject label → subject | keys | uniqueness; a revoked subject holds its label until `revokedAt` + quarantine |
| per-era counts of own nodes (a pool counts its memberLimit), devices, facts | facts | limits |
| lifetime list sorted by (end, fid) | nodes with a lifetime | `Advance(t)` before every operation drops CI nodes with `end ≤ t` and their facts from the counts, so the counts depend only on the records and `t` |

A name or IPv4 is taken while `t < removal + quarantine` for the highest-fid node holding it, where `removal = min(goneAt, lifetimeEnd, death(basis) + orphan window)`. A replacement signed by the old node may take exactly the old node's name and IPv4 at once. A former holder never comes back: death does not move later, and Adopt happens inside the orphan window while the name is still taken.

A limit check for era `x` adds `x`'s own counts and the counts of its children alive at the block time; member eras issue no eras, so this is O(children of x). Live child eras count toward the fact limit.

## Fold

`Block(txs, t)`: a transaction that does not decode is rejected; all Revokes apply in order, then the other operations; a block time before the previous block's refuses the block as a whole. The AnchorSet limit counts against the anchor set at the block start; CheckTx counts it against the committed set, with the pool. `Apply(envelope, t)`:

1. The decoded envelope borrows the transaction bytes, which stay unchanged until the fold is done.
2. Check ChainID and `0 < t ≤ notAfter ≤ t + window`; `Advance(t)`.
3. Resolve the author: root, or a usable key; check Counter and the daily counter.
4. Check the kind's right against the state before the operation (`architecture.md`, Rights) and apply the writes above through the mutators.
5. Verify every signature against the key of its role, the keys the operation introduces included; root signatures against the root keys before the operation. A failure rolls the writes back, so the state is as if the operation had never been applied.

CheckTx, PrepareProposal and ProcessProposal run on a second state whose journal starts at the last committed block. CheckTx applies an operation at the last block time on top of the operations it accepted since (the pool). PrepareProposal and ProcessProposal roll back to the block, run the proposed block at its time, roll back again and replay the pool; a pool that does not replay is a fault. After a block the second state rolls back, applies the block, commits and drops the pool; CometBFT rechecks the rest of the mempool, and the first recheck after a block also drops what CheckTx accepted between the block and its commit, so the rechecks rebuild the pool in mempool order. Its AppHash must equal the committed one; a mismatch stops the node.

A journal mark belongs to one generation of the journal; Commit starts the next one. Rolling back to a mark of another generation, or to one ahead of the journal, is a fault, not a no-op.

Verified signatures are cached by SHA-256 of (algorithm, key, signature, message), in a table of 2^k entries set by the node configuration. Only successful checks are cached, so the cache changes no result; both states share it, so FinalizeBlock and replays verify a signature once. A node replaying its block log (and, later, one catching up with the chain) first checks in one batch the block's Ed25519 signatures whose keys are known at the block start or introduced by the operation itself, after refusing small-order keys as a single check does; on success they enter the cache, on failure every signature is checked alone. One goroutine owns both states and the cache, so ABCI calls are serialized (the synchronized local client of CometBFT).

## Publication

After a block the fold builds the access table from the state at the block time — nodes in force, permitted flows with their ports, gateway prefixes — and publishes it through an atomic pointer. Without operations a fact can only leave force, at the death of its basis or of its node's basis, or at the end of its node's lifetime, so the table records the earliest such time; a block that leaves the AppHash unchanged before that time republishes the same table with the new block time. A pool in force is in the groups of its tags on the source side of an Allow only: it is never a destination, never a source toward a personal device and never in force as a node, so it is never a peer, a name or a directory entry; a receiving node decides a member's flows as its pool's (`PoolLinked(pool, node)`, `Permitted(pool, node, protocol, port)`). A pool and its tags count toward that time only while the pool is a source of some rule. The table is immutable; readers (data plane, DNS) use only it and never touch the state.

## AppHash

Four Merkle trees (RFC 9162), one per section: control (one leaf), keys, eras, facts. Leaf = `SHA-256(0x00 ‖ section ‖ id ‖ record)`, section root = `SHA-256(0x02 ‖ section ‖ count ‖ tree root)`, AppHash = `SHA-256(0x03 ‖ "writ/apphash/v1" ‖ the four section roots in order)`. `section` is one byte (control 0, keys 1, eras 2, facts 3), `id` and `count` are 4 bytes big-endian, and the root of an empty tree is SHA-256 of the empty string. A rewritten record is re-encoded and its leaf rehashed; parents are recomputed once per block. Tests compare the incremental root after every block with a full rebuild, and snapshot + tail with the full history.

## Snapshot

A snapshot is the records of every section in id order, cut into chunks of 2^k records (k ≤ 14, chosen by the node that takes it). A chunk never spans two sections; the control record is a chunk of its own. A chunk is the CBOR array of its records — the bytes the leaves hash — and its root is the RFC 9162 root of its leaves.

```
Meta = [k, [count]×4, [chunk root]]
```

Roots are in section and chunk order. Chunks are aligned subtrees, so a section root is the RFC 9162 root over its chunk roots: the metadata alone gives the AppHash and is checked against it before any chunk is accepted. Chunks apply in order; each is parsed and checked against its root before it counts, and a rejected chunk leaves no trace, so it can be fetched again. Parsing checks the references between records — ids in range, key roles and owners, issuer depth, reference counters already used by their author — so a malformed snapshot is rejected, never trusted. After the last chunk the derived state is rebuilt from the records and the AppHash is recomputed and compared.

## Anchor storage

Every `snapshot_interval` blocks an anchor writes the state as a snapshot — height, block time, AppHash, Meta and chunks — to a file of its own (written to a temporary file, synced, renamed, directory synced) and keeps the newest `snapshot_keep`. At start it loads the newest snapshot that parses and whose chunks give its AppHash, falling back to older ones, and CometBFT replays the blocks after it. A new snapshot is read back and checked before older ones are removed, and damaged ones are reported. By default nothing is pruned (`retain_seconds` 0). With `retain_seconds` set (at least P), Commit lets CometBFT prune only blocks below the oldest kept snapshot and older than `retain_seconds`, judged by the block times of earlier snapshots, which each snapshot carries; until one of them is that old, nothing is pruned.

The kept snapshots stay in memory and serve state sync: ListSnapshots offers them (format 1, hash = SHA-256 of the Meta); a syncing anchor accepts a snapshot only if its Meta gives the AppHash verified by the light client, applies the chunks in order, each against its root, and saves the restored state as a snapshot with block time 0 — block time is not part of the AppHash — so CheckTx refuses until the first block. A snapshot's chunks are made smaller until each fits `chunk_bytes`, below CometBFT's 16 MB message.
