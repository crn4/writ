# Private WireGuard network: distributed ordering, decentralized authority (2.47)

Ordering of changes is held by several permanent anchors through CometBFT BFT consensus; rights are checked by cryptography on every node. This is not full decentralization: changes are possible while more than 2/3 of the anchors are working. Authority is decentralized — neither the anchors nor any other server can grant access, and fewer than a third of the anchors can neither forge nor fork the history.

## Principles

1. **Security over flexibility.** Where a feature requires a complex rule for a corner case, we cut the feature. Where a proven library solves the task, we do not write our own.
2. **Anchors are trusted with ordering and liveness, not with rights.** Every change is signed by its author, and every full node checks for itself that the author had the right. Nodes that joined from a snapshot trust the snapshot state on the signatures of more than 2/3 of the anchors; rights are checked from the snapshot onward.
3. **We fail only toward closing.** Automation shuts things off; only a human, with an explicit signature, can restore something legitimate.
4. **The data plane does not depend on the anchors up to TTL.** Tunnels run on the last known state while that knowledge is fresh.
5. **Different roles with different rights**, narrowing at every issuance.
6. **Performance:** a change is committed in about a second and reaches nodes within seconds; the packet hot path is allocation-free.

**Time assumption:** the wall clocks of more than 2/3 of the anchors agree with true time within 10 s (NTS from several sources, alarm on divergence); an anchor whose clock lags the committed block time by more than the block time tolerance refuses every proposal and counts as down.

**Non-goals:** changing the network without more than 2/3 of the anchors (the change waits in a queue); hiding metadata from members; protection against a malicious root or against a third or more of the anchors; denials (Deny) on top of permissions; modifying an enrolled node (changing the WireGuard key, address or owner means a new node, by replacement if needed); automatic restoration of honest state after revocation; reviving a closed era; retroactive rollback of the log.

**Threat actors:** a network attacker (eavesdrops, tampers, delays, isolates a node, spoofs wall clocks); a member or admin exceeding their rights; a stolen key of a member, admin, device, invite or pool; skewed wall clocks of fewer than a third of the anchors; fewer than a third compromised anchors of any anchor set the node may remember within P (with 4 anchors — one, with 7 — two); a malicious block proposer; a full-node neighbor serving the log.

## Roles

| Role | Who | What it can do |
|---|---|---|
| Root | m of n keys, m > n/2, offline | issues admin eras, changes the anchor set and the root keys, performs Regenesis |
| Anchor | CometBFT validator; 4 or 7 permanent servers, 1 for home use (trusted) | orders changes, signs blocks, answers freshness requests, relay, entry point |
| Admin | subject with an era from the root containing `grant` | issues eras to members, enrolls infrastructure nodes, writes rules in its area |
| Guard | subject named in a root Grant | only revokes that era |
| Member, guest | subject with an era from an admin (guest — with a short term and a limit of one device) | enrolls and configures its own devices within the era |
| Device | node: node key + WireGuard key | signs its own Enroll and Retire, soft state (endpoints) |
| Gateway | node with a Route in force | forwards traffic to the announced prefixes |

Delegation depth is fixed: root → admin → member. Member eras do not issue eras.

Number of anchors: CometBFT commits a block with signatures of more than 2/3 of the voting power and tolerates f faults of any kind with n ≥ 3f + 1. The working minimum is 4 (tolerates one crashed or malicious anchor), 7 for a large network. A single home anchor is trusted entirely. Each anchor has a voting power of 1.

## Log

The log is a CometBFT block chain. The application is connected via ABCI 2.0 and decides what is admissible and how the state changes; CometBFT decides ordering, block time (BFT Time of CometBFT v0.38: the voting-power-weighted median of the precommit times in the previous block's commit, taking the lower middle; it only grows, a faulty minority cannot raise it and can lower it only in a block whose commit holds exactly 2f + 1 signatures including its own — its own blocks, rarely others' — and the next block with a full commit brings it back to the correct clocks; it trails real time by about one block; an anchor does not vote for a block more than the block time tolerance, 60 s by default (`block_time_tolerance_seconds`), ahead of its clock) and commit. The header carries AppHash — the Merkle root of the state after the previous block. When idle, CometBFT produces empty blocks every 10 s, so time and terms advance.

**Sparse replay.** A node does not replay empty blocks. It takes from the anchors only the blocks that carry transactions and checks each one as a CometBFT node checks blocks it syncs: against the anchor set of its own replayed state, with the header's AppHash equal to its state before the block, so a skipped block that changes the state is seen at the next one. When the head verified by the light client has the node's AppHash and no transactions, the node only moves its height and time to the head's. A node whose state is older than P replays into a separate file and switches to it only at the verified head. The administrator's CLI follows the chain the same way before it signs or submits. The start of a node costs a few round trips to the anchors and one request per few hundred blocks with transactions, whatever the number of empty blocks.

- **Operation** (transaction): `Op{ChainID, Author KeyID, Era, Counter, NotAfter, Kind, Body}` plus signatures. The signatures are exactly the roles required by the operation kind; an extra signature makes the operation invalid; all signers sign the same bytes — the whole operation without signatures, with a common domain prefix (the kind is inside the signed bytes). A key that the operation introduces into the network signs the operation itself; the exceptions are the WireGuard key and an anchor's validator key (see residual risks). Counter is exactly 1 greater than the last Counter of this key in the log; Revoke has no Counter: a Revoke of something already closed is inadmissible, so a repeat does nothing and does not get into a block. An operation is valid only if block time ≤ NotAfter ≤ block time + 7 days and ChainID is the current one. A fact or era is referenced by (Author, Counter, index within the operation) of the operation that introduced it; the reference never changes, including on Adopt.
- **Author's live era.** A subject's operation is valid only if the era named in it is alive and belongs to the author. Exceptions: Revoke of one's own eras and of oneself; Retire of one's own personal device by the owner; Revoke of an era by its guard (Era is null); Enroll by invite (Author is the invite key); the recipient's co-signature in Grant (this is consent, not an action).
- **Checks in the application:** PrepareProposal and ProcessProposal check operations in the same order as FinalizeBlock (Revoke first), so an Adopt of the orphans of those Revokes is admissible in the same block; CheckTx checks an operation on top of those already accepted into the mempool and is only a filter; PrepareProposal runs the fold at the proposed block's time and drops invalid operations; ProcessProposal rejects a block with an invalid operation; FinalizeBlock applies all Revokes of the block first, in their order, then the remaining operations, checking each against the state right before it. Rights for a full node are guaranteed by FinalizeBlock; it does not rely on ProcessProposal.
- **Encoding** (exact bytes in `operations.md`): deterministic CBOR as a fixed-length array, absent fields are null. Signatures: Ed25519 per ZIP215 (`github.com/hdevalence/ed25519consensus`) or P-256 over SHA-256 of the signed bytes with low-s (when signing, s > n/2 is replaced with n − s; when verifying, s > n/2 is rejected). Strings are LDH labels `[a-z0-9-]{1,63}`.

**Application rule.** The state is a sequential fold: each operation is checked against the state immediately before it and applied if valid. Validity depends only on the operation, the state and the block time. The fold is a single Go implementation for full nodes and phones (gomobile).

**Snapshots.** A full node joins via CometBFT state sync: a snapshot from peers, checked against the AppHash of a header verified by the light client. A light node joins via its own protocol with the same check. A snapshot without a verified header is not trusted.

**AppHash.** Only primary state is hashed, in four sections: control (app_version, ChainID, Regenesis number, network parameters, root keys and threshold, anchors), keys, eras, facts. Keys, eras and facts are dense arrays indexed by ids the fold assigns in order, with a separate counter per section; ids are never reused and nothing is deleted — a change rewrites the record. A key record holds the key, its subject (a subject is identified by its first key), last Counter, daily counter and whether it is dead. A fact or era record holds its reference, basis, responsible subject and mutable fields (closing time, term, removal time, remaining enrollments, retracted). Derived properties — alive, orphanhood, limit counts, name and IPv4 occupancy, quarantines — and lookup indexes are not hashed; they are recomputed from the primary state. Each section is a Merkle tree per RFC 9162 over records in the same deterministic CBOR: leaf `SHA-256(0x00 ‖ section ‖ id ‖ record)`, node `SHA-256(0x01 ‖ L ‖ R)`, section root `SHA-256(0x02 ‖ section ‖ count ‖ tree root)`, `AppHash = SHA-256(0x03 ‖ "writ/apphash/v1" ‖ section roots)`. A snapshot chunk is an aligned subtree of one section and is verified on arrival against the chunk roots in the snapshot metadata, which in turn are verified against the AppHash. There are no inclusion proofs for clients: every node, light nodes included, holds the full state and checks rights itself.

## Rights

### Facts and basis

The state is a set of eras and a set of facts. Fact kinds: **node** (node key, WireGuard key, owner, name, IPv4), **pool** (pool key, owner, member limit), **tag** (on a node or a pool), **Allow**, **Route**, **invite**. A fact is immutable: a change is the retraction of the old fact and the introduction of a new one. The tag `user/<id>` is not a fact: it is carried implicitly by every personal device of the subject that is in force.

Each fact has exactly one **basis** — the era named by the author in the introducing operation (or in Adopt). An era's basis is its issuing era or the root.

> **In-force rule.** An era is alive in a block with time t if it is not closed by Revoke, t < its term, and its issuing era is alive. A fact is in force if all eras along its basis chain are alive and it has not been retracted by Retract; a fact on a node or a pool (tag; Route on a node) additionally requires that its node or pool is in force.

Narrowings — Revoke, Retire, Retract — have no basis and are irreversible. There are no other in-force rules.

### Access

> A flow from node a to node b on port p is permitted if a and b are in force, an Allow{source, destination, ports} with p in ports is in force, a has a tag in force from the source, b has a tag in force from the destination, and, if b is a personal device, the author of the Allow is the owner of b. A flow to prefixes behind gateway g is permitted the same way, where the Allow's destination is a tag of g and the prefixes are those named both by the Allow and by a Route in force on g. An Allow with prefixes permits only these prefixes, not g itself; when they share nothing with the Routes in force on g, it permits nothing. There are no other sources of access. A pool member's flows are permitted as its pool's: on either side of an Allow a pool member stands for its pool, which is in force by the same rule as a node.

The data plane (peers, AllowedIPs, filter, gateway routes, DNS) is built only from this definition.

### Eras

- `Grant{subject, label?, capabilities, node limit, device limit, fact limit, term, guards?}` — the author acts under their own era; admissible only if the author's era was issued by the root and contains `grant`, or the author is the root. The recipient co-signs the operation; the subject's first Grant introduces its key, and that key is the subject's permanent identifier, and its label: unique among subjects, immutable, and in quarantine for 7 days after Revoke of the subject; a later Grant to the subject has no label. Check: capabilities ⊆ the author's own, each limit ≤ the author's own. The issuer's term does not bound it: an era does not outlive its issuer (in-force rule), and when the issuer dies it becomes an orphan and can be adopted. Grant to oneself and Grant to a revoked subject are inadmissible. A root Grant can name up to three guards — subjects who can only `Revoke{this era}`.
- `Extend{era, term}` — signed by the subject of the issuing era under that era (for admin eras — by the root threshold); only for a live era and only to a term later than its current one. Renewal is not done with a new era: facts stay on the existing one. The agents of the issuer and of the subject warn about the terms of the subtree's eras 30, 7 and 1 day(s) in advance.
- Capabilities are `{action, area}`; actions: `grant`, `enroll`, `enroll-own`, `invite`, `pool`, `rule`, `route`, `route-own`. An area is a list of tags and `p/*` prefixes, nested by path components. `enroll-own{area}` gives the subject `enroll` and `rule` over its `user/<id>` and its personal devices; these are not listed in Grant. The `enroll-own` area is the set of tags the owner can put on its devices, apart from `user/<id>`, which a personal device always carries. `route` over a personal device is available only through the explicit `route-own` capability in Grant: it has no area and gives `route` over the subject's own personal devices.
- Limits: nodes in force and the member limits of pools in force under the era and under eras issued under it ≤ node limit; personal devices in force under the era ≤ device limit; facts in force and live eras under the era and under eras issued under it ≤ fact limit. Each limit is checked for every era in the author's chain; orphans do not count. Each subject, node, invite and pool key has a daily operation counter in the state (parameter); the keys of a subject share one counter, so Rotate does not reset it; Revoke is exempt from it.

### Revocation and orphans

- `Revoke{era}` — by the era's issuer (along the chain, including the root), its guard, or its subject.
- `Revoke{subject}` — by the root or the subject itself. Closes all live and orphaned eras of the subject; the subject's key is dead, and Grant to it is inadmissible. Bringing a person back means a new subject with a new key.
- Only Revoke and the term close an era; a closed era does not come back to life. Eras under a closed era are not closed but become **orphans**, together with all facts under the closed era and under those eras; orphanhood is a derived property (the issuer is dead), not a record. **Orphan time** is the moment the basis chain died: the earliest closing time (block time of the Revoke) or term among the eras of the chain. It is a function of the state, not of when blocks happened to occur. Orphans are not in force but keep their keys, name and IPv4. An invite does not become an orphan: once its basis chain dies (Revoke, term, or orphanhood of the basis era) it is not in force, and an Adopt of any era of that chain retracts it in the same operation, so it never comes back. An orphan not adopted within 7 days (parameter, greater than the worst-case root ceremony time) of orphan time is removed at orphan time + 7 days; removal starts the quarantine of the name and address.
- `Adopt{facts, eras}` — orphans only, no later than 7 days after orphan time. The right is the same as for introducing each fact or Granting each era now (capabilities ⊆, limits ≤, not one's own era), except for the name and IPv4, which the orphan holds itself; an era is adopted by an admin from the root with `grant` or by the root (in which case it becomes root-issued). A fact enrolled by invite is adopted as a direct enrollment: `enroll` is required. The basis becomes the era of the Adopt author, and the fact's author becomes the Adopt author; the adopted era gets the author's era as its issuing era, the limits of the author's chain are checked including its facts and eras, and the facts under it are in force again under the in-force rule (their 7-day countdown stops). Adopt does not change the node lifetime. A personal device is adopted only by its owner. Adopt names each fact and each era by reference; the CLI shows the author and time of each. Orphanhood that recurs after Adopt is counted afresh.

Revocation takes effect in the block in which it is applied and recomputes nothing.

- **Planned admin departure:** Grant to the successor, then Revoke of the departing admin's era and Adopt of what is needed, in one block; FinalizeBlock applies Revoke first, so there is no downtime.
- **Theft:** first Revoke (guard or issuer — within minutes), then analysis and Adopt of the honest part from the log. A personal device is adopted only by its owner, so when a member key is stolen, the member's devices cannot be adopted: the person gets a new subject (Revoke of the subject by the root or by the subject itself) and enrolls the devices again, with name and address going through quarantine; infrastructure is adopted by an admin. Eras are adopted only after checking to whom and when they were issued: the CLI highlights eras issued by the revoked key over the last 7 days and matches nodes by key and enrollment time, not by name.
- **Forgotten renewal:** the issuer makes a new Grant to the same subject and Adopts the subject's orphans and eras; an era closed by its term does not come back to life. Member eras outlive an expired admin era as orphans only if their term is longer, so by default the CLI does not use the issuing era's term; an era with a term no longer than its issuer's dies together with it, and its member needs a new Grant.

### Keys

Every key — subject, node, WireGuard, invite, pool, root — is introduced into the network once: by the first Grant, Rotate, Enroll, Invite, Pool or RootKeys; an already introduced key cannot be introduced again. The set of introduced keys is part of the state (32 bytes per key). `Rotate{new key}` is signed by the subject's old and new keys under a live era; the old key is dead. Root keys are changed by `RootKeys{keys, threshold}`, signed by the old threshold and the new keys; the old root keys are destroyed.

### Nodes and ownership

- Ownership is personal (a subject) or infrastructure (an area whose path is not `user`); it is set in Enroll and does not change.
- `Enroll{node key, WireGuard key, owner, name, IPv4, tags, replaces?}` is signed by the author and the node key. A personal device is enrolled only by its owner (`enroll-own`, device limit); an infrastructure node — with `enroll` over the tags and the owner area. The name must be free within the area; IPv4 is optional; if requested, it must be free and not in quarantine. Tags are introduced as facts with the same basis. `replaces: node` — replacement (reinstall, new key, new phone), only in an Enroll by a subject with a live era, not by invite: the author has the right to remove the old node, and the new node has the same owner area (for a personal device — the same owner); the old node is removed in the same operation. The name and IPv4 pass to the new node without quarantine only if the operation is also signed by the old node's key; without its signature, it is an ordinary removal with quarantine.
- `Invite{invite key, tags, owner area, enrollment count, invite expiry ≤ 7 days, node lifetime?}` — requires `invite` over the tags and the owner area; infrastructure ownership only (a personal device is enrolled by its owner with the owner's key). An Enroll by invite is signed by the invite key and the node key: in it, Author is the invite key, Era is null, Counter is the invite key's counter; each enrollment decrements the enrollment count. The author and basis of the enrolled node and its tags are the author and basis of the Invite; node and fact limits are checked against the Invite's era. The node lifetime (≤ 24 h) is for ephemeral CI nodes that need a name or IPv4 (jobs that need neither use a pool): the node is removed that long after Enroll, and the agent picks its name at random. Retract and invite expiry do not remove enrolled nodes: they rest on the Invite's era.
- `Pool{pool key, tags, member limit}` — a pool of ephemeral pool members (CI jobs) that never enter the log: requires `pool` over the tags and the owner area; infrastructure ownership only, not by invite; signed by the author and the pool key. The member limit is counted in the era's node limit. A pool is not a node: it has no WireGuard key, no address, name or Route, is never a peer or a gateway, and is removed by Retire like a node. The pool key signs a delegation `{ChainID, pool, pool member key, its WireGuard key, NotAfter, trusted header (the current head), root key hash}`, valid for at most 24 h of the receiver's block time and only under the current ChainID (Regenesis drops every pool member, and CI gets new delegations), with no revocation of a single pool member; a job that runs longer gets a new delegation with a new key.
- **Only the owner configures a personal device:** all facts on it (tags, Route) and Allows whose destination is the device are in force only if their author is the owner. The issuer of the owner's era can Revoke the era and Retire the device — narrowing only.

### Rules

- `Assert{fact}` introduces a tag, Allow or Route. Right: tag on a node — `enroll` over the node and the tag, on a pool — `pool` over the pool and the tag; Allow — `rule` over the destination tags, and an Allow to prefixes behind a gateway additionally requires `route` over its destination tag (its prefixes are not checked against Routes when asserted); Route — `route` over the node (on a personal device — `route-own`, owner only); an Allow to prefixes behind the owner's own personal device needs `route-own`. An Allow whose source and destination are both tags in force on pools, or whose source is a tag in force on a pool and whose destination is a personal device, is inadmissible (receivers refuse such pool members anyway). A Route with a prefix inside the network's addresses, loopback, multicast or link-local addresses is inadmissible; a wider prefix (up to the default route) is admissible, and the gateway never forwards to those addresses.
- `Retract{facts}` retracts a tag, Allow, Route or invite — by the subject of the fact's basis era or its issuer along the chain.
- `Retire{node or pool}` — by the node or pool key itself, the owner of a personal device, the subject of the basis era, or its issuer along the chain. Removal retracts all its facts; a retired pool's members are dropped.

### Operations table

| Operation | Signed by | Right |
|---|---|---|
| Grant | author, recipient | author's era from the root with `grant`: narrowing, limits; not to oneself; guards — only from the root |
| Extend | subject of the issuing era or the root | era alive, new term later than the current one |
| Revoke of an era | issuer along the chain, guard or subject | — |
| Revoke of a subject | root or subject | — |
| Rotate | old and new key | live era |
| Enroll | author (or invite key), node key; when carrying over the name — the old node's key | `enroll` / `enroll-own` / Invite; replacement — the right to Retire the old node, not by invite |
| Invite | author, invite key | `invite` |
| Pool | author, pool key | `pool` |
| Assert | author | by fact kind; on a personal device — owner only |
| Retract | subject of the basis era or issuer along the chain | — |
| Retire | node or pool key, owner, subject of the basis era or issuer along the chain | — |
| Adopt | author | orphans only; as for introducing each fact and Granting each era now |
| AnchorSet, RootKeys | root threshold, keys being introduced (except validator keys) | with the other AnchorSets of its block, changes less than a third of the voting power of the set at the block start |
| Regenesis (outside the log) | root threshold | see "Anchors and root" |

## Freshness

A node verifies headers with the CometBFT light client (package `light`) with trusting period P (30 days by default) and trust level 2/3.

> **Freshness rule.** Every TTL/2 the node sends a random nonce to the anchors of the current anchor set (according to its own state). The node is fresh until "nonce send time + TTL" by the device's continuous clock (CLOCK_BOOTTIME, mach_continuous_time, QueryInterruptTime) if more than 2/3 of the anchors replied with their last committed header and a signature of the freshness response key over `{prefix, ChainID, nonce, header hash}`, the node verified these headers with the light client, applied the log up to the highest of them, and that header is higher than the header of the saved round (the chain is advancing; empty blocks every 10 s make this free) and its time is ahead of that header's time by at least the continuous-clock time between the two rounds' nonces minus the slack ε (block time is advancing). The node saves a passed round — header height and time, continuous-clock reading, the device's boot id — and replaces it only with a passed round at least TTL/2 later by the continuous clock; an earlier round is checked against the saved one and does not replace it. After a reboot (another boot id) the continuous clock starts anew: the first round checks only the height and is saved without making the node fresh; freshness comes from the round that replaces it. ε covers how much the trail of correct block time behind real time varies between two rounds (up to about two blocks plus the anchors' clock error) and is below TTL/2. A failed round is retried at the next block.

Among the more than 2/3 that replied there is an honest anchor of the current set, provided fewer than a third of any anchor set the node could have remembered within P are malicious (the same assumption as for the light client); removed honest anchors have erased their key and do not reply. Wall clocks play no part; after a restart the node is stale until the first round, after a reboot until the round that replaces the saved one. `light` is given `now` = the time of the highest header of the saved round plus the continuous-clock time since it; the wall clock bounds `now` only before the first saved round and after a reboot, and then not below the saved round's header time; if the trusted header is older than P, the node is stale until a new trusted header, which only a human outside the network provides (a QR code from a fresh node of the same owner, or a new invite with the hash of the header and of the root keys). TTL = ∞ mode is an explicit choice for a network with a single anchor.

A stale node tears down tunnels to peers and keeps only the log and freshness protocol to anchors and neighbors — an outage, not a bypass. Revocation arrives within seconds; a node from which it was hidden keeps the revoked party for no longer than TTL. Nonces and responses travel by any path — directly, via another anchor or via a neighbor: the freshness response key signature makes the path irrelevant. If the chain halts — fewer than 2/3 of the set reply or there are no new blocks — the tunnels are torn down within TTL + TTL/2 of the last block (later by a reboot's lag, see the residual risks), until the chain recovers or Regenesis.

## Anchors and root

- The anchor set is part of the state: for each anchor, the validator key and the freshness response key. The AnchorSets of one block together change less than a third of the voting power of the set at the block start: an AnchorSet is refused when its removals and additions, with the net change of the set so far in the block, reach a third; FinalizeBlock passes the validator update to CometBFT, and it takes effect at H + 2. A removed anchor erases both keys after H + 2 is committed. Anchors keep blocks, headers, commits and anchor sets for at least P.
- A new node receives out of band the root key hash, ChainID, and the height and hash of the trusted header; it takes the header and the anchor set from an anchor and checks them against the hash.
- **Regenesis** is the only procedure for the loss of a third or more of the anchors, a change of the rules version, and a large anchor set change. The Regenesis number is part of the state (0 before the first). The surviving anchors stop the old chain and hand out its last header. The root, by threshold, signs `{number + 1, new ChainID, anchor set, app_version, hash of header H, AppHash after H, genesis_time}`; a node accepts only a number equal to its own + 1. AppHash after H is checked against the old chain's state; the new chain's genesis AppHash is computed after applying the Regenesis record. The new chain starts at H + 1, with genesis_time no earlier than the time of H; the anchors of the new chain start with an empty signing state (the ChainID differs, so no vote of the old chain can be repeated). A node that applied the old chain up to H (catching up, if needed, with the light client of the old anchor set) with a matching AppHash switches over on its own; a node that went past H on the old ChainID, or has a mismatch, gets a trusted header from a human. Anchors keep the old chain up to H for at least P after Regenesis. An anchor of the old set that has received Regenesis no longer participates in the old ChainID. Operations of the old chain after H are invalid (different ChainID) and are re-signed, Revoke first.
- Anchors that refuse to commit operations (censorship) are a denial of service; fewer than a third of the anchors cannot cause it.

## Data plane

Everything below is built only from facts in force on nodes in force, according to the access definition.

- A peer's AllowedIPs are only its own addresses; for a gateway, also the routes selected by the client minus the network's addresses; WireGuard accepts a packet only if its source address belongs to the peer. Addresses: IPv6 — the network's ULA /48 (the parameter `network_prefix`, random when the genesis is made, never changed, kept across Regenesis) followed by the first 80 bits of SHA-256("writ/address" 0x00 ‖ the node key's raw bytes, without its algorithm); the network's addresses are this /48 and 100.64.0.0/10; IPv4 from 100.64.0.0/10 — optional, for legacy applications, set only in Enroll.
- A node is removed at the earliest of: its Retire or replacement, the end of its node lifetime, and orphan time + 7 days if it was not adopted. Its name and address stay occupied until removal + 7 days of block time (quarantine), unless they were transferred by replacement with the old node's signature.
- The filter is at the receiver, per flow: a permitted flow is opened, and replies go through it; an outbound flow is opened only if it is permitted in the node's own table, so that a peer cannot answer into a flow the node had no right to start. An ICMP error passes by its inner header only on a flow of the peer that delivered it, addressed to the sender of the packet it reports, and never opens or refreshes a flow; later fragments of a packet pass only after its first fragment passed. The agent embeds wireguard-go on every platform; the filter is a flow table with a pool inside the agent, replaced atomically together with the access table, so a dead agent leaves no tunnel. On a state change, every open flow, inbound and outbound, is rechecked in its original direction (model `dataplane.qnt`). Kernel WireGuard with nftables (`addr . proto . port` sets) is a later, replaceable backend for gateways.
- Peers are nodes in force with which there is a permitted flow, installed immediately, and the pool members the node has accepted (below).
- Pool members: a pool member is a full agent (light client, freshness, filter) that starts from the trusted header in its delegation. It introduces itself to each node it needs over that node's WireGuard port in two steps: a small hello, answered with a cookie (a MAC by the node's secret over the source address and the pool member key, unsigned, never larger than the hello), then the delegation with the cookie, signed by the pool member key. The node checks, in its own state: the pool is in force and linked to it by a rule, the node is not a personal device, the cookie, the expiry and its cap, both signatures, and that neither the pool member's keys nor its address belong to any node, pool or other pool member; then it installs the pool member as a peer with one /128 and grants it exactly the pool's rights. The pool member's address is the first 80 bits of SHA-256("writ/member-address" 0x00 ‖ pool key ‖ pool member key) in the network's /48; pool members have no IPv4 and no name. A pool member is removed at its NotAfter, when its pool is no longer in force, or when the rule goes; a node holds at most `pool.max_members` pool members. A node learns a pool member's endpoint only from the WireGuard handshake; a pool member learns its nodes' endpoints from the anchors with a request signed by its key and carrying the delegation, publishes none, and uses no relay or pings. Pool members never accept introductions and are never peers of other pool members.
- The agent follows the chain with the light client: headers by more than 2/3 of the anchor set, block bodies against DataHash, the AppHash after a block against the next header; an anchor's RPC is only a transport, and the agent rotates between anchors.
- Endpoints are soft state outside the log: a record of the node's addresses, signed by the node key with a sequence number and a recent height, kept by the anchors (the latest per node) and given only to nodes in force that sign their request (and to pool members, see below), and only about their peers: nodes with which they have a permitted flow in either direction. An endpoint never enters an access decision: a forged or replayed record only denies service. A node behind NAT learns its public address and port from the anchors: an anchor answers a UDP probe sent from the node's WireGuard port with the address it came from, unsigned and never larger than the probe; if no address and port is seen by more than half of the answering anchors and two of them saw the same address with different ports, the mapping depends on the destination: the node publishes no reflexive address, and its peers reach it through a relay once its direct addresses get no handshake.
- Route through a gateway: the gateway forwards along a permitted flow to the prefixes an Allow shares with its Routes in force, never to the network's addresses or to its own local addresses, nor, through a wider Route, into a subnet it is directly connected to unless a Route inside that subnet names it (narrowing by the Allow does not count); a forwarded packet's source is the client's own address; its LAN only answers flows a client opened; the client installs a route only by the owner's choice on the device (locally, not in the log), per gateway: a prefix is routed through one gateway only, and when that gateway loses the prefix the traffic is dropped, not moved to another gateway; from a gateway the client accepts packets with a source in a routed prefix only as replies on flows it opened through that gateway. IPv4 routes need the node's IPv4 address. A default route is installed minus the network's addresses. Exit and client routes fail closed: until the owner removes them, traffic to these prefixes goes into the tunnel to the selected gateway or is dropped, also after the agent stopped or crashed. The choice is made by the device's administrator (root); the agent's unprivileged part neither makes it nor passes it to the privileged part. A node with client routes is not a gateway.
- Relay — anchors only, over UDP, in a process separate from the validator with its own light client and limits: a node registers by signing a challenge the relay sent to its WireGuard port, and the relay forwards opaque WireGuard messages, addressed by the destination's key id, between registered nodes in force that have a permitted flow in either direction, and refuses everything else. A node tries a peer's addresses in turn and goes through a relay when none of them gets a handshake; while it does, it retries the direct addresses with pings signed by its node key, which a node answers only for peers in its own state, so its WireGuard port stays silent to anyone else. A TLS/TCP relay on 443 for networks without UDP is stage 5.
- DNS: `<node>.<area label>.<network>.internal`, answered by the agent only for the node itself and its peers, while it is fresh. The area label is the path components in reverse order, separated by dots; the mapping is one-to-one. Names are unique within an area. A personal device is `<device>.<subject label>.user.<network>.internal`; its name is unique among the owner's devices. `<network>` is the parameter `network_name`, an LDH label set when the genesis is made, never changed, kept across Regenesis. A name longer than 253 characters is not answered.
- The anchors' services (CometBFT RPC, freshness, endpoints) are reached only over TLS 1.3: an anchor's certificate carries a binding of its key to the chain, signed by the anchor's freshness key with an expiry, and a client accepts it only for an anchor of the set in its own state or for a key its owner pinned in its configuration (so a device that missed the replacement of most of its anchors can catch up through the new ones); nothing falls back to plain text.
- Services and TLS for them (network CA with Name Constraints) are outside the core, a stage of their own; they will enter as facts with a basis.

## Threat model

| Threat | Protection | What remains |
|---|---|---|
| Device key stolen | Retire | the device is in the network until Retire |
| Member or admin key stolen | Revoke of the era (issuer or guard — within minutes) shuts off everything resting on it in the same block; honest state — Adopt from the log | honest state under the revoked era is not in force until Adopt |
| Leaked invite | expiry ≤ 7 days, enrollment count, Retract, not in force once the author's era chain dies | until Retract, bearers get in; their nodes rest on the invite author's era and are removed by Retire or by closing that era |
| Stolen pool key | Retire of the pool, 24 h cap, ChainID | until Retire, pool members with the pool's rights; a forged trusted header sends the jobs to a fork |
| Admin modifies someone else's personal device | on a personal device only the owner's facts are in force | Revoke of the owner's era and Retire of the device — narrowing |
| Intercepting gateway | a route on the client only by the owner's choice; network addresses not in the gateway's AllowedIPs | content outside the tunnel through the selected gateway |
| Network attacker hides revocation, spoofs clocks | nonce round to more than 2/3 of the anchors, continuous clock | denial of service |
| Fewer than a third of the anchors compromised | CometBFT, FinalizeBlock on every node, rights check | delay of changes |
| Malicious proposer | FinalizeBlock on every node, Revoke first in the fold, counters in the state | reordering of the other operations in the block |
| A third or more of the anchors compromised | outside the model, like the root | history fork; they cannot forge rights for full nodes that verified the history |
| Removed anchors | anchor set and response keys — from the node's own state; keys are erased | collusion of a third or more of the anchors of the set the node considers current, within P — outside the model, as with the light client |
| A third or more of the anchors unavailable | Regenesis | after TTL tunnels are torn down; operations after H are re-signed |
| A node's wall clock off by more than `endpoints.ping_window` | — | its pings go unanswered and it answers none, so peers it reaches only through a relay stay there |
| An anchor slows down the nodes' following of the chain (stays behind, answers slowly, lies about its head) | a node verifies the (f+1)-th highest head of the anchors; an anchor that stays behind, is slow or fails is set aside for a doubling time; a header is accepted only with 2/3 of the signatures and the same hash from another anchor | a delay of at most `light.witness_timeout` (2 s) once per set-aside period |
| A client reaches a gateway itself or other nodes through the gateway's routes | the gateway forwards only to prefixes outside the network's addresses, its own local addresses and, through a wider Route, its directly connected subnets; Routes inside the network's, loopback, multicast or link-local addresses are inadmissible; the LAN only answers flows a client opened | behind the gateway's address translation the LAN does not see which client sent a packet |
| Leaks around an exit (a hostile network pushes narrower routes, IPv6 beside IPv4, a crashed agent) | traffic outside the tunnel is blocked by firewall rules for both address families, also for sockets bound to an interface, and stays blocked when the agent dies; only the agent's own sockets bypass the tunnel; on every node the network's addresses travel only through the tunnel, both ways, so a LAN can neither pull peers' traffic with narrower routes nor reach the node's tunnel address with a peer's source | processes of the agent's own uid; on macOS, pf turned off by another tool until the agent's next check, or its main ruleset reloaded without the system anchors (the agent logs it); on a host whose own uplink is in 100.64.0.0/10, other processes cannot reach that range outside the tunnel |
| UDP blocked on the path | relay over TLS on TCP 443 | the node's traffic goes through the anchors' relay, whose operators see which nodes talk and how much |
| The agent is stopped on Linux | — | queries for the network's names may go to the system's other resolvers |

**Residual risks:**
- Revocation or term expiry of an admin's era shuts off the admin's honest work until Adopt; for an era from the root — until Adopt by another admin or a root ceremony. Mitigation: a second admin with an overlapping area is a guard of the first admin's era.
- The thief's narrowings within their live eras (Retire, Revoke of eras they issued, Retract) are a denial of service.
- The thief's orphans hold names and IPv4 for up to 7 days, then quarantine for another 7.
- Theft of a member key with eras from several admins — Revoke of the era by each admin, or Revoke of the subject by the root.
- A stolen guard key — Revoke of the admin's era: denial of service until Adopt by another admin or by the root.
- Adopting a puppet era equals issuing an era to the thief; a node replaced by the thief keeps the old name only with the old node's signature.
- The WireGuard key is introduced without proof of possession: a node with someone else's WireGuard public key is an outage (key taken), not a bypass.
- An anchor's validator key is introduced without proof of possession (a KMS signs only votes); possession is proven by the freshness response key. Someone else's validator key cannot vote, so it only weakens the anchor set the root itself chose.
- The offline queue of one key proceeds strictly by Counter.
- Invite expiry ≤ 7 days: the CI secret is reissued weekly.
- A stale node with exit through a gateway loses all internet access — fail-closed.
- Between a device's boot and the agent's start, exit and client routes are not enforced yet.
- Under exit the clock is corrected only through the tunnel: a clock off by more than the light client's drift leaves the node stale; a captive portal blocks the tunnel. The own LAN and VMs bridged onto it are unreachable under exit; containers and VMs behind NAT use the exit.
- A LAN host can blindly inject packets with internet sources into a node's exit flows.
- Removing the agent without `writ-agent uninstall` leaves its firewall tables, and under exit the host offline.
- macOS offers no exit until a NetworkExtension build: pf does not see flows of Apple's user-space network stack and of VPN clients built on NetworkExtension (seen on a test Mac: AirPlay, another VPN's transport, connections opened before the exit), so it cannot be a kill switch, and the network-address guard does not cover such flows either.
- After a restart — seconds without tunnels until the first round; without more than 2/3 of the anchors, tunnels do not come up.
- A node that, while powered off, missed the replacement of a third or more of its anchor set cannot complete a freshness round in one step: within P it catches up with the anchor set by sequential `light` verification; beyond P — a trusted header from a human.
- A chain halt longer than P — a new trusted header from a human, or Regenesis.
- Regenesis — a short halt; offline queues are re-signed.
- Clocks of a third or more of the anchors set back by δ: those anchors refuse blocks more than the tolerance ahead of their clocks, so the chain halts for about δ − 60 s (when they hold less than half of a commit's voting power, it stutters instead, a block about every δ − 60 s), then block time trails real time by δ until the clocks are fixed, and every expiry comes δ late. Nodes cannot see a constant lag (wall clocks play no part), so anchors raise an alarm when block time and their clock diverge. A stopped clock on half or more of a commit's voting power freezes block time, and nodes become stale within TTL + 2ε; a clock slower than 1 − ε/(TTL/2) of real time fails the rounds, and nodes become stale within TTL + TTL/2, as for a halt — an outage, not a bypass; a clock slowed less than that passes the rounds, and block time falls behind real time without bound, which only the anchors' alarm sees. On a third or more but less than half, the tolerance makes those anchors refuse the blocks instead, and the chain halts. When block time resumes more than ε behind real time after a halt, nodes that saw the halt stay stale until the clocks are fixed; a node rebooted meanwhile does not see the lag. Clocks running ahead on fewer than half of the signers do not move block time (lower median); on more, block time follows them; a block more than the tolerance ahead of a correct anchor's clock is refused by it, and the chain halts while such anchors hold a third or more.
- A node rebooted during a stall saves its first round from the stalled chain; if the chain then runs and stalls or halts again before the node completes a round on the running chain, the node notices it later by up to the length of the first stall.
- A thief who has done Rotate deprives the owner of self-revocation: the issuer, guard or root remain.
- Replay of soft state (endpoints) — denial of service.
- 100.64.0.0/10 overlaps with carriers' CGNAT — an address conflict, not a bypass.
- A node that has not seen RootKeys still accepts the old root keys.
- A stolen pool key lets its holder introduce pool members with the pool's rights, each for at most 24 h, until the pool is retired; it can also point pool members at a forged trusted header, so the CI jobs that use it talk to a fork; the pool key's holder can Retire the pool (denial of service).

## Invariants

1. **Determinism.** One chain → one state and AppHash on any node; snapshot plus tail = full history.
2. **No right, no fact.** A fact is introduced or adopted only if the operation is valid against the state before it.
3. **Revocation.** For every permitted flow and each of its facts (node, tag, Route, Allow), the responsible subject is currently not revoked and holds a live basis era of that fact. The responsible subject is the one whose signature introduced the fact, or, if the fact was adopted, the last adopter; for facts under an adopted era — also the subject of that era and the one who adopted it.
4. **Antitonicity.** Access is a monotone function of the facts in force: era closure, term expiry, Retract, Retire and removal of orphans never add permitted flows.
5. **Irreversibility.** Within a ChainID, an era closed by Revoke or by its term does not come back to life; Adopt takes only orphans and gives a new basis, not revival; Adopt and Extend are no wider than the author's right.
6. **Revocation within TTL:** a node from which a revocation was hidden becomes stale and tears down its tunnels.
7. **Personal device — owner only:** only the owner's facts are in force on it.
8. **No impersonation:** of sender address, name, node key, WireGuard key, subject key, tag `user/<id>`.
9. **Exact limits:** nodes, devices, facts and eras, daily operations.
10. **Anchors grant no rights:** a full node does not apply an operation without a right, no matter who committed it.
11. **One history:** two different blocks at the same height of one ChainID require signatures of a third or more of the anchors of one anchor set.
12. **Data plane from what is in force:** peers, AllowedIPs, filter rules, gateway routes and DNS names are built only from permitted flows; an orphan is in none of them.
13. **Pool members:** a node holds a pool member only on a cookie it issued to that source and a delegation signed by the pool and the pool member under the current ChainID, for at most 24 h, while the pool is in force and linked to it by a rule, and no more than `pool.max_members` of them; a pool member has the pool's rights and no more, none past its NotAfter, accepts no introduction, is never a peer of a personal device or of another pool member, and shares no key or address with a node, pool or pool member.

## Readiness criteria

1. A Quint model of the fold: state, all operation kinds, with thieves using stolen keys and a malicious proposer (reordering operations within a block), invariants 1–5, 7–10, 12 as formulas over facts and access; invariant 13 in a model of pool members. Sizes: 4 subjects, up to 5 eras, 3 nodes, 12–15 steps.
2. Every known defect is encoded as a model mutant, and the check catches each of them.
3. Operator scenarios as traces: admin departure, theft of the key of an admin with an era from the root, forgotten renewal, loss of a third of the anchors, restart in an attacker's network, CI enrollment by invite, node replacement, Rotate by a thief, a halted chain with responding anchors.
4. A finding is accepted only as a trace of operations reproduced on the model.
5. Freshness and Regenesis — separate small models, in parallel with stages 3–4.

The code is a transcription of the model; the model's traces are table tests of the Go fold.

**Decisions fixed by the model:**
- The author of a fact is a subject, not a key: the state holds a "key → subject" mapping, and Rotate changes it.
- Operations by a dead key are inadmissible without exception, including a guard's Revoke.
- Adopt of an era is checked as a full Grant of that era now, including "subject not revoked".
- Order within a block: Revoke first, then the other operations. There are no time-driven writes: death by term, orphanhood, removal of orphans and the end of quarantines are derived from the state and the block time.
- Invites under a dead chain are retracted by an Adopt of an era of that chain, not by time.
- An Allow with prefixes additionally requires `route` over its destination tag; access covers only the prefixes it shares with a Route in force on the destination node.
- The basis of a personal device and its facts is its owner's era.
- Time is part of the model state; the malicious proposer can reorder and exclude operations.

## Light nodes

A phone is not a CometBFT node. It verifies headers with the `light` package, gets the snapshot and blocks from an anchor or a neighbor via its own protocol, checks the snapshot against AppHash and the blocks against the DataHash of verified headers, and applies the blocks itself. Deceiving a light node requires signatures of more than 2/3 of one anchor set. Memory: state and tail, no history.

## Performance

| What | Budget |
|---|---|
| Committing a change | one CometBFT block, about a second |
| Revocation reaching nodes | seconds |
| In-force rule | O(1): basis chain depth ≤ 3 |
| Era closure | O(facts and eras under it), bounded by the fact limit |
| Packet path | 0 allocations, O(1) in the filter |
| Idle | an empty block every 10 s; a freshness round every TTL/2 |
| Node start | about 6 sequential requests to the anchors to reach the verified head plus the replay of its own log when warm, about 10 plus one per 512 blocks with transactions when cold; empty blocks cost nothing |

## Open questions

- [ ] Single anchor for home: accept TTL = ∞ or run four.
- [ ] TTL vs. survivability: 5 minutes gives fast revocation, but if quorum is lost the network goes dark after 5 minutes.
- [ ] Orphan adoption window (draft — 7 days) and P (draft — 30 days).
- [ ] Changing the rules version via Regenesis or in place at a set height (like x/upgrade in Cosmos).
- [ ] Slack ε (draft — 30 s, below TTL/2), the anchors' clock error (draft — 10 s) and the block time tolerance for anchors in different countries; PBTS once a maintained CometBFT line ships it.

## Stages

1. A manually configured WireGuard prototype.
2. Core: the Quint fold model with mutants and scenarios, then the operation format, fold and CLI as a transcription of the model.
3. Anchors: ABCI application on CometBFT, validators from the state, state sync, freshness, Regenesis.
4. Agent on Linux and macOS (Windows later): light client, WireGuard configuration and filter from the state, peers, endpoints, NAT, UDP relay.
5. Gateways and exit, DNS, TLS of the anchors' services, relay over TCP.
6. Services and TLS for them.
7. Light node on iOS.
