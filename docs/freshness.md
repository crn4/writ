# Freshness messages

The rule is in `docs/architecture.md`, "Freshness"; the model is `model/freshness.qnt`; the code is the package `fresh` (round logic and messages), `anchor/freshness.go` for the anchors' answers and `agent/follow` for the header check (`docs/agent.md`). All messages are deterministic CBOR.

```
Request  = [1, nonce(32)]
Response = [1, anchor(32), height, header hash(32), signature(64)]
signed   = "writ/fresh" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ header hash
```

`anchor` is the id of the anchor's freshness response key; `height` and `header hash` are those of the anchor's last committed block. A node sends a fresh random nonce to every anchor of its current set and keeps, per anchor, the responses whose signature verifies under that anchor's key and whose header the follower verifies at that height with that hash (it applies the blocks up to it, `docs/agent.md`). More than 2/3 of the set must be among them; the highest verified header is the round's head.

## Saved round

```
Saved = [2, height, block time, continuous clock, boot id(16), checked, wall]
```

`continuous clock` is in seconds of the device's continuous clock at the nonce of the saved round, `boot id` identifies the boot that clock belongs to, `checked` is set when the saved round passed the time check against an earlier one by the continuous clock, `wall` when it is the first round of a boot that may use the wall clock (the round saved before it was checked, or there was none). A saved round of version 1 (without `wall`) is read with `wall` unset. The node keeps it across restarts; freshness itself is not kept, so a restarted node is stale until its next round. A round passes when it has a quorum, its head is higher than the saved one or — on the same boot — is the saved head itself (the same height and block time), and — on the same boot — its block time is ahead of the saved one by at least the clock time between the two nonces minus the slack ε. The saved head therefore passes again only on the boot that saved it and only while at most ε of continuous clock has passed since the saved round's nonce: a restart within ε of the saved round does not wait for the next block, a reboot does. A passed round at least TTL/2 after the saved one replaces it; an earlier one does not; a passed round on another boot (or with nothing saved) replaces it and is saved unchecked. Freshness, until the nonce's clock time plus TTL, comes from a passed round on the same boot that replaces a saved round or is checked against a checked one (a round whose head is the saved head only until the saved round's clock time plus TTL: it restores the freshness the saved round gave, never extends it, and the next round is due TTL/2 after the saved one), or from a passed round on another boot (or with nothing saved) whose block time is at least the device's wall clock at the nonce minus ε and at least the saved round's block time, provided the saved round is checked or there is none (that round is saved with `wall`), or from a passed round on the same boot, against an unchecked saved round with `wall`, that passes the same wall-clock check — then only until the saved round's clock time plus TTL, and the next round is due once the saved round can be replaced (TTL/2 after it) instead of TTL/2 after this one. A passed round that leaves the node stale while the saved round is unchecked counts as failed and is retried at the next block. So a node is fresh on its first round on a live chain after a first start, a reboot or a restart; after a reboot that follows an unchecked round, or with a wall clock more than ε ahead, freshness waits for the round that replaces the saved one. Clock times and the wall clock are read when the nonce is sent, not when the replies arrive.

The boot id is `/proc/sys/kernel/random/boot_id` on Linux and `kern.bootsessionuuid` on macOS. Where the sandbox does not allow reading `kern.bootsessionuuid` (the iOS Packet Tunnel extension), it is derived from `kern.boottime`, read once per process. `kern.boottime` changes at every boot, but also when the wall clock is stepped; a process started after such a step sees a new boot id and takes the path of a reboot. iOS steps the clock on its own and often (network time corrections), so an extension that starts after a step is the common case on a phone, not an exception: its first round is granted against the wall clock, the same single grant, bounded by one TTL, as after a reboot. So on iOS, whoever can step the phone's wall clock back and also has a quorum serve an old head gets one round granted against the wall clock without a reboot — the same single grant, bounded by one TTL, that a reboot allows (see the residual risks in the architecture), and with a single trusted anchor it needs that anchor's cooperation.

## Header check

Headers are checked by the node's follower (`follow.Pinned`, `docs/agent.md`) with a trusting period P, a per-call timeout and a bound on clock drift; the anchor's tests check the same answers with the CometBFT light client (`anchor.LightCheck`). The follower is given as `now` the saved round's block time plus the continuous-clock time since its nonce when the saved round is checked and of this boot: `now` only bounds how far into the future a header may be. While the saved round is of this boot but unchecked, `now` is the later of that projection and the device's wall clock: an unchecked round may carry an old block time (the first block after the anchors restart), and `now` projected from it alone would refuse the chain's current headers as from the future, while the wall clock alone would do the same when it is behind real time by more than the drift bound. Otherwise — nothing saved (before the first round, or when the saved round is damaged; the node then starts as on a first start) or a saved round of another boot — the wall clock is used, but not earlier than the saved round's block time. A trusted header or a ledger older than P makes the follower refuse, and the node stays stale until a human hands it a new trusted header (`docs/architecture.md`, Freshness).


## Pulse (version 2)

```
Request  = [2, nonce(32)]
Pulse    = [2, height, header hash(32), [[anchor(32), T, signature(64)], ...]]
Answer   = [2, anchor(32), Pulse, A, signature(64)]
pulse    = "writ/pulse" 0x00 ‖ bytes(ChainID) ‖ uint(height) ‖ header hash ‖ uint(T)
answer   = "writ/fresh-answer" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ SHA-256(Pulse) ‖ uint(A)
```

A pulse lists one signature per anchor, at most 1024, in ascending order of the anchor's key id; T and A are whole seconds of the signing anchor's monotone clock. The rule a node applies to answers is in `docs/architecture.md`, "Freshness"; in v1 an anchor's pulse carries its own signature only. Version 1 requests are still answered as above until every node uses version 2.
