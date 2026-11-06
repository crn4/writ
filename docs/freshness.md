# Freshness messages

The rule is in `docs/architecture.md`, "Freshness"; the model is `model/freshness.qnt`; the code is the package `fresh` (round logic and messages) and, for anchors and header checks, `anchor/` (`freshness.go`, `light.go`). All messages are deterministic CBOR.

```
Request  = [1, nonce(32)]
Response = [1, anchor(32), height, header hash(32), signature(64)]
signed   = "writ/fresh" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ header hash
```

`anchor` is the id of the anchor's freshness response key; `height` and `header hash` are those of the anchor's last committed block. A node sends a fresh random nonce to every anchor of its current set and keeps, per anchor, the responses whose signature verifies under that anchor's key and whose header the light client verifies at that height with that hash. More than 2/3 of the set must be among them; the highest verified header is the round's head.

## Saved round

```
Saved = [2, height, block time, continuous clock, boot id(16), checked, wall]
```

`continuous clock` is in seconds of the device's continuous clock at the nonce of the saved round, `boot id` identifies the boot that clock belongs to, `checked` is set when the saved round passed the time check against an earlier one by the continuous clock, `wall` when it is the first round of a boot that may use the wall clock (the round saved before it was checked, or there was none). A saved round of version 1 (without `wall`) is read with `wall` unset. The node keeps it across restarts; freshness itself is not kept, so a restarted node is stale until its next round. A round passes when it has a quorum, its head is higher than the saved one and — on the same boot — its block time is ahead of the saved one by at least the clock time between the two nonces minus the slack ε. A passed round at least TTL/2 after the saved one replaces it; an earlier one does not; a passed round on another boot (or with nothing saved) replaces it and is saved unchecked. Freshness, until the nonce's clock time plus TTL, comes from a passed round on the same boot that replaces a saved round or is checked against a checked one, or from a passed round on another boot (or with nothing saved) whose block time is at least the device's wall clock at the nonce minus ε and at least the saved round's block time, provided the saved round is checked or there is none (that round is saved with `wall`), or from a passed round on the same boot, against an unchecked saved round with `wall`, that passes the same wall-clock check — then only until the saved round's clock time plus TTL, and the next round is due once the saved round can be replaced (TTL/2 after it) instead of TTL/2 after this one. A passed round that leaves the node stale while the saved round is unchecked counts as failed and is retried at the next block. So a node is fresh on its first round on a live chain after a first start, a reboot or a restart; after a reboot that follows an unchecked round, or with a wall clock more than ε ahead, freshness waits for the round that replaces the saved one. Clock times and the wall clock are read when the nonce is sent, not when the replies arrive.

The boot id is `/proc/sys/kernel/random/boot_id` on Linux and `kern.bootsessionuuid` on macOS. Where the sandbox does not allow reading `kern.bootsessionuuid` (the iOS Packet Tunnel extension), it is derived from `kern.boottime`, read once per process. `kern.boottime` changes at every boot, but also when the wall clock is stepped; a process started after such a step sees a new boot id and takes the path of a reboot. So on iOS, whoever can step the phone's wall clock back and also has a quorum serve an old head gets one round granted against the wall clock without a reboot — the same single grant, bounded by one TTL, that a reboot allows (see the residual risks in the architecture), and with a single trusted anchor it needs that anchor's cooperation.

## Header check

Headers are checked by the CometBFT light client (`anchor.LightCheck`) with trust level 2/3, a trusting period P, a per-call timeout and a bound on clock drift. The light client is given as `now` the saved round's block time plus the continuous-clock time since its nonce when the saved round is checked and of this boot: `now` only bounds how far into the future a header may be. While the saved round is of this boot but unchecked, `now` is the later of that projection and the device's wall clock: an unchecked round may carry an old block time (the first block after the anchors restart), and `now` projected from it alone would refuse the chain's current headers as from the future, while the wall clock alone would do the same when it is behind real time by more than the drift bound. Otherwise — nothing saved (before the first round, or when the saved round is damaged; the node then starts as on a first start) or a saved round of another boot — the wall clock is used, but not earlier than the saved round's block time. A trusted header older than P makes the light client refuse, and the node stays stale until a human hands it a new trusted header (`docs/architecture.md`, Freshness).

