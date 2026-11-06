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
Saved = [1, height, block time, continuous clock, boot id(16), checked]
```

`continuous clock` is in seconds of the device's continuous clock at the nonce of the saved round, `boot id` identifies the boot that clock belongs to, `checked` is set when the saved round passed the time check against an earlier one by the continuous clock. The node keeps it across restarts; freshness itself is not kept, so a restarted node is stale until its next round. A round passes when it has a quorum, its head is higher than the saved one and — on the same boot — its block time is ahead of the saved one by at least the clock time between the two nonces minus the slack ε. A passed round at least TTL/2 after the saved one replaces it; an earlier one does not; a passed round on another boot (or with nothing saved) replaces it and is saved unchecked. Freshness, until the nonce's clock time plus TTL, comes from a passed round on the same boot that replaces a saved round or is checked against a checked one, or from a passed round on another boot (or with nothing saved) whose block time is at least the device's wall clock at the nonce minus ε and at least the saved round's block time, provided the saved round is checked or there is none. So a node is fresh on its first round after a first start or a reboot; after a reboot that follows a wall-checked round before any replacement, or with a wall clock more than ε ahead, the first round only becomes the saved round and freshness waits for the round that replaces it. Clock times and the wall clock are read when the nonce is sent, not when the replies arrive.

## Header check

Headers are checked by the CometBFT light client (`anchor.LightCheck`) with trust level 2/3, a trusting period P, a per-call timeout and a bound on clock drift. The light client is given as `now` the saved round's block time plus the continuous-clock time since its nonce: `now` only bounds how far into the future a header may be, so it needs no wall clock; when nothing is saved (before the first round, or when the saved round is damaged; the node then starts as on a first start), the device's wall clock is used, and after a reboot the wall clock but not earlier than the saved round's block time. A trusted header older than P makes the light client refuse, and the node stays stale until a human hands it a new trusted header (`docs/architecture.md`, Freshness).

