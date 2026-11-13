# Freshness messages

The rule is in `docs/architecture.md`, "Freshness"; the model is `model/freshness.qnt`; the code is the package `fresh` (round logic and messages), `anchor/freshness.go` for the anchors' answers and `agent/follow` for the header check (`docs/agent.md`). All messages are deterministic CBOR.

```
Request  = [1, nonce(32)]
Response = [1, anchor(32), height, header hash(32), signature(64)]
signed   = "writ/fresh" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ header hash
```

`anchor` is the id of the anchor's freshness response key; `height` and `header hash` are those of the anchor's last committed block. A node sends a fresh random nonce to every anchor of its current set and keeps, per anchor, the responses whose signature verifies under that anchor's key and whose header the follower verifies at that height with that hash (it applies the blocks up to it, `docs/agent.md`). More than 2/3 of the set must be among them; the highest verified header is the round's head.

## Saved state

```
State = [3, boot id(16), [[anchor(32), continuous clock], ...], Reference, [granted, height, pulse time, Reference, continuous clock]]
Reference = [ok, negative, |offset|, continuous clock, boot id(16)]
```

The node's rule state (`fresh.Rule`): the boot it belongs to, the last counted answer of each anchor by the continuous clock (kept for the window W), the reference (the offset `pulse time − continuous clock` of the answer that set it, with its clock reading and boot) and the last grant (the head and pulse time it accepted, the reference it was granted with, and the continuous clock at the round). The counted answers and the reference are dropped when the boot id changes; the grant is kept across reboots and is the base of the trusting period P. The file is written atomically after every round that changed it; a file that does not decode, such as one of an earlier version, is treated as empty.

## Header check

The follower checks a header's time against the node's `now`: the projection of the boot's last grant by the continuous clock, and before the boot's first grant the time of the pulse whose head is being checked, for that check only. The device's wall clock takes no part.

## Pulse (version 2)

```
Request  = [2, nonce(32)]          (a node; [3, nonce] from another anchor)
Pulse    = [2, height, header hash(32), [[anchor(32), T, signature(64)], ...]]
Answer   = [2, anchor(32), Pulse, A, signature(64)]
pulse    = "writ/pulse" 0x00 ‖ bytes(ChainID) ‖ uint(height) ‖ header hash ‖ uint(T)
answer   = "writ/fresh-answer" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ SHA-256(Pulse) ‖ uint(A)
```

A pulse lists one signature per anchor, at most 1024, in ascending order of the anchor's key id; T and A are whole seconds of the signing anchor's monotone clock. The rule a node applies to answers is in `docs/architecture.md`, "Freshness"; in v1 an anchor's pulse carries its own signature only. A version 3 request, sent by another anchor, is answered with the anchor's current certificate whether or not it holds signatures of more than 2/3 of the set; a version 2 request gets the current certificate once it does, and the last one that did before that. Version 1 requests are still answered as above until every node uses version 2.
