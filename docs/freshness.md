# Freshness messages

The rule is in `docs/architecture.md`, "Freshness"; the models are `model/pulse.qnt` and `model/anchorpulse.qnt`; the code is the package `fresh` (the rule and the messages), `anchor/pulse.go` and `anchor/freshness.go` for the anchors' pulse and answers, `gate` for the round and `follow` for the header check (`docs/agent.md`). All messages are deterministic CBOR.

## Saved state

```
State = [3, boot id(16), [[anchor(32), continuous clock], ...], Reference, [granted, height, pulse time, Reference, continuous clock]]
Reference = [ok, negative, |offset|, continuous clock, boot id(16)]
```

The node's rule state (`fresh.Rule`): the boot it belongs to, the last counted answer of each anchor by the continuous clock (kept for the window W), the reference (the offset `pulse time − continuous clock` of the answer that set it, with its clock reading and boot) and the last grant (the head and pulse time it accepted, the reference it was granted with, and the continuous clock at the round). The counted answers and the reference are dropped when the boot id changes; the grant is kept across reboots and is the base of the trusting period P. The file is written atomically after every round that changed it; a file that does not decode, such as one of an earlier version, is treated as empty.

The continuous clock of an answer is read when its nonce is sent and again as soon as the answer arrives, before its head is checked; an answer whose two readings, whole seconds, differ by more than the request timeout rounded up to whole seconds plus 1 s (so a counted answer took less than the rounded timeout plus 2 s), as when the device slept while the request was in flight, is not counted and leaves the state untouched, since its offset would be too high by the time asleep and the reference, which only rises, would then refuse every honest answer.

## Header check

The follower checks a header's time against the node's `now`: the projection of the boot's last grant by the continuous clock, and before the boot's first grant the time of the pulse whose head is being checked, for that check only. The same time checks the expiry of an anchor's TLS binding (`docs/agent.md`). The device's wall clock takes no part, with one exception: the snapshot transport (a start from a snapshot, before the node has any ledger or beside a ledger below a new trusted block); a start from a snapshot judges the age of its trusted block (against the trusting period) and refuses headers ahead of now by the wall clock, the assumption a light client makes at its first start; a wrong clock there only makes the node replay from the genesis or keep its old ledger, and once the new ledger is in place the follower judges time by the gate again, so a clock set back that let an old trusted block in is refused at the first round.

## Pulse (version 2)

```
Request  = [2, nonce(32)]          (a node; [3, nonce] from another anchor; no other version is answered)
Pulse    = [2, height, header hash(32), [[anchor(32), T, signature(64)], ...]]
Answer   = [2, anchor(32), Pulse, A, signature(64)]
pulse    = "writ/pulse" 0x00 ‖ bytes(ChainID) ‖ uint(height) ‖ header hash ‖ uint(T)
answer   = "writ/fresh-answer" 0x00 ‖ bytes(ChainID) ‖ nonce ‖ SHA-256(Pulse) ‖ uint(A)
```

A pulse lists one signature per anchor, at most 1024, in ascending order of the anchor's key id; T and A are whole seconds of the signing anchor's monotone clock. The rule a node applies to answers is in `docs/architecture.md`, "Freshness"; with a single anchor the pulse carries its own signature only. A version 3 request, sent by another anchor, is answered with the anchor's current certificate whether or not it holds signatures of more than 2/3 of the set; a version 2 request gets the current certificate once it does, and the last one that did before that, and 503 when that certificate's pulse time is more than 20 s (a node's default LAG) behind the anchor's clock.
