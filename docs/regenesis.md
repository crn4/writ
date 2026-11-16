# Regenesis

The rule is in `docs/architecture.md`, "Anchors and root"; the model is `model/regenesis.qnt`; the code is the package `regen` (record, check, apply), `anchor/regenesis.go` (export, genesis of the new chain, InitChain) and `cli/regen.go`.

```
Record = [[1, number, bytes(ChainID), app_version, [Anchor] set, H, header hash(32), AppHash(32), genesis_time], [[root index, signature]]]
signed = "writ/regenesis" 0x00 ‖ the first element
Export = [1, header hash(32), snapshot file]
app_state of the new chain = {"regenesis": Record, "state": File after H}
File   = [1, height, block time, AppHash(32), Meta, [chunk]]
```

A record is valid against the state after H when its number is the state's Regenesis number + 1, its AppHash is the state's, the new ChainID is not empty, not longer than allowed and not the old one, genesis_time is not before the time of H, the anchor set is not empty, has no repeated validator or freshness key, and every freshness key is either new or the key of an anchor of the current set with the same validator and the same address (or none), anchors carry addresses only when its app version is 1 or above, every address passes the rule of anchor addresses (`architecture.md`, Anchors and root) and no two anchors share one, its app version is the rules version at the time of H (only an Upgrade changes the rules; `writ regen draft` takes it from the state), and the root keys sign it by threshold. Applying it sets the ChainID, the app version and the anchor set (its anchors join with since 0), cancels an Upgrade still pending at H and adds one to the Regenesis number; the AppHash after that is the genesis AppHash of the new chain.

## Procedure

In v1 only the anchors and the CLI follow a Regenesis. The agent, the relay, pool members and the phone accept only a writ genesis and refuse the genesis of a chain started by Regenesis, so they cannot be started on it, and those on the old chain go stale once it halts; `writ chain bundle` refuses a home on such a chain. In v1 the loss of a third or more of the anchors (the anchor, with one; two, with four) therefore means a new network, and the home of a single anchor is backed up, since step 1 needs it (`docs/quickstart.md`, "Back up").

1. The surviving anchors stop, or are restarted with `app.halt_height` H in `node.json` so that they keep serving the old chain up to H and never vote past it. `writ-anchor export HOME -out FILE` on each replays its blocks from the newest snapshot and writes the state after its last block H with that block's hash; the exports must agree.
2. The new anchors make their keys: `writ-anchor keys -dir DIR -n N` prints `VALIDATOR:FRESHNESS` and the node ID for each home; a surviving anchor keeps its validator and freshness keys by copying `config/priv_validator_key.json` and `freshness.key` into its new home first, but not its signing state.
3. `writ regen draft -export FILE -chain ID -anchors SPECS [-time UNIX] -out RECORD` builds the record and checks everything but the signatures; each holder of a root key runs `writ regen sign RECORD -key NAME` in a home that follows the chain (the index of the key is taken from its root set).
4. `writ-anchor regenesis -record RECORD -export FILE -dir DIR [-old HOME,...] -n N` checks the record against the export, checks that each surviving home named in `-old` has the same state and header at H, that the keys of every new home are the record's anchor set and that no new home has signed on a chain, and writes the CometBFT genesis of the new chain (initial height H + 1, genesis_time from the record, the anchors as validators, the record and the state after H as `app_state`); InitChain checks the record again, applies it and starts the chain.
5. The old anchors keep serving the old chain up to H. A home following the old chain switches with `writ chain regenesis -record RECORD -rpc URLS` (every anchor of the new chain; with a third of them or fewer every command that signs refuses, `docs/cli.md`): it checks the root signatures first, applies block H if it is one block short (fetched from the first old anchor that answers) and requires the record's AppHash after it, checks the whole record against its own state and time of H, applies it, builds the new chain directory beside the old one, keeps the old chain in `chain.N` and follows the new chain from H + 1, trusting block H + 1 once more than 2/3 of the record's anchors signed it and its AppHash is the state after the record (`docs/cli.md`, "Chain"); a crash between the two renames leaves `chain.N` and a complete `chain.new`, and renaming `chain.new` to `chain` finishes the switch. A home past H is refused: it needs a trusted header from a human, for which there is no command yet.
6. A new home joins with `writ chain init -genesis genesis.json -rpc URLS` on the genesis of the new chain: it checks the record against the state in `app_state`, starts from it and trusts block H + 1 in the same way. A `-trust` block must be above H, or the command refuses: a home whose base is already at H would take a trusted block at or below it without checking it.

## Trust

The root keys that check a record are those of the state the record names by its AppHash. A home that has its own state at H (a surviving anchor with `-old`, a home that switches) checks the record against that state; a new anchor or a new home trusts the files it is given, as it trusts a genesis file. The time of H in an export is not authenticated: it only bounds genesis_time for the anchors, and every switching home checks genesis_time against its own time of H.
