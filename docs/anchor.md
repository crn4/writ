# writ anchor

An anchor is a CometBFT validator running the writ application in the same process (`anchor/`, a module of its own; the core never imports CometBFT). Build it with `cd anchor && go build ./cmd/writ-anchor`.

```
writ-anchor run HOME
writ-anchor testnet -genesis FILE -dir DIR [-n 4] [-host 127.0.0.1] [-port 26656]
writ-anchor export HOME -out FILE
writ-anchor keys -dir DIR [-n 4]
writ-anchor regenesis -record FILE -export FILE -dir DIR [-old HOME,...] [-n 4] [-host 127.0.0.1] [-port 26656]
```

`export`, `keys` and `regenesis` are the anchor side of Regenesis (`docs/regenesis.md`).

`testnet` takes a writ genesis (`writ chain genesis`; its anchors are replaced), creates `n` anchor homes under the absolute form of DIR with validator, node and freshness keys (generated, or kept when the files are already there; `keys` does only this step), adds the anchors to the genesis and writes the CometBFT genesis with the writ genesis as its app state. Anchor `i` listens on `port+3i` (p2p), `port+3i+1` (RPC) and `port+3i+2` (freshness).

## Freshness

An anchor with a `freshness.key` answers freshness requests at `POST /fresh` on the `fresh` address (`docs/freshness.md`): it signs the nonce and the hash of its last committed block. A node that is not an anchor (a state-sync follower) may run without the key and answers none; a node whose validator key is in the anchor set refuses to start without it — the set of its newest snapshot, or of the genesis when it has none (for a chain started by Regenesis, the set of the record in the genesis), so a removed anchor that erased its key starts, and an anchor added after the newest snapshot is checked from its next snapshot on. Once caught up with the chain, the anchor logs a clock alarm, at most once per `clock_alarm_seconds`, when a block's time is more than that away from its clock.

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
| `p2p`, `rpc`, `fresh` | `tcp://0.0.0.0:26656`, `tcp://127.0.0.1:26657`, `tcp://0.0.0.0:26660` | listen addresses |
| `clock_alarm_seconds` | 30 | log an alarm when block time and the anchor's clock differ by more |
| `fresh_timeout_ms` | 5000 | read and write timeout of a freshness request |
| `peers` | — | persistent peers, `ID@host:port` |
| `local_peers` | false | allow several peers on one IP address (local networks) |
| `empty_blocks_seconds` | 10 | empty block interval when idle; 0 makes empty blocks without a pause |
| `commit_timeout_ms` | 1000 | CometBFT commit timeout |
| `sig_cache_log` | 16 | signature cache of 2^k entries (k ≤ 24) |
| `app.dir` | `HOME/writ` | snapshot directory (absolute) |
| `app.snapshot_interval` | 1000 | blocks between snapshots |
| `app.snapshot_keep` | 3 | snapshots kept |
| `app.chunk_log` | 10 | records per snapshot chunk, 2^k (k ≤ 14); lowered when a chunk would exceed `chunk_bytes` |
| `app.retain_seconds` | 2592000 | blocks younger than this (P) are never pruned |
| `app.chunk_bytes` | 15728640 | largest snapshot chunk, below CometBFT's 16 000 000-byte message; keep it the same on all anchors |
| `app.block_time_tolerance_seconds` | 60 | refuse a proposal whose time is more than this ahead of the anchor's clock |
| `app.halt_height` | 0 | refuse every proposal above this height, propose none and stop rather than apply a block above it (0: none); an anchor of the old set keeps serving the old chain up to H after Regenesis with `halt_height` H |
| `state_sync` | — | join by state sync: `rpc_servers` (at least two), `trust_height`, `trust_hash`, `trust_period_seconds`, `discovery_seconds` |

The transaction index is off; the anchor needs none.
