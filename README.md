<picture><source media="(prefers-color-scheme: dark)" srcset="assets/brand/lockup-dark.svg"><img src="assets/brand/lockup.svg" alt="writ" width="172" height="64"></picture>

# writ

A WireGuard network where authority is held by signatures, not by a server. A few permanent anchors (CometBFT) order changes, and every node checks for itself that each change was authorized. Every fact in the network — node, pool, tag, Allow, Route — is in force only while the signed era it rests on is alive.

Status: architecture 2.85; the fold is checked against a Quint + TLC model, freshness, Regenesis, the data plane, pools and snapshot checking against their own Quint models; the Go core (fold, state, snapshot, access table, block fold, CLI with a local chain) is done; the anchor network (ABCI application on CometBFT v0.38, freshness, Regenesis) is done; the agent (follower, filter, wireguard-go tunnel with privilege separation, endpoints, NAT traversal, UDP relay, gateways, DNS) runs on Linux and macOS, and the iPhone app (`ios/`) and the Android app (`android/`) are clients; a device joins through an invitation and two codes, one typed into the inviting computer and one confirmed on the device (`docs/invite.md`). v1 runs with a single anchor or with several on separate hosts (`docs/running-anchors.md`; tested with one and with four); an anchor writes client snapshots, checks each as a client would and serves the checked ones, and a new agent, relay, pool member job or phone starts from one below its trusted block when an anchor serves one, and so does the CLI given a trusted block (`writ chain init -trust`), while without one it replays the chain from the genesis (`docs/architecture.md`, Stages).

- `docs/quickstart.md` — from nothing to one anchor, a Linux server and a Mac, with systemd and launchd units; `docs/architecture.md` — current architecture; `docs/operations.md` — operation format; `docs/state.md` — state, fold and AppHash; `docs/cli.md` — CLI and its files; `docs/running-anchors.md` — keeping a network of anchors on separate hosts healthy; `docs/anchor.md` — the anchor and its files. `docs/freshness.md` — freshness messages; `docs/regenesis.md` — the Regenesis record and procedure. `docs/agent.md` — the agent; `docs/relay.md` — the relay; `docs/invite.md` — inviting a device.
- `model/` — the fold, freshness, Regenesis, data plane, sparse replay, pool, snapshot and daily budget models and their checks.
- `codec/` — deterministic CBOR subset used for operations and state.
- `sig/` — signatures: Ed25519 (ZIP215) and P-256 (low-s).
- `op/`, `params/`, `state/`, `fold/`, `access/`, `snapshot/`, `merkle/` — operations, network parameters, state, fold, access table, snapshots, Merkle trees.
- `keyfile/`, `draft/`, `ledger/`, `cli/` (with `cli/config/`, `cli/queue/`, `cli/chain/`, `cli/qr/`, `cli/tint/`, `cli/gateway/`), `internal/osfile/` — key files, operation drafts, local chain, the CLI with its config, offline queue, RPC client, QR codes, colours and a gateway Mac's VPN routes, and owner-only files on Unix and Windows. `invite/` — the device invitation protocol; `cli/qr/` — the QR encoder for invitations in the terminal. The `writ` command lives in `cmd/writ`, which gives the CLI the agent's verifying follower.
- `genesis/` — the genesis file.
- `anchor/` — the anchor: ABCI application, snapshots, the `writ-anchor` command (`docs/anchor.md`); with `cmd/writ-anchor`, the only packages that import CometBFT outside tests.
- `cli/chain/` — RPC client the CLI uses to submit operations and to fetch the last block of a halted chain at a Regenesis.
- `fresh/` — the freshness round: saved round, time check, messages and quorum.
- `regen/` — the Regenesis record: signing, check, apply; the export of the state at H.
- `dataplane/` — a node's addresses and peers from the state and the access table.
- `filter/` — the receiver's packet filter: a flow table checked against the access table.
- `bench/` — benchmark baselines and the comparison script.

## Model

```sh
cd model
./setup.sh                                   # Quint, TLC, Apalache libraries; needs JDK 21
npx quint typecheck fold.qnt
npx quint test fold.qnt --main=clean         # scenarios and operator traces
npx quint test fold.qnt --main=mNoCascade    # a mutant must be caught
python3 mkfoldv.py                           # foldv.qnt is generated from fold.qnt
./tlcsim.sh cleanv 12 600 initS              # TLC random search: module, depth, seconds, start
./tlcsim.sh v_noCascade 12 60 init
npx quint test freshness.qnt --main=cleanf   # freshness rule: block time advance, reboots, halts
npx quint run freshness.qnt --main=cleanf --invariant=inv --max-steps=120 --n-threads=4 --backend=rust
npx quint test regenesis.qnt --main=cleanr   # Regenesis: switching at H, trusted headers
npx quint test budget.qnt --main=cleanb      # rules 2: daily budget of an era, size ceiling
./tlcsimb.sh budget.qnt cleanb 14 300 4      # TLC random search of a small model: file, module, depth, seconds, workers
./tlcsimb.sh budget.qnt mNoCap 14 120 4      # a mutant module (m*) passes only when inv is violated
python3 budgettraces.py                      # quint traces of budget.qnt for fold's TestBudgetTraces; --check: not stale
WRIT_DIFF_RULES=2 ./difftest.sh               # Go traces checked by fold.qnt, genesis at rules 0 (default), 1 or 2
```

`fold.qnt` is the model for the simulator and tests; `foldv.qnt` is its copy for TLC (`era`/`fact` defined everywhere, per-action `nondet`, three subjects, coarse time, `initS` start networks). `cleanv.qnt` and `v_*.qnt` are the clean model and the mutants of past findings, one module per file. In `freshness.qnt`, `regenesis.qnt` and `budget.qnt` the mutants are modules `m*` next to the clean ones.

## Code

`docs/packages.md` maps every package to its layer; `internal/layers` enforces it.

```sh
./check.sh            # gofmt, go vet on darwin and linux with every build tag set (windows without the agent packages and the phone libraries, android for the phone core when the NDK is installed), mutant patterns, the budget traces against budget.qnt, go test -short
./check.sh full       # the same without -short (CometBFT networks included), then ./check.sh stands when Docker is available
./check.sh stands     # Linux tests in Docker, below
bench/bench.sh codec          # compare against bench/baseline/codec.txt
bench/bench.sh codec save     # accept a new baseline
WRIT_BENCH_LIMIT=600 bench/bench.sh codec   # stop the run after 600 s (whole seconds, default 1200)
```

`./check.sh stands` (`check-stands.sh`) runs, in one privileged Linux container with 4 CPUs, what a Mac cannot: `unit` — `go test -short ./...` built and run on Linux as an unprivileged user; `live`, `stand`, `nat`, `snapstand` — the Linux tests of the files with that build tag (nftables, routes, TUN, anchors, agents and the CLI in network namespaces, NATs, snapshots), each package after the network and processes left by the one before are cleared. A tagged part passes only when every one of its tests passed and its test binaries exited 0: a skip, a skipped subtest, a failure or a test that did not run fails it. Every Test function in a file with a test tag (`live`, `stand`, `nat`, `snapstand`, `macstand`, `scale`) is either in a part or printed under "not run here" with the reason (macOS builds, `macstand`, `scale` measurements, a few manual tests); a build tag no part knows fails the run. The summary gives each part's counts; the run is "clean" only when every part ran and passed, and a run narrowed by the settings below ends "partial" with exit code 4 (`./check.sh full` ignores them). On Docker Desktop, whose VM reports the kernel clock unsynchronized (an anchor then refuses to answer for freshness), the container clears that flag of the VM kernel in a loop; on any other engine it does not. Settings: `WRIT_STANDS_PARTS` (a subset of `unit live stand nat snapstand`), `WRIT_STANDS_RUN` (only the tagged tests matching this extended regexp), `WRIT_STANDS_LIMIT` (seconds for the whole run; default the parts' limits + 900), `WRIT_STANDS_LOGS` (keep the logs there; by default a temporary directory, removed after a clean run), `WRIT_STANDS_CPUS`, `WRIT_STANDS_MEMORY`, `WRIT_STANDS_IMAGE`.

## CLI

```sh
go build -o writ ./cmd/writ
./writ key new root-key && ./writ key new anchor && ./writ key new alice
./writ dev init -root root-key -anchor anchor
./writ op grant -as root -subject alice -label alice -caps 'enroll:t1/*' -limit 2 -term 30d
./writ sign root:1 -key root-key && ./writ sign root:1 -key alice
./writ dev block && ./writ dev show
```

See `docs/cli.md` for the files and the commands.

## Local network

```sh
go build -o writ-anchor ./cmd/writ-anchor
./writ key new root-key
./writ chain genesis -root root-key -name home -out genesis.json
./writ-anchor testnet -genesis genesis.json -dir net -n 4
for i in 0 1 2 3; do ./writ-anchor run net/anchor-$i & done
./writ chain init -genesis net/anchor-0/config/genesis.json \
  -rpc https://127.0.0.1:26658,https://127.0.0.1:26661,https://127.0.0.1:26664,https://127.0.0.1:26667
./writ chain submit && ./writ chain show
```

A network of one owner can run a single anchor: `-n 1` and one `-rpc` address. That anchor is trusted entirely — it cannot grant rights or forge operations, but it can censor them, reorder them or withhold a revocation (`docs/architecture.md`); run at least four once other users join.

See `docs/anchor.md` for the anchor's files and settings.

## License

Apache License 2.0, see `LICENSE`.
