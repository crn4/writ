# writ

A WireGuard network where authority is held by signatures, not by a server. A few permanent anchors (CometBFT) order changes, and every node checks for itself that each change was authorized. Every fact in the network — node, tag, Allow, Route, invite — is in force only while the signed era it rests on is alive.

Status: architecture 2.21; the fold is checked against a Quint + TLC model; the Go core (fold, state, snapshot, access table, block fold, CLI with a local chain) is in progress, anchors and agents are next.

- `docs/architecture.md` — current architecture; `docs/operations.md` — operation format; `docs/state.md` — state, fold and AppHash; `docs/cli.md` — CLI and its files.
- `model/` — the fold model and its checks.
- `codec/` — deterministic CBOR subset used for operations and state.
- `sig/` — signatures: Ed25519 (ZIP215) and P-256 (low-s).
- `op/`, `params/`, `state/`, `fold/`, `access/`, `snapshot/`, `merkle/` — operations, network parameters, state, fold, access table, snapshots, Merkle trees.
- `keyfile/`, `config/`, `draft/`, `queue/`, `ledger/`, `cli/`, `cmd/writ/`, `internal/osfile/` — key files, config, operation drafts, offline queue, local chain, the CLI and owner-only files on Unix and Windows.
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
```

`fold.qnt` is the model for the simulator and tests; `foldv.qnt` is its copy for TLC (`era`/`fact` defined everywhere, per-action `nondet`, three subjects, coarse time, `initS` start networks). `cleanv.qnt` and `v_*.qnt` are the clean model and the mutants of past findings, one module per file.

## Code

```sh
go test ./...
bench/bench.sh codec          # compare against bench/baseline/codec.txt
bench/bench.sh codec save     # accept a new baseline
```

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
