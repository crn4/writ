# Package map

Every Go package of the module, by layer. `internal/layers` (a test, so part of `./check.sh`) checks, for the code built on darwin, linux, android, ios and windows for arm64 with cgo and the build tags `live`, `stand`, `nat`, `macstand`, `snapstand`, `retainshort` and `standunchecked`, and again for darwin and linux with `testrulesnext` and with `race` (test files count only for the rule on modules outside the standard library): every package is listed here, every listed package exists, and every package imported from this module is listed; a package imports only packages of its own layer or of a lower one; the core (layer 1) is exactly the fold and what it imports, imports nothing outside the core and only an allowed set of standard and crypto packages; only the `writ` command and `agent/clichain` use the CLI's packages, and only the `writ` command uses `agent/clichain`; only the anchor (`anchor/…` and `cmd/writ-anchor`) uses CometBFT, and only the anchor and test helpers use the anchor's packages; WireGuard is used from layer 6 up; layers 0 to 5 and the test helpers `internal/opgen`, `internal/tmpbin`, `internal/layers` and `roster/rostertest` import, in their code and in their tests, besides the standard library, only filippo.io/edwards25519, ed25519consensus, curve25519-voi, golang.org/x/crypto and golang.org/x/sys (the tests of `follow` also use CometBFT, to build the blocks they check); test helpers are imported by no package outside layer 8. It also checks that no file (test files and layer 8 aside) outside `anchortls/client.go` (and `anchor/service.go`: the anchor's local RPC proxy and its CometBFT RPC client to other anchors, which refuses any answer other than 200) builds an HTTP client, a transport or a redirect policy, or uses the default ones, and that none imports `net/http` under another name: every client to an anchor comes from `anchortls.NewClient`, which never follows a redirect and bounds response headers; that a node's transport to an anchor checks certificates on the gate's clock (only the snapshot transport takes the wall clock); and that the relay links no node plan (`agent/nodeplan`, `filter`, `dns`, `agent/members`, `intro`). A change in the core goes through the full check (model, mutants, differential test).

## 0. Base

| Package | Purpose |
|---|---|
| `internal/osfile` | atomic file writes, directory sync, private-file checks, locks |

## 1. Core

| Package | Purpose |
|---|---|
| `codec` | the canonical binary encoding |
| `sig` | signature algorithms and batch verification |
| `merkle` | the hash tree over facts |
| `params` | network parameters and address rules |
| `op` | operations, envelopes and their encoding |
| `state` | the network state, its journal and rollback |
| `access` | the access table built from the state |
| `authz` | rights and limits of authors |
| `fold` | applying blocks of operations to the state |

## 2. Ledger

| Package | Purpose |
|---|---|
| `genesis` | the genesis file |
| `regen` | the Regenesis record |
| `regenfile` | Regenesis export files |
| `block` | CometBFT headers and commits checked without CometBFT |
| `snapshot` | client snapshots: format, building, checking |
| `snapstart` | fetching blocks and snapshots from anchors |
| `ledger` | the block log on disk |

## 3. Policy

| Package | Purpose |
|---|---|
| `prefix` | prefix trees |
| `dataplane` | a node's view of the data plane from the state |
| `filter` | the packet filter |
| `dns` | DNS answers from the state |
| `nodes` | the directory of nodes for anchors and relays |

## 4. Protocol

| Package | Purpose |
|---|---|
| `keyfile` | sealed key files |
| `fresh` | anchor pulses and the freshness rule |
| `delegation` | delegations to pool members |
| `draft` | operation drafts to be signed |
| `endpoint` | node endpoint records |
| `intro` | pool member introductions |
| `relay` | the relay's packet format |
| `probe` | address probes |
| `anchortls` | anchor certificates, TLS pinning, and the only HTTP clients to anchors |
| `roster` | which anchors a client asks |
| `gate` | the freshness gate |
| `follow` | following the chain from anchors |
| `bundle` | the network package a device joins with |
| `invite` | invitations |
| `invite/mailbox` | the anchor mailbox client |
| `optext` | operations as text |

## 5. Command line

| Package | Purpose |
|---|---|
| `cli/chain` | CometBFT RPC client of the CLI |
| `cli/config` | the CLI configuration |
| `cli/gateway` | a gateway Mac's VPN routes and resolvers from `netstat`, `ifconfig` and `scutil`, and the Route proposed from them |
| `cli/queue` | the queue of drafts |
| `cli/qr` | QR codes |
| `cli/tint` | terminal colours |
| `cli` | the `writ` commands |

## 6. Applications

| Package | Purpose |
|---|---|
| `agent/buildinfo` | the build's revision |
| `agent/clock` | continuous clock and boot identity |
| `agent/config` | the agent's configuration |
| `agent/control` | the control socket |
| `agent/bound` | binding sockets to interfaces |
| `agent/netcfg` | socket options, listeners and interface addresses |
| `agent/netwatch` | network change events |
| `agent/nft` | nftables (Linux) |
| `agent/pf` | pf (macOS) |
| `agent/rtnl` | rtnetlink (Linux) |
| `agent/rtsock` | routing sockets (macOS) |
| `agent/privsep` | privilege separation between the root parent and the agent |
| `agent/clientroute` | client routes through gateways |
| `agent/forwarding` | gateway forwarding |
| `agent/resolver` | the system resolver configuration |
| `agent/routes` | the chosen routes file |
| `agent/keys` | node and WireGuard keys |
| `agent/chain` | a node's chain: the start from a snapshot and the live follower, roster and freshness gate the agent, the relay and the phone share |
| `agent/clichain` | the CLI's chain |
| `agent/tunnel` | the WireGuard tunnel |
| `agent/reflex` | the bind that reaches peers through relays |
| `agent/reach` | finding peers' endpoints |
| `agent/member` | pool member mode |
| `agent/members` | pool members as seen by a node |
| `agent/peerview` | peers as shown to users |
| `agent/dnsd` | the node's DNS service |
| `agent/daemon` | the main loop shared by the agent, the phone and the relay (step, freshness round, install) |
| `agent/nodeplan` | a node's plan from the ledger (data plane, filter policy, names, routes) |
| `agent/statusd` | the status socket |
| `agent/run` | the agent |
| `agent/relayd` | the relay |
| `agent/join` | joining a network with an invitation |
| `agent/mobile` | the phone core |
| `agent/mobile/bridge` | the phone core's bridge for the iOS and Android shells |
| `anchor/cmtblock` | CometBFT headers and commits in the form of `block` |
| `anchor` | the anchor |
| `anchor/limit` | the anchor service's limits on connections and requests per source |

## 7. Commands

| Package | Purpose |
|---|---|
| `cmd/writ` | `writ` |
| `cmd/writ-agent` | `writ-agent` |
| `cmd/writ-relay` | `writ-relay` |
| `cmd/writ-ios` | the iOS core library |
| `cmd/writ-android` | the Android core library |
| `cmd/writ-anchor` | `writ-anchor` |

## 8. Test helpers

| Package | Purpose |
|---|---|
| `internal/opgen` | operation scenarios for tests |
| `internal/tmpbin` | building binaries for tests |
| `internal/proctest` | free port ranges and parent-bound anchor processes for tests |
| `internal/testwall` | a wall clock for tests that steps ahead on every read |
| `internal/layers` | the checks of this map, of the anchor clients and of what the relay links |
| `agent/nft/nfttest` | nftables test helpers |
| `roster/rostertest` | roster test helpers |
| `agent/join/jointest` | join test helpers |
| `anchor/anchortest` | anchor networks for tests, and anchors in network namespaces for stands |
