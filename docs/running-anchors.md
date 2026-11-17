# Running anchors

How to keep a network of anchors on separate hosts healthy: hosts, ports, clocks, backups, health checks, peer changes, upgrades and the risks that remain. Setting the network up is in `docs/anchor.md` (keys, genesis, `writ-anchor init`); the anchor's configuration is in `docs/anchor.md`, "node.json"; relays in `docs/relay.md`.

A network of n anchors keeps working with f = ⌊(n−1)/3⌋ of them down or lying: with 4 anchors, one. Every rule below exists to keep the others from failing at the same time.

## Hosts

- A virtual machine (KVM or similar) or bare metal, with its own kernel. The anchor reads the kernel's clock status (`adjtimex`); in a container that status belongs to the host, which the anchor's owner does not control.
- 1–2 vCPU, 2 GB RAM, a public IPv4 address. Disk grows with the chain (`docs/anchor.md`, "node.json", the last paragraphs).
- Different providers and regions where possible: anchors that share a provider fail together when it does.
- One anchor per home, one home per anchor key. A host may run anchors of several networks, each in its own home, with its own ports and its own systemd unit.

## Ports

| What | Default | Open to |
| --- | --- | --- |
| p2p (`p2p`) | TCP 26656 | the other anchors of the network only |
| CometBFT RPC (`rpc`) | TCP 127.0.0.1:26657 | nobody: loopback only (`writ-anchor init` refuses anything else) |
| TLS service (`service`) | TCP 26660 | everyone: nodes, phones, relays, the CLI and the other anchors' pulse exchange |
| reflector (`reflect`) | UDP 26660 | everyone |
| relay (`relay.listen` in `relay.json`) | UDP 26662 | everyone |

The anchor filters p2p connections itself, in both directions: it admits a connection only from and to the IP addresses of the anchors of its set (the set after its last block and the one before it, each anchor's endpoint as written in the state) and of its `peers`, and then only the node IDs of those anchors and peers; an anchor about to be added is admitted from the moment `POST /introduce` (`docs/anchor.md`) accepts its signed AnchorSet until that operation's NotAfter, so it can catch up before the operation is sent; introductions are kept in memory only, so a restart of the anchor drops them and the newcomer is introduced again. The filter decides when a connection opens: an open connection is not cut when its introduction expires or when its anchor leaves the set; it stays until it breaks, and the filter refuses the new connection after that. Nobody dials a newcomer, so its `peers` must name at least one anchor of the current set. The filter compares the address the connection comes from, so on an anchor whose address is in the state the outbound p2p connections must leave from that address: no VPN client, no policy routing or second address the kernel could pick as the source for the other anchors, and on IPv6 no temporary (privacy) addresses on that interface. Run one anchor per IP address: CometBFT accepts one peer per IP. The chain refuses an AnchorSet that leaves two anchors with an address in the state on one IP, whatever their ports, or with one node ID; an anchor without an address in the state (a genesis anchor, one added under rules 0 or one a Regenesis record names without an address) is not compared, so `writ-anchor init -join` refuses an endpoint at the IP of one of its `peers` (which list the whole set, the genesis anchors included) and `writ anchor add` refuses one at the IP of a URL in `rpc` of `chain.json` while an anchor of the set has no address (IP literals only; host names are not resolved). To replace an anchor on the same IP, remove the old one first and add the new one second; the removed anchor runs until it exits two blocks after its removal (H + 2), so a newcomer started meanwhile runs beside it from one IP and connects once it has exited. The rule also admits a single AnchorSet that removes an anchor and adds one at its IP, where the size rule allows two changes at once; `writ anchor add` and `writ anchor remove` make one change each. A genesis anchor has no address in the state, so every anchor added later must list it in its `peers` (its IP and node ID); anchors added with an address are found by every anchor from the state. Inbound p2p connections are capped at `max_inbound_peers` (16), not counting `peers`; connections from addresses not in the allowlist are refused and closed before the handshake, holding an inbound slot only for that moment.

A firewall in front of the p2p port is still recommended: it keeps strangers from even opening connections. Do it in the host firewall, and also in the provider's firewall when the provider has one in front of the host; the set of addresses has to follow the anchor set by hand. An `accept` in this table does not override a drop elsewhere: a host firewall (ufw, firewalld) must still let the peers through to the p2p port. A host firewall that drops everything else by default is fine on a host that runs only writ. On a host that runs other services, a table that touches only the p2p port leaves them alone (nftables; the IPs are the other anchors):

```
table inet writ_anchor
delete table inet writ_anchor
table inet writ_anchor {
  set peers { type ipv4_addr; elements = { 192.0.2.1, 192.0.2.2, 192.0.2.3 } }
  set peers6 { type ipv6_addr; }
  chain input {
    type filter hook input priority filter - 10; policy accept;
    tcp dport 26656 ip saddr @peers accept
    tcp dport 26656 ip6 saddr @peers6 accept
    tcp dport 26656 drop
  }
}
```

The first two lines make a reload replace the table. Load it from its own file with a oneshot unit (`nft -f FILE`, `RemainAfterExit=yes`, `After=` and `PartOf=nftables.service` so a restart of nftables, which flushes everything, loads it again), not by adding to `/etc/nftables.conf`: the distribution's file usually starts with `flush ruleset`, which removes the rules of Docker and of anything else.

## Clocks

The anchor signs the pulse and answers freshness only while the kernel says its clock is synchronized: the kernel's NTP status is not unsynchronized (`STA_UNSYNC` clear, no `TIME_ERROR`) and its maximum error is at most `app.clock_error_seconds` (5 s). systemd-timesyncd, ntpd and chrony with `rtcsync` (which the usual configurations set) keep that status; chrony without `rtcsync` and one-shot setters such as ntpdate do not. Nothing in the protocol depends on which daemon it is. `timedatectl`'s `NTPSynchronized` is not the same check (it ignores `STA_UNSYNC` and only needs the maximum error below 16 s), so check the anchor itself: `/fresh` answers 200 (see Health).

- After a reboot the anchor gives no pulse until the daemon has synchronized the clock (seconds to a minute). It still votes on blocks then; only the pulse and `/fresh` wait.
- Wrong clocks on up to f anchors (with 4, one) are tolerated like any other fault. Wrong clocks on a third of the anchors or more stop the pulse or shift its time. Do not point every anchor at one time source: use the provider's default or a public pool, which differ by provider.
- Authenticated time (NTS, in chrony) stops an attacker on the network path from moving one anchor's clock. It is worth having where the distribution offers it, but not required from four anchors on: one anchor with a moved clock is within f.
- The clock alarm in the journal (`clock alarm: block time and the anchor's clock diverge`) means a block with operations carries a time more than `clock_alarm_seconds` away from this anchor's clock. A block's time is the median of the precommit times of the anchors that committed the block before it (`docs/architecture.md`), so the alarm on one anchor points at its own clock, and on several at once at the clocks of the others.

## Backups

An anchor is not restored from a backup. Its validator key is safe only together with its signing state, the record of the last height, round and step it signed: CometBFT refuses to sign below it. A home rebuilt from the keys alone starts with an empty signing state and can sign votes at heights the lost anchor already voted on (a nil precommit where the lost one precommitted a block) — double signing, which the quorum assumes an honest anchor never does: with up to 5 equal anchors it joins consensus while it is still catching up (CometBFT stops block sync at once on a validator with at least a third of the voting power by integer division), with more, only at the height where it joins. A provider's snapshot or backup of the whole VM brings back an old signing state the same way, so never start an anchor from one; delete them, or turn them off for anchor hosts.

A lost anchor (a dead host, a lost disk) is replaced by a new anchor with new keys, through a change of the anchor set signed by the root (below, "Adding and removing an anchor"). A removed anchor stops, erases its keys and exits by itself two blocks after the removal (`docs/anchor.md`); its host needs a new home from `writ-anchor keys` to serve again. From 4 anchors one change takes less than a third of the set, so the new anchor is added first (4 → 5, running and caught up before the change takes effect) and the lost one removed by a second change; when the new anchor takes the lost one's IP, the order is the other way round (one anchor per IP, below): the lost one is removed first (4 → 3, a set of three tolerates no further fault until the second change) and the new one added after it. On 2 or 3 anchors a dead one cannot be replaced: a block needs more than 2/3 of the set, which is every anchor of 2 and all three of 3, so with one of them dead the chain has stopped already and cannot make the block that adds the new one.

Back up instead what cannot be made again: the root keys of the network (on the owner's computer, encrypted and off it). An anchor's `config/genesis.json` and `node.json` hold no secret and are the same as, or follow from, the other anchors'.

## Health

Check every anchor, from the host:

| Check | Command | Healthy |
| --- | --- | --- |
| running | `systemctl is-active writ-anchor writ-relay` | `active` |
| pulse and clock | `{ printf '\202\002\130\040'; head -c 32 /dev/urandom; } \| curl -sk --data-binary @- -o /dev/null -w '%{http_code}\n' https://127.0.0.1:26660/fresh` (a version 2 freshness request with a random nonce; curl with OpenSSL, as on Linux) | `200`; `503` means the clock is not synchronized, no pulse was signed yet, or the anchor's pulse is stale by its own clock: cut off from its peers, still catching up, or consensus stuck (an operation waiting, the halt height) |
| peers | `curl -s 127.0.0.1:26657/net_info` | `n_peers` = n − 1; fewer means a peer is down or cannot reach this one |
| height | `curl -s 127.0.0.1:26657/status` | `latest_block_height` equal to the other anchors' or one below (`catching_up` turns false about a second after start even far behind, so only heights tell) |
| journal | `journalctl -u writ-anchor --since -1h` | no `clock alarm`, no repeated errors |

The chain makes no blocks while nothing happens (`docs/anchor.md`, the end of "node.json"), so an old `latest_block_time` alone means nothing: compare heights between anchors instead. An anchor whose height stays below the others' while they move is cut off (peers, firewall) or stuck; its `/fresh` answers `503` within 20 s.

A node shows the network's side of the same picture: `writ-agent status` (and the menu bar app) shows whether it is fresh and the last error of a freshness round.

Alert on these; do not restart automatically beyond the unit's `Restart=on-failure`. A restart does not fix a clock, a firewall or a peer list, and restarting several anchors at once can stop the network.

## Adding and removing an anchor

The set changes by root-signed AnchorSet operations (`docs/architecture.md`): `writ anchor remove` works under any rules, while `writ anchor add` needs rules 1, since an added anchor carries its endpoint (IP, service port, p2p port, node ID) in the state. Every change keeps an anchor that has been in the set for at least 30 days (`AnchorTenure`) or since the genesis or a Regenesis, so a device that slept up to 30 days still knows one anchor of the new set; from 4 anchors one change takes less than a third of the set. The CLI makes one change at a time: wait until a change is applied before the next. Adding an anchor:

0. Growing from a single anchor: its `p2p` listens on a loopback address (`writ-anchor init` requires it for a single anchor). Before adding the second one, set its `p2p` in `node.json` to its public IP, open its p2p port to the newcomer's IP (above) and restart it; otherwise the newcomer cannot reach it and never catches up.
1. On the new host, `writ-anchor keys -dir DIR -n 1`, then `writ-anchor init DIR/anchor-0 -join -endpoint IP:PORT -genesis FILE -peers … -pulse-peers …` (`docs/anchor.md`) with every anchor of the current set in `peers` and `pulse_peers`, the genesis anchors without fail. Open its ports (above), add its IP to the firewall sets of the other anchors, start it, and check that its service answers. `init -join` refuses a `-p2p` on a loopback address: the other anchors reach the newcomer at its endpoint's IP; it also refuses an endpoint at the IP of one of its `-peers` (one anchor per IP). It runs but does not sync yet: the set refuses its p2p connections.
2. Copy the spec line `init -join` printed to the owner's computer over a channel the owner trusts (as the anchor keys of a genesis): the spec pins the anchor, so a spec changed on the way adds someone else's.
3. `writ anchor add SPEC -key ROOT-KEYS` (`docs/cli.md`). The CLI brings its home to the head and refuses before contacting anyone when the chain runs rules below 1, the spec is for another chain, the validator or the freshness key is already in the state, the address is reserved or inside the network, an anchor of the set with an address in the state already has its IP address (whatever the ports) or its node ID, a URL of `rpc` in `chain.json` is at its IP while an anchor of the set has no address in the state, no anchor of the set is mature, or root drafts are queued. While an Upgrade is pending it asks the new anchor for its rules (`abci_info` over TLS bound to the spec's freshness key) and refuses unless it implements the pending rules: a newcomer without them would stop at the time T and, on 1–3 anchors, stop the chain with it. It then asks the new anchor at its endpoint over TLS bound to the spec's freshness key to co-sign the operation (`POST /anchor-set`), takes the 64-byte signature only and checks it with that key, shows the operation, signs it with the root keys and checks it against its state. It introduces the signed operation to every anchor of the set (`POST /introduce`, to the anchors with an address in the state and, while an anchor of the set has none, to the URLs of `rpc` in `chain.json`), counts an anchor only by the key its TLS certificate is bound to, names those that did not take it, and refuses unless those that did hold more than 2/3 of the set (on 1–3 anchors, all of them), so list in `rpc` every anchor without an address in the state. The new anchor now catches up by block sync from the anchors that admitted it. The CLI waits up to `-wait` (10 minutes, at most the NotAfter window less 10 minutes and 30 s) for it to be ready: it answers `/fresh` over the pinned TLS with a pulse that carries its own signature by the spec's key, is at the chain's head as the CLI follows it at that moment or above, is signed by more than 2/3 of the set, and has its clock within 20 s of the pulse time. A `503` while waiting means it has not caught up, cannot reach the anchors over p2p (firewalls, its `peers`), or its clock is not synchronized. Only then is the operation submitted. A newcomer that is not ready would stop the chain at once on 1 → 2 (both anchors are needed for a block) and take a vote from a larger set, so never submit the operation another way. When it is not ready in time nothing is sent; the signed operation stays valid until its NotAfter (the wait plus 10 minutes) and the introductions until then; run `writ anchor add` again when the anchor is fixed.
4. Nothing else changes: agents, relays, phones and the CLI find the new anchor in the state, at its service address for blocks, freshness and endpoints, the reflector on the same port and the relay on the network's relay port (below, Relays). `rpc` in `chain.json` and the clients' configured anchors are only the first contact.

Removing an anchor: `writ anchor remove VALIDATOR -key ROOT-KEYS` (the validator key as `writ anchor list` prints it). The CLI refuses when no mature anchor would remain, when root drafts are queued, and unless the anchors that answer it with a fresh pulse (asked at the addresses in the state and, while an anchor of the set has none, at `rpc` of `chain.json`) hold more than 2/3 of the set left after the removal: removing a live anchor while another is down would leave a set that can make no block, for good. It then signs and submits. The removed anchor makes two more blocks, then erases its keys and exits (`docs/anchor.md`); then remove its IP from the firewall sets. Clients drop it from their anchor list with the block that removes it; the configured anchors of agents, relays and `chain.json` are used only while an anchor of the set has no address in the state, so once the genesis anchors are gone they are ignored. A client whose state is older than the changes (off for longer than 30 days) may know no anchor of the set any more: a device needs a new invitation, and the CLI's home is set up anew with current anchors (`docs/cli.md`, the first contact). To replace an anchor at another IP, add the new one first and remove the old one after the change is applied; at the same IP, remove the old one first and add the new one after it (one anchor per IP, above). Once an anchor without an address is removed, take its URL out of `rpc`.

## Changing an anchor's address

This is for an anchor without an address in the state (a genesis anchor): an anchor whose endpoint is in the state changes its address only by being replaced (an AnchorSet that removes it and adds a new anchor). `peers` and `pulse_peers` are read only at start, and the other anchors admit p2p connections only from the addresses in their allowlist. To move an anchor to a new IP address, with its home (keys and signing state) moved as a whole and the old copy deleted:

1. On every other anchor, add the new address to the firewall's set of peers (`nft -f`, no restart) and to the provider's firewall if there is one, and add a second entry for the anchor in `peers` with its node ID at the new address; restart them one at a time as in step 3.
2. Disable the anchor on the old host (`systemctl disable --now writ-anchor`), copy its home to the same path on the new host (`node.json` holds `app.dir` as an absolute path), delete the old home, then start it on the new host. The signing state is saved before a signature leaves the anchor, so the copy is current; a copy left behind that starts again (a reboot of the old host with the unit enabled) is double signing. It dials the others, which now admit its new address.
3. With all anchors up, remove its old entry in `peers` and change its `pulse_peers` entry on the others and restart them one at a time; start the next only after the restarted one shows `n_peers` = n − 1 and the others' height. Never take more than f anchors down at once.
4. Remove the old address from the firewalls.
5. Give the clients the new address: agents' `anchors`, every relay's `relay.json`, the CLI's `chain.json` (`rpc`), and a new package for phones (`writ chain bundle -rpc … -relay …`).

## Upgrades

- A release that does not change what the chain computes (which blocks are valid and the AppHash after each) is installed by a rolling restart, one anchor at a time, as above.
- A release that changes it keeps the old rules for the blocks before a time T and adds new rules from T, scheduled by a root `Upgrade` (`docs/architecture.md`, Rules versions); installed alone it would compute every existing block as before, so it goes on by a rolling restart too. Then: put `abci_info` into `rpc_methods` of every anchor's `node.json` (the default from this release on; the CLI asks it which rules each anchor implements), install the release on every anchor, agent, relay and phone, and schedule the switch with `writ op upgrade -as root -version N -at 7d`, signed by the root threshold and submitted as any root operation; it is refused while an anchor still runs a release without rules N. Leave days for the phones' app review. At T an anchor without rules N exits with `update writ-anchor: rules N from T` in its log and refuses to start until it is updated; with fewer than 2/3 updated the chain waits at T. A pending Upgrade is cancelled only by a Regenesis.
- The first release with rules versions must itself be installed everywhere before the first Upgrade: older releases do not know the operation and diverge on the block that holds it. `app.halt_height` belongs to Regenesis, not to an upgrade: anchors at it keep running but make no blocks and sign no pulse, so every node goes stale.
- Anchors read `node.json` strictly and refuse unknown fields: while a rollback to a release before `max_inbound_peers` and `max_introductions` is possible, leave both out of `node.json` (the defaults apply), or the older release does not start. The same holds for `public_endpoint`, which only an anchor set up with `-join` has.
- The release notes say which of the two a release is.
- Agents, relays and the CLI of one network are upgraded together when a release says so.

## Relays

Each host runs a relay next to its anchor (`docs/relay.md`), every relay of a network on the same UDP port: clients reach the relay of an anchor added later at the anchor's IP and the network's relay port (`endpoints.relay_port` of agents, the relay port of the phones' network package or `relay_port` of their settings). Its `relay.json` lists the anchors without an address in the state in `anchors`; it takes the others from the state, and is fresh only when the anchors it asks cover more than a third of the set, so with its own anchor alone it is never fresh in a network of three or more.

## Residual risks with n anchors

- **f + 1 anchors down at once (with 4, two) stop the network.** No blocks and no pulse: nodes go stale and stop passing traffic when their freshness runs out. When enough of them come back, the network goes on by itself. If their keys are lost, there is no way back in this version: clients cannot follow a Regenesis yet, so the recovery is a new network.
- **Anchors that share a provider fail together.** f + 1 anchors with one provider (with 4, two) make one provider outage a stop of the network.
- **A third of the clocks wrong or more** stops the pulse (above).
- **A lost anchor is not restored** (above). Until its replacement is added, a network of 4 or more anchors runs one anchor short and tolerates f − 1 more faults; with 4, none: each restart of another anchor (for `peers`, for an upgrade) stops blocks and the pulse while it lasts. On 2 or 3 anchors a dead one cannot be replaced.
- **Growing from 1–3 anchors with an anchor that does not work stops the chain for good.** Only the readiness check of `writ anchor add` guards it, one anchor at a time.
- **The fully signed AnchorSet reaches every anchor of the set before the newcomer is ready.** `POST /introduce` needs the signed operation, so a faulty anchor of the set can submit it early, while the newcomer is still catching up: then the newcomer holds a vote it cannot cast yet; on 4 → 5 a block needs 4 of the 5 votes, so the newcomer that is not ready and one faulty anchor that submitted the operation and stops voting stop blocks until the newcomer catches up. On 1–3 anchors, where every anchor is trusted with the chain anyway, this changes nothing.
- **A device that sleeps longer than the set takes to change** (30 days per change that leaves only new anchors behind) finds none of its anchors and needs a new first contact.
