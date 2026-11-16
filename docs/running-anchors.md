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

The anchor filters p2p connections itself, in both directions: it admits a connection only from and to the IP addresses of the anchors of its set (the set after its last block and the one before it, each anchor's endpoint as written in the state) and of its `peers`, and then only the node IDs of those anchors and peers; an anchor about to be added is admitted from the moment `POST /introduce` (`docs/anchor.md`) accepts its signed AnchorSet until that operation's NotAfter, so it can catch up before the operation is sent; introductions are kept in memory only, so a restart of the anchor drops them and the newcomer is introduced again. The filter decides when a connection opens: an open connection is not cut when its introduction expires or when its anchor leaves the set; it stays until it breaks, and the filter refuses the new connection after that. Nobody dials a newcomer, so its `peers` must name at least one anchor of the current set. The filter compares the address the connection comes from, so on an anchor whose address is in the state the outbound p2p connections must leave from that address: no VPN client, no policy routing or second address the kernel could pick as the source for the other anchors, and on IPv6 no temporary (privacy) addresses on that interface. Run one anchor per IP address: CometBFT keeps one connection per address. A genesis anchor has no address in the state, so every anchor added later must list it in its `peers` (its IP and node ID); anchors added with an address are found by every anchor from the state. Inbound p2p connections are capped at `max_inbound_peers` (16), not counting `peers`; connections from addresses not in the allowlist are refused and closed before the handshake, holding an inbound slot only for that moment.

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

A lost anchor (a dead host, a lost disk) is replaced by a new anchor with new keys, through a change of the anchor set signed by the root. A removed anchor stops, erases its keys and exits by itself two blocks after the removal (`docs/anchor.md`); its host needs a new home from `writ-anchor keys` to serve again. The rest of that procedure is not ready yet; until it is, the network runs with one anchor less: with 4 anchors, one more failure stops it. With 4 the order will matter: one block changes less than a third of the set, so from 4 the new anchor is added first (4 → 5, running and caught up before the change takes effect) and the lost one removed in a later block; removing it first leaves 3, from which no change of the set is allowed.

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
- Anchors read `node.json` strictly and refuse unknown fields: while a rollback to a release before `max_inbound_peers` and `max_introductions` is possible, leave both out of `node.json` (the defaults apply), or the older release does not start.
- The release notes say which of the two a release is.
- Agents, relays and the CLI of one network are upgraded together when a release says so.

## Relays

Each host runs a relay next to its anchor (`docs/relay.md`). Its `relay.json` lists every anchor of the network in `anchors`: a relay is fresh only when the anchors it asks cover more than a third of the set, so with its own anchor alone it is never fresh in a network of three or more.

## Residual risks with n anchors

- **f + 1 anchors down at once (with 4, two) stop the network.** No blocks and no pulse: nodes go stale and stop passing traffic when their freshness runs out. When enough of them come back, the network goes on by itself. If their keys are lost, there is no way back in this version: clients cannot follow a Regenesis yet, so the recovery is a new network.
- **Anchors that share a provider fail together.** f + 1 anchors with one provider (with 4, two) make one provider outage a stop of the network.
- **A third of the clocks wrong or more** stops the pulse (above).
- **A lost anchor is not restored, and its replacement is not ready yet** (above). Until it is, a network of 4 or more anchors runs one anchor short and tolerates f − 1 more faults; with 4, none: each restart of another anchor (for `peers`, for an upgrade) stops blocks and the pulse while it lasts.
