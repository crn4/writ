# Quickstart: one anchor, a server and a Mac

From nothing to a Mac that reaches a Grafana on a Linux server through writ, and nobody else does. One server runs the anchor and an agent; the Mac runs an agent and keeps the keys.

```
Mac (personal device "mac", subject "me")          Linux server (node "server", tag infra/server)
  writ        keys, operations                       writ-anchor   the single anchor
  writ-agent  launchd                                writ-agent    systemd
                     ── WireGuard, UDP 51820 ──▶     Grafana       published only on the node's writ address
                     ── TLS service, TCP 26658 ─▶
```

A single anchor is trusted entirely: it cannot grant rights or forge operations, but it can censor them, reorder them or withhold a revocation (`docs/architecture.md`). Run four once other people join.

Three keys are made on the Mac:

| Key | Role |
| --- | --- |
| `root-key` | the network's root: grants eras, revokes them |
| `ops` | an era from the root with `enroll` and `rule` over `infra/*`: enrolls servers, writes Allows to them |
| `me` | an era from the root with `enroll-own`: enrolls the owner's own devices |

The server needs Linux 5.2 or later with nftables, systemd and, for names, systemd-resolved. Ports:

| Port | Who | Open to |
| --- | --- | --- |
| TCP 26658 | anchor's TLS service (RPC, freshness, endpoints, blocks) | everyone |
| UDP 26658 | anchor's reflector | everyone |
| UDP 51820 | agent's WireGuard | everyone |
| TCP 26656, 26657 | anchor's peer-to-peer and CometBFT RPC | localhost only |
| TCP/UDP 53 | agent's DNS, on the node's writ address only | writ |

In the commands below `server` is the server's SSH host and `203.0.113.10` its public IPv4 address; replace both.

## 1. Build

On the Mac, in the repository (Go as in `go.mod`):

```sh
mkdir -p ~/writ-build/linux
(cd agent && go build -o ~/writ-build/writ ./cmd/writ && go build -o ~/writ-build/writ-agent ./cmd/writ-agent)
(cd agent && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o ~/writ-build/linux/writ-agent ./cmd/writ-agent)
(cd anchor && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -o ~/writ-build/linux/writ-anchor ./cmd/writ-anchor)
sudo mkdir -p /usr/local/bin
sudo install -m 0755 ~/writ-build/writ /usr/local/bin/
sudo install -d -m 0755 -o root -g wheel /usr/local/libexec
sudo install -m 0755 -o root -g wheel ~/writ-build/writ-agent /usr/local/libexec/
scp ~/writ-build/linux/writ-agent ~/writ-build/linux/writ-anchor \
  agent/packaging/linux/writ-agent.service anchor/packaging/linux/writ-anchor.service server:
```

Use `GOARCH=arm64` for an ARM server (`uname -m` prints `aarch64`).

On the server:

```sh
sudo install -m 0755 writ-agent writ-anchor /usr/local/bin/
sudo install -m 0644 writ-agent.service writ-anchor.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo useradd --system --home-dir /var/lib/writ-anchor --no-create-home --shell /usr/sbin/nologin writ-anchor
sudo useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin writ
```

`writ` is the user the agent's unprivileged half runs as; it must be used by nothing else.

## 2. Keys and genesis (Mac)

The CLI keeps everything in `~/.writ` (`docs/cli.md`). Each key file is encrypted with its own passphrase.

```sh
writ key new root-key
writ key new ops
writ key new me
writ chain genesis -root root-key -name home -out genesis.json
scp genesis.json server:
```

`-name home` is the network's name in DNS (`<node>.<area>.home.internal`); it never changes. `root-key` is needed only to grant and revoke eras: once the eras are granted, keep it off the everyday machine (see Back up).

## 3. Anchor (server)

```sh
sudo install -d -o writ-anchor -g writ-anchor -m 0700 /var/lib/writ-anchor
sudo install -o writ-anchor -g writ-anchor -m 0600 genesis.json /var/lib/writ-anchor/writ-genesis.json
sudo -u writ-anchor writ-anchor testnet -genesis /var/lib/writ-anchor/writ-genesis.json \
  -dir /var/lib/writ-anchor -n 1 -host 127.0.0.1
```

This makes the anchor's home `/var/lib/writ-anchor/anchor-0` with its keys and the chain's genesis, listening on localhost only. Open the TLS service and the reflector to the world; the peer-to-peer port and the CometBFT RPC stay on localhost:

```sh
sudo sed -i 's#"service": "tcp://127.0.0.1:26658"#"service": "tcp://0.0.0.0:26658"#; s#"reflect": "udp://127.0.0.1:26658"#"reflect": "udp://0.0.0.0:26658"#' \
  /var/lib/writ-anchor/anchor-0/node.json
sudo grep -E '"(p2p|rpc|service|reflect|log_level)"' /var/lib/writ-anchor/anchor-0/node.json
sudo systemctl enable --now writ-anchor
sudo journalctl -u writ-anchor -n 20
sudo cat /var/lib/writ-anchor/anchor-0/config/genesis.json > chain-genesis.json
```

`log_level` in `node.json` is `info` by default, about nine lines a block (some 50 a minute); `error` keeps only errors such as the clock alarm. Restart the anchor after changing it.

The anchor needs a synchronized clock (`timedatectl` shows `System clock synchronized: yes`); `sudo systemctl enable systemd-time-wait-sync` makes it wait for the clock at boot. If the server has a firewall, open the ports of the table above; with ufw:

```sh
sudo ufw allow 26658/tcp
sudo ufw allow 26658/udp
sudo ufw allow 51820/udp
```

If ufw is not enabled yet, allow SSH and whatever else the server serves before `sudo ufw enable`: its default policy drops every other incoming connection. Ports that Docker publishes bypass ufw.

## 4. Follow the chain and grant the eras (Mac)

```sh
scp server:chain-genesis.json .
writ chain init -genesis chain-genesis.json -rpc https://203.0.113.10:26658
writ chain show
```

The root grants `ops` an era for the infrastructure and `me` an era for personal devices. A Grant is signed by the root and by its subject:

```sh
writ op grant -as root -subject ops -label ops -caps 'enroll:infra/*,rule:infra/*' -limit 4 -term 365d
writ sign root:1 -key root-key
writ sign root:1 -key ops
writ op grant -as root -subject me -label me -caps 'enroll-own:me/*' -limit 4 -term 365d
writ sign root:2 -key root-key
writ sign root:2 -key me
writ chain submit
```

`writ chain show` now lists `era root:1 subject ops` and `era root:2 subject me`, both alive. Every `writ op` prints the name of its draft (`queued root:1`); the commands below assume nothing else was queued in between.

## 5. The server's agent

The agent's config names the chain, the anchor and a trusted block. Write it on the Mac, where the chain is already verified:

```sh
T=$(writ chain sync | awk '/^verified head/ {print $3}')
cat > server-agent.json <<EOF
{
  "dir": "/var/lib/writ-agent",
  "user": "writ",
  "genesis": "/etc/writ/genesis.json",
  "anchors": [{"url": "https://203.0.113.10:26658", "reflect": "203.0.113.10:26658"}],
  "light": {"trust_height": ${T%%:*}, "trust_hash": "${T##*:}"},
  "control": {"socket": "/var/lib/writ-agent/control.sock"}
}
EOF
scp server-agent.json server:
scp ~/.writ/chain/genesis.json server:agent-genesis.json
```

`~/.writ/chain/genesis.json` is the network's genesis with its anchor. The control socket lives in the agent's directory, which belongs to `writ`; the agent's pid file, lock and saved settings live in `/run/writ-agent`, the unit's runtime directory, which the agent also makes itself when it runs outside the unit.

On the server:

```sh
sudo install -d -m 0755 /etc/writ
sudo install -m 0644 server-agent.json /etc/writ/agent.json
sudo install -m 0644 agent-genesis.json /etc/writ/genesis.json
sudo install -d -o writ -g writ -m 0700 /var/lib/writ-agent
sudo -u writ writ-agent init -config /etc/writ/agent.json
sudo systemctl enable --now writ-agent
```

`init` prints the node's keys (run it again to see them; it keeps the existing ones):

```
node ed25519:17e6cae6db94eec3f50e7e393cac6cb99ccd7be099287cfc962cc4a4213ec3aa
wireguard 91930cc4ef9d32fc0de6fec8faf885e5547566b61889e248cf10bc347cdbf93f
```

Enroll the node from the Mac with `ops`. An Enroll is signed by its author and by the node, so the draft travels to the server and back:

```sh
writ op enroll -as ops -era root:1 -node ed25519:<node> -wg <wireguard> -name server -area infra -tags infra/server
writ sign ops:1 -key ops
OPS=$(writ key show ops | awk '/^id/ {print $2}')
scp ~/.writ/queue/$OPS/1.draft server:enroll.draft
ssh -t server sudo writ-agent sign enroll.draft
scp server:enroll.draft ~/.writ/queue/$OPS/1.draft
writ queue
writ chain submit
```

`writ-agent sign` shows the operation and asks before the running agent adds the node's signature, then writes the file back with its owner and mode. On the server, `sudo writ-agent status` shows `fresh true`, `tunnel up true` and `dns integrated` within a few seconds of its first freshness round (the first round of a boot is checked against the wall clock), and the node's address appears on `writ0`:

```sh
sudo writ-agent status
ip -6 addr show dev writ0 scope global
```

## 6. The Mac's agent

On the Mac the agent lives in `/usr/local/libexec`, a directory of root: launchd runs it as root, and `/usr/local/bin` belongs to the user when Homebrew is installed, so anything running as the user could replace the binary there. The agent's unprivileged half runs as a dedicated hidden user. Pick a free id (`dscl . -list /Users UniqueID` and `dscl . -list /Groups PrimaryGroupID` must not show it):

```sh
sudo dscl . -create /Groups/_writ PrimaryGroupID 452
sudo dscl . -create /Users/_writ UniqueID 452
sudo dscl . -create /Users/_writ PrimaryGroupID 452
sudo dscl . -create /Users/_writ UserShell /usr/bin/false
sudo dscl . -create /Users/_writ NFSHomeDirectory /var/empty
sudo dscl . -create /Users/_writ IsHidden 1
```

The config, its genesis and the agent's directory:

```sh
T=$(writ chain sync | awk '/^verified head/ {print $3}')
cat > mac-agent.json <<EOF
{
  "dir": "/var/db/writ-agent",
  "user": "_writ",
  "genesis": "/etc/writ/genesis.json",
  "anchors": [{"url": "https://203.0.113.10:26658", "reflect": "203.0.113.10:26658"}],
  "light": {"trust_height": ${T%%:*}, "trust_hash": "${T##*:}"},
  "control": {"socket": "/var/db/writ-agent/control.sock"},
  "status": {"user": "$(id -un)"}
}
EOF
sudo mkdir -p /etc/writ /etc/resolver
sudo install -m 0644 -o root -g wheel mac-agent.json /etc/writ/agent.json
sudo install -m 0644 -o root -g wheel ~/.writ/chain/genesis.json /etc/writ/genesis.json
sudo install -d -o _writ -g _writ -m 0700 /var/db/writ-agent
sudo -u _writ /usr/local/libexec/writ-agent init -config /etc/writ/agent.json
```

Install the launchd daemon (`docs/agent.md`, macOS service), from the repository's root:

```sh
sudo install -m 0600 -o root -g wheel /dev/null /var/log/writ-agent.log
sudo install -m 0644 -o root -g wheel agent/packaging/darwin/org.writ.agent.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/org.writ.agent.plist
```

Enroll the Mac as a personal device of `me`; the local agent adds the node's signature:

```sh
writ op enroll -as me -era root:2 -node ed25519:<node> -wg <wireguard> -name mac -personal
writ sign me:1 -key me
ME=$(writ key show me | awk '/^id/ {print $2}')
sudo /usr/local/libexec/writ-agent sign ~/.writ/queue/$ME/1.draft
writ chain submit
sudo /usr/local/libexec/writ-agent status
```

## 7. Allow the Mac to reach Grafana

`ops` allows the personal devices of `me` (the tag `@me`) to reach the server on TCP 3000:

```sh
writ op allow -as ops -era root:1 -from @me -to infra/server -ports tcp:3000
writ sign ops:2 -key ops
writ chain submit
```

Nothing else is allowed: the Mac cannot reach the server's SSH or anchor through writ, and the server cannot open flows to the Mac.

## 8. Publish Grafana on the node's address (server)

Publish the container's port on the node's writ address only, never on `0.0.0.0` or the public address:

```sh
ADDR=$(ip -6 -o addr show dev writ0 scope global | awk '{print $4}' | cut -d/ -f1)
docker run -d --name grafana --restart unless-stopped -p "[$ADDR]:3000:3000" grafana/grafana
docker ps --format '{{.Names}} {{.Ports}}'
```

With Compose, the same goes in `ports:` as `"[fd…]:3000:3000"`. The address is the node's for as long as it is enrolled.

Docker can bind a port only to an address that exists. The agent puts the node's address back within a fraction of a second after it starts (from its saved state), but Docker may start first at boot and then leaves the container stopped. Let Docker wait for it, at most 30 seconds:

```sh
sudo mkdir -p /etc/systemd/system/docker.service.d
sudo tee /etc/systemd/system/docker.service.d/10-writ.conf >/dev/null <<'EOF'
[Unit]
After=writ-agent.service

[Service]
ExecStartPre=/bin/sh -c "for i in $(seq 1 30); do ip -6 addr show dev writ0 scope global 2>/dev/null | grep -q inet6 && exit 0; sleep 1; done; exit 0"
EOF
sudo systemctl daemon-reload
```

A host firewall that drops input by default also needs `sudo ufw allow in on writ0 to any port 3000 proto tcp`; the agent's filter already lets only the Allow through.

### Grafana on the host, bound to localhost

A Grafana that listens on `127.0.0.1:3000` (a package, or a container published with `-p 127.0.0.1:3000:3000`) stays as it is; a socket on the node's address passes connections to it. `FreeBind=yes` lets the socket start before the address exists, so the order at boot does not matter and the Docker drop-in above is not needed. Grafana then sees every client as 127.0.0.1.

```sh
ADDR=$(ip -6 -o addr show dev writ0 scope global | awk '{print $4}' | cut -d/ -f1)
printf '[Unit]\nDescription=Grafana on the writ address\n\n[Socket]\nListenStream=[%s]:3000\nFreeBind=yes\n\n[Install]\nWantedBy=sockets.target\n' "$ADDR" |
  sudo tee /etc/systemd/system/writ-grafana.socket >/dev/null
sudo tee /etc/systemd/system/writ-grafana.service >/dev/null <<'EOF'
[Unit]
Description=Grafana on the writ address
Requires=writ-grafana.socket
After=writ-grafana.socket

[Service]
ExecStart=/usr/lib/systemd/systemd-socket-proxyd --exit-idle-time=5min 127.0.0.1:3000
DynamicUser=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
ProtectProc=invisible
ProcSubset=pid
NoNewPrivileges=yes
CapabilityBoundingSet=
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallFilter=~@privileged @resources
EOF
sudo systemctl daemon-reload
sudo systemctl enable --now writ-grafana.socket
```

## 9. Check

On the Mac:

```sh
curl -s http://server.infra.home.internal:3000/api/health
curl -s -m 5 http://203.0.113.10:3000/ || echo "not reachable from outside: good"
```

Open `http://server.infra.home.internal:3000` in a browser. `sudo writ-agent status` on the server and `sudo /usr/local/libexec/writ-agent status` on the Mac show `peers 1`. The server's address works as well as its name: `curl -s "http://[$ADDR]:3000/api/health"` with the address of step 8.

After a reboot of the server, the agent puts the node's address back at once, and the node is fresh again once its anchor has committed a block with current time — when the anchor runs on the same host, about two seconds after the anchor starts, which with `systemd-time-wait-sync` enabled waits for the clock to be synchronized (16 to 46 seconds after boot on a small VPS, depending on how soon the time server answers); until then the Mac's connections to it time out. A second reboot within half the freshness TTL of the first waits for the round that replaces the saved one, about three minutes. Restarting the agent or the anchor without a reboot interrupts nothing longer than a second.

## 10. Revoke

Taking the Allow away cuts the flow as soon as the server applies the block:

```sh
writ chain show | grep allow                      # allow ops:2.0 in force
writ op retract -as ops -era root:1 -facts ops:2.0
writ sign ops:3 -key ops
writ chain submit
```

Revoking the whole era of `me` takes every device of `me` out of force at once, for a device that is lost for a while and whose keys did not leave with it. A Revoke has no counter; its draft is named `root:revoke-…`:

```sh
writ op revoke-era -as root -target root:2
writ queue
writ sign root:revoke-<id> -key root-key
writ chain submit
```

The Mac's flows stop within seconds, as soon as the server applies the block; a node that cannot hear the anchor stops on its own when its freshness runs out (5 minutes by default). To bring the device back, grant `me` a new era and adopt the device within 7 days (`writ chain show` lists it as `orphan`):

```sh
writ op grant -as root -subject me -caps 'enroll-own:me/*' -limit 4 -term 365d
writ sign root:3 -key root-key
writ sign root:3 -key me
writ chain submit
writ op adopt -as me -era root:3 -facts me:1.0
writ sign me:2 -key me
writ chain submit
```

A lost device that stays lost is not adopted: it is removed 7 days after the revocation.

A stolen Mac carries the key files of `ops` and `me` (and of `root-key` if it was kept there): a new era for the same key would give the thief its rights back. Revoke the subjects instead (`writ op revoke-subject -as root -subject me`, the same for `ops`), make new keys on another machine and grant them new eras; if `root-key` was on the Mac, replace the root (`writ op root-keys`) first.

## 11. Back up

- Mac: `~/.writ/keys/` (encrypted key files) and, separately, their passphrases. `root-key` is the network: keep a copy offline. The rest of `~/.writ` can be rebuilt with `writ chain init`.
- Anchor: stop it, copy `/var/lib/writ-anchor` whole, start it. Its keys (`config/priv_validator_key.json`, `freshness.key`) and its signing state (`data/priv_validator_state.json`) belong together with its blocks: restore them together, and never run two copies of the same anchor.
- Agents: `agent.key` in the agent's directory. Without it a node is enrolled again with a new key (`writ op enroll ... -replace REF`).

## 12. Upgrade

Build as in step 1, then on the server:

```sh
sudo systemctl stop writ-anchor writ-agent
sudo install -m 0755 writ-agent writ-anchor /usr/local/bin/
sudo systemctl start writ-anchor writ-agent
```

On the Mac:

```sh
sudo install -m 0755 ~/writ-build/writ /usr/local/bin/
sudo install -m 0755 -o root -g wheel ~/writ-build/writ-agent /usr/local/libexec/
sudo launchctl kickstart -k system/org.writ.agent
```

A node that was off for longer than its trusting period (30 days, `light.trust_period`) no longer starts from its trusted block: set `light.trust_height` and `light.trust_hash` in its config to the output of `writ chain sync` and restart it; `writ chain trust HEIGHT:HASH` does the same for the CLI.

## 13. Remove

On the server:

```sh
sudo systemctl disable --now writ-agent writ-anchor
sudo writ-agent uninstall
```

`uninstall` removes the agent's nftables table and route choice; the agent touches no other routes, rules or tables. On the Mac: `sudo launchctl bootout system/org.writ.agent` and `sudo /usr/local/libexec/writ-agent uninstall`.

## 14. iPhone

The iPhone joins as another personal device of `me`, a client only: an app with a Packet Tunnel extension (`ios/`) that reaches the server by address and by name and checks the chain itself. Build it with Xcode, sign it with a paid developer account and enrol it as `ios/README.md` describes: the phone makes its keys, `writ chain bundle -server ops:1 -endpoint 203.0.113.10:51820 -out phone.json` gives it the network package, the phone signs its Enroll and the Mac submits it. The phone resolves names through the server's DNS, so it also needs an Allow from `@me` to `infra/server` on `udp:53`.
