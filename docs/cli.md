# writ CLI

The CLI keeps keys, builds operations, collects their signatures offline and, until the anchors exist, applies them to a local chain. `config.json` is read from `$WRIT_HOME` (default `~/.writ`); `keys/`, `queue/` and `dev/` live under `home` from the config, which defaults to `$WRIT_HOME` and must be absolute.

Colour: `writ --color=auto|always|never …` or `--color MODE` (the first argument, one dash also works; default `auto`). Colour marks statuses only, and the word stays the same: signed / missing / waits for signatures, active / revoked, alive / orphan / dead, in force / orphan / not in force / gone (in `dev show` and `pool list`), applied / not applied / rejected / not sent, the recent-issue warning and the `writ:` of an error. `auto` colours only when the output is a terminal, `NO_COLOR` is unset or empty, and `TERM` is set and not `dumb`; `always` colours even into a pipe and with `NO_COLOR` set. The depth follows the terminal: 24-bit when `COLORTERM` is `truecolor` or `24bit`, 256 colours when `TERM` names `256color`, else the 16 basic ones (muted words are dimmed there).

## Config

`config.json` is optional; unknown fields and trailing data are refused.

| Field | Default | Meaning |
| --- | --- | --- |
| `home` | `$WRIT_HOME` | absolute directory of `keys/`, `queue/`, `dev/` |
| `kdf.time`, `kdf.memory_kib`, `kdf.threads` | 3, 65536, 4 | Argon2id parameters for new key files (bounds 1–16, 8 MiB–4 GiB, 1–16; a key file whose parameters are outside them is refused when opened) |
| `sig_cache_log` | 16 | signature cache of 2^k entries (k ≤ 24) |
| `recent_issue` | 604800 | seconds: an orphan issued less than this many seconds before the revocation of its current author's subject (after an Adopt, the adopter) is highlighted (≤ 2^32−1, 0 turns it off) |
| `invite_seconds` | 240 | seconds an invitation of `writ invite` stays open (10–240) |

The passphrase is read from the terminal, or from the file named by `WRIT_PASSPHRASE_FILE`: a regular file of at most 1 KiB under the same rules as a key file, with trailing CR and LF removed; with the file, `key new` does not ask twice.

## Key file

`keys/NAME.key`, created exclusively and readable only by its owner, refused when it is not a regular file or other users can read it. On Unix that is mode 0600; on Windows the file is created with a protected DACL granting only the current user, and a DACL that allows anyone other than the current user, SYSTEM and Administrators is refused, so keys and the passphrase file must live on NTFS or ReFS. Key names are 1–32 of `a-z`, `0-9` and `-`, except `root` and the Windows device names (`con`, `prn`, `aux`, `nul`, `com0`–`com9`, `lpt0`–`lpt9`):

```
[1, alg, public key, [time, memory KiB, threads], salt(16), nonce(24), box]
```

`box` is XChaCha20-Poly1305 of the 32-byte secret (Ed25519 seed or P-256 scalar) under Argon2id(passphrase, salt); the associated data is the file up to the nonce. Opening re-derives the public key from the secret and refuses a mismatch with the header. The header public key is shown without the passphrase and is used only for display and lookup.

## Draft

An operation and the signatures collected so far:

```
[1, operation, [signer key id], [signature or null], [[root index, signature]]]
```

`operation` is the encoded operation as a byte string. Its `notAfter` is the last block time plus the genesis `notAfter` window (7 days by default): a draft not applied by then is rejected.

Signer slots follow the operation's roles: the author (unless the root), then the keys the operation introduces in order (Grant subject, Pool key, Enroll node, the replaced node when its name is transferred, AnchorSet freshness keys, RootKeys keys). The replaced node's key is taken from the state. `writ sign` shows the whole operation before it asks for the passphrase, refuses a key that has no slot, puts a signature into the slot of the key, and signs with a root key of a root operation at its index in the root keys, up to the threshold. A draft decodes only in canonical form and only if its slots match the operation.

## Queue

`queue/AUTHOR/COUNTER.draft`, one directory per author key id (`root` for the root). Counters are taken strictly in order after the last counter on the chain; a Revoke has no counter and is stored as `revoke-ID.draft`, ID being 16 hex digits of SHA-256 of its signed bytes. `writ dev block` submits, per author, every complete Revoke and the complete drafts from the next counter on, stopping at the first that still waits for signatures, and names the drafts it skipped and why (waiting, stale, unreadable). Applied drafts leave the queue. A rejected draft stays, and the later drafts of its author are not applied after it; since the counter is signed, the repair is `writ queue drop REF -later` and creating the operations again. A draft rejected for the daily limit stays queued with the later ones and goes through on the next day. Dropping a counter with later counters queued needs `-later`.

## Dev chain

`dev/genesis.json` (chain id, time, parameters, root keys and threshold, anchors) and `dev/blocks`, a sequence of `[time, [transaction], AppHash]` appended with fsync. Opening replays every block and refuses the log if any AppHash differs or a record is cut short, as after a crash in the middle of a write; the dev chain is then started again by removing `dev/` and running `dev init`. Each block is one second or the given duration after the previous one; `dev tick` makes an empty block without submitting the queue. `dev show` lists the anchors with their validator keys, the subjects, eras and facts (a pool with its key and member limit); `dev orphans` lists the orphans; `writ queue` lists the drafts with their missing signatures and the reasons drafts would be skipped.

## Chain

The `writ` command is built in the agent's module (`cd agent && go build ./cmd/writ`): it follows a chain with the agent's follower (`agent/follow`); the core module has no CometBFT dependency.

`writ chain genesis -root NAMES -name LABEL [-threshold N] [-chain ID] [-time UNIX] -out FILE` writes a writ genesis without anchors for `writ-anchor testnet` (chain id `writ` by default, a random network prefix, the network name LABEL: the DNS label of the names `….LABEL.internal`, `[a-z0-9-]{1,63}`, never changed). `writ chain init -genesis FILE -rpc URLS [-trust HEIGHT:HASH]` makes the home follow a real chain: FILE is an anchor's `config/genesis.json`, URLS the `https://` addresses of the TLS services of at least one anchor, comma-separated (`docs/anchor.md`); an anchor's certificate is checked against the anchors of the home's own state. `chain/` then holds the writ genesis (or `base`, the state after H, for a chain started by Regenesis), the blocks applied so far (`docs/agent.md`, the ledger), the last verified head `head` and `chain.json`; the chain before a Regenesis is kept in `chain.N`:

| Field | Default | Meaning |
| --- | --- | --- |
| `rpc` | — | `https://host:port` of the TLS services of at least one anchor, no address twice |
| `trust_height`, `trust_hash` | the next block | the follower's trusted block and its 32-byte hash in hex; both or neither |
| `trust_period_seconds` | 2592000 | the follower's trusting period (30 days) |
| `anchor_keys` | none | freshness public keys of anchors (`{"alg", "public"}`) whose TLS certificates are accepted besides those of the anchors in the home's state |
| `entry` | none | the server new devices reach (`url`, the anchor's TLS service put into invitations and packages; `server`, its node key as `{"alg", "public"}`), its WireGuard `endpoint` (`IP:PORT`) and the anchor's `relay` (`IP:PORT`, optional); set by `writ chain bundle`, used by `writ invite` |
| `timeout_seconds` | 30 | per request (at least 2), and for waiting for a block after a submit (CometBFT waits up to 10 s for a commit) |
| `max_lag_seconds` | 120 | the clock skew an invitation allows between this computer and the device |
| `poll_ms` | 200 | how often to ask for the head while waiting for a block |
| `max_answer_bytes` | 67108864 | largest answer read |

Every command that reads the state first brings the home to the verified head of the chain with the agent's follower (`docs/agent.md`, `follow.Pinned`): it asks the anchors for their heads (hints only) and applies the blocks with operations up to the head and the head's block itself, each checked against the anchor set of the home's own state, or only moves the height and time when the head's block changed nothing; with two or more anchors a new head is compared with another anchor's block at that height. The trusted block is the one given with `-trust` or `writ chain trust`; without it, the first command takes the block after the home's own height (block 1 after a genesis, H + 1 after a Regenesis) from the first anchor whose block passes: more than 2/3 of the anchor set of the home's own state signed it, it names that set and the next, its AppHash is the home's state, its time is not below the home's and not ahead of the clock by more than the clock drift (30 s), and the home's own time is within the trusting period (keys older than that may have leaked); its height and hash are written into `chain.json` once the follower has reached the head from it. A home whose state is older than the trusting period needs `-trust` from someone who follows it: `writ chain sync` prints the verified head as `HEIGHT:HASH`, which also serves as an agent's `light.trust_height` and `light.trust_hash`. A home not used for longer than the trusting period stops (its state's keys may have leaked); `writ chain trust HEIGHT:HASH` then sets a recent trusted block, which must be above the home's height (the home keeps no header hashes to check a lower one against; for that, remove `chain/` and run `chain init`). `chain/head` holds the trusted block the home was built under and the last verified head, so a command right after another counts the head the last one verified without waiting for the next block; a trusted block in `chain.json` at or below the home's height that is not the one in that file stops the command. A state that differs from the verified chain, anchors that all withhold blocks, another block at a head the follower reached, signed by the anchor set (also another block at the trusted height from every anchor), or an expired trusted block stop the command; an unreachable anchor, or one whose blocks do not verify, leaves the last applied block, with a note. The time check above refuses to sign or submit while the chain's time is far from the clock, which catches a halted chain. After a mismatch, remove `chain/` and run `chain init` again.

Every command that opens the chain (after following it to the verified head), and again before it builds an operation, a delegation or a submission, the CLI takes the time from the anchors' pulse; what is in force, alive or expired is judged at that time (without a pulse a command that only reads says so and uses the time of its last block, while one that signs refuses): it asks each configured anchor with a version 2 freshness request, keeps the answers signed by a key of its current set whose pulse is signed by more than 2/3 of the set that signs the block after its head, at a height it has verified (following the chain to it if needed), and not more than 20 s behind the answering anchor's clock, and takes the newest pulse time; it retries for up to `timeout_seconds` and refuses without one. A NotAfter is that time plus the window less 30 s, so the operation stays admissible at an anchor's clock while it waits for a block; terms and delegations count from that time. Neither the head's block time nor the computer's clock sets them. `chain submit` sends each operation with `broadcast_tx_commit` to one anchor and, 200 ms later, with `broadcast_tx_sync` to the others, so the anchors holding it can stop the pulse if consensus does not commit it.

`writ chain submit` sends the complete drafts, Revokes first, one at a time, each to the first anchor that answers, starting at a random one, then brings the home to the verified chain up to the highest block the anchors named. A draft leaves the queue only when the verified chain has it — its author and counter applied, or, for a Revoke, its era closed or its subject revoked — whatever the anchor answered; one an anchor called committed that the verified chain lacks is reported and stays queued, as does a rejected one, with the reason. `writ chain show` is `dev show` for the chain. A home has either a dev chain or a chain.

## Commands

```
writ key new NAME [-alg ed25519|p256] | key show NAME | key list
writ dev init -root NAMES [-threshold N] -anchor NAMES [-chain ID] [-name LABEL] [-time UNIX]
writ dev block [-after DURATION] | dev tick DURATION | dev show | dev orphans
writ op KIND ...                        (writ op help)
writ pool add KEY -as NAME -era REF -owner PATH [-tags PATHS] [-members N] | pool retire KEY|REF -as NAME [-era REF] | pool list
writ pool delegate KEY -member ALG:HEX -wg KEY [-for DUR] [-label TEXT] [-out FILE]
writ sign DRAFT -key NAME          DRAFT is NAME:COUNTER or NAME:revoke-ID
writ queue | queue drop DRAFT [-later]
writ chain genesis -root NAMES -name LABEL [-threshold N] [-chain ID] [-time UNIX] -out FILE
writ chain init -genesis FILE -rpc URLS [-trust HEIGHT:HASH] | chain sync | chain trust HEIGHT:HASH | chain submit | chain show
writ chain regenesis -record FILE -rpc URLS
writ chain bundle -server REF -endpoint IP:PORT [-rpc URL] [-relay IP:PORT] [-out FILE]
writ regen draft -export FILE -chain ID -anchors SPECS [-time UNIX] [-app-version N] -out FILE | regen sign FILE -key NAME | regen show FILE
writ gateway publish -as NAME [-era REF] [-yes]
writ invite [-area PATH] [-tags PATHS] [-ipv4 A] [-as NAME] [-era REF] [-json]
```

`writ op route … -dns ADDRS` names up to four DNS servers of the networks behind the gateway; each must lie inside one of the Route's prefixes (`docs/architecture.md`).

`writ gateway publish` (macOS, run by the owner on the gateway Mac) proposes a Route for this Mac's node from what the Mac reaches through its VPN: the node is the one whose address the local agent's status socket (`/var/run/writ-agent/status.sock`, or `WRIT_AGENT_STATUS`) reports; the prefixes are the IPv4 routes of `netstat -rn -f inet` through a `utunN` that is not writ's own tunnel (the interface holding the node's address in `ifconfig`), without the default route, cloned and link-layer entries, prefixes that hold or overlap the network's, reserved or unroutable addresses (so a full-tunnel VPN gives nothing) and prefixes inside another; the DNS servers are the port-53 name servers of `scutil --dns` from resolvers without a domain or scoped to a VPN interface, kept only when the Mac's own route to them goes through that VPN, IPv4, at most four. It shows the proposal and, after `y` (or with `-yes`), queues the Route as `-as` under `-era` or, by default, the author's live era with `route-own`; it says so and queues nothing when an identical Route is in force on the node, and otherwise prints the `writ op retract` for the older Routes there.

`writ pool delegate KEY` signs a delegation (format in `docs/operations.md`) with the local pool key KEY for one pool member: `-member` is the pool member's key as `ALG:HEX` and `-wg` its WireGuard public key in base64 or hex, both as `writ-agent member init` prints them on the machine of the job, where the private keys stay. The command works only in a home that follows a chain: it follows it to the verified head, refuses if the chain's time differs from the clock by more than `max_lag_seconds`, refuses unless KEY is the key of a pool in force and the member key is not a key of the state, and names that head (height and hash) as the trusted header the pool member starts from. NotAfter is the head's time plus `-for` (default 2h, at most 24h); `-label` is at most 64 bytes of printable ASCII and is shown to the nodes. The encoded delegation is printed in base64 on the last line, or written to `-out` as raw bytes. Whoever holds the pool key can admit pool members with the pool's rights until the pool is retired: keep it in a signing service for the jobs, not in the jobs' secrets.

`writ chain bundle -server REF -endpoint IP:PORT [-rpc URL] [-relay IP:PORT] [-out FILE]` sets the server, its endpoint and the relay that `writ invite` offers new devices, stored in `chain.json` as `entry` (the server by its node key; run it again when one of them changes), and with `-out` also writes the network package a phone starts from (`docs/agent.md`, "Phone"). It first brings the home to the verified head, as every command that reads the state, and refuses when no head was verified (the anchors are unreachable) and on a chain started by Regenesis, which the phone cannot follow in v1. `-server` is the Enroll of the node the phone reaches (`NAME:COUNTER[.INDEX]`); it must be a node in force that holds its name. `-endpoint` is that node's WireGuard address as an IP and a port (no host names: the phone does not resolve them and asks no anchor for addresses). `-rpc` is the anchor's TLS service, by default the first of `chain.json` (a trailing slash is dropped; a package with one is refused). `-relay` is the anchor's relay (`docs/relay.md`) as an IP and a port; the phone reaches gateways through it (without it the phone reaches only the server). The file is JSON, written only if it does not exist:

| Field | Meaning |
| --- | --- |
| `version` | 1 |
| `network` | the network's DNS label, the same as the genesis's |
| `genesis` | the home's genesis, as `chain genesis` writes it |
| `anchor.url` | `https://host:port` of the anchor's TLS service |
| `anchor.keys` | freshness keys (`{"alg", "public"}`) of the anchors in the state at the verified head, then the home's `anchor_keys`; at most 16. The phone accepts the TLS certificates of these besides those of the anchors in its own state; they never join its freshness rounds |
| `trust_height`, `trust_hash` | the verified head, the phone's trusted block |
| `server.node` | the server's node key |
| `server.endpoint` | `-endpoint` |
| `server.address` | the server's address in the network, derived from its key |
| `server.name` | the server's name, `NAME.AREA….NETWORK.internal` (personal nodes: `NAME.LABEL.user.NETWORK.internal`) |
| `relay` | `-relay`, only when given |

A package is accepted (by the command before writing and by the phone) only when every field parses, the genesis gives a state and has the package's network name, the address is the one the server's key gives in that network, the endpoint and the relay are usable unicast addresses with a port, and the name lies in the network's zone; unknown fields, a second JSON value and files over 1 MiB are refused. Nothing in the package is trusted beyond what the phone checks itself: the genesis and the trusted block root its replay (a wrong one leaves it pending or refused), the anchor keys only open TLS, and the server's key, address and name select the server, whose WireGuard key and rights come from the phone's own state.

Regenesis: see `docs/regenesis.md`.

Times are printed in the local time zone with the Unix time after them, as `2026-11-09 17:20:24 CET (@1794241224)`; signers in other zones compare the Unix time.

A reference is `NAME:COUNTER` for an era and `NAME:COUNTER.INDEX` for a fact (`root:COUNTER` for the root, or the full 64-digit key id in hex instead of a name, as keys without a local name are printed); `.INDEX` defaults to 0; an Enroll creates the node at index 0 and its tags from 1. Durations are `N`, `Ns`, `Nm`, `Nh` or `Nd` counted from the last block time, not the clock; `-term` also takes an absolute `@UNIX`. `op grant -limit` sets both the node and the device limit, `-facts` defaults to ten times it. `writ pool add KEY` is `writ op pool -key KEY`: a pool of ephemeral members with the owner area, tags and member limit (default `-members 1`, at least 1) under the `pool` capability, counted against the era's node limit; the pool key is a local key made by `key new` beforehand, it signs the operation and is then handed to the CI system that admits the members. `writ pool retire POOL` is `writ op retire -pool POOL`, POOL being the pool key's name, its key id in hex or the pool's reference, and anything else refused; the pool key itself retires without `-era` (`-as KEY`), as does the subject of the pool's era or the issuer of that era. More tags go on a pool with `op tag -node POOL-REF`. `writ pool list` shows each pool with its reference, key name and id, area, tags in force, member limit and status. The node of `op enroll` is a local key name or the public key itself, `ALG:HEX` as `writ-agent init` prints it; the agent then adds the node's signature (`writ-agent sign`). A subject is named by its key in `-subject` of a Revoke, in an `@NAME` tag and as the owner of a personal device. Before an Adopt is queued, every referenced era and fact is shown with its author, the block that introduced it, its orphan time, its removal time and, for a node, its key; orphanhood is judged as after the complete Revokes in the queue, so a Revoke and the Adopt of its orphans go into one block. A reference that would not be an orphan is refused. An orphan introduced less than `recent_issue` before the revocation of its current author's subject (after an Adopt, the adopter, not the original issuer) is highlighted in the Adopt display and in `dev orphans`: check to whom and when it was issued before adopting it.

`dev init` needs at least one anchor and a threshold above half of the root keys; it defaults to `-chain writ-dev`, `-name dev`, `-threshold 1` and the current time. The anchors get random validator keys whose first byte is the anchor's index, shown by `dev show`, which `op anchor-set -remove` takes.

## Invite

`writ invite [-area PATH] [-tags PATHS] [-ipv4 A] [-as NAME] [-era REF] [-json]` adds a new device to the network without copying keys or packages by hand (protocol in `docs/invite.md`). Without flags it adds a personal device of the one subject key in this home that can, with a new IPv4 address:

- **Owner.** A personal device of the inviting subject, unless `-area` names the area of a server device. The area is never guessed.
- **Subject key (`-as`).** By default, the one key in the home that is a live subject of the verified state and has an era under which the trial Enroll of step 3 passes. With none or several the command refuses and names them.
- **Era (`-era`).** By default, among that subject's eras in force under which the trial Enroll passes and that stay in force for the Enroll's whole validity, the one that stays in force longest (the newer on a tie). The device belongs to this era for its whole life: its Retire, a Revoke that orphans it and the limits it counts against follow the era. Eras from more than one issuer are not chosen between: the command refuses and lists them for `-era`. The chosen key and era are printed before the passphrase is asked.
- **IPv4 (`-ipv4`).** By default, after the device's request, the lowest address from 100.64.0.1 that no node of the state ever held, so a new device never inherits an address that hosts outside writ may still trust; it is printed with "(new)" and fixed in the Enroll. Two invitations at once from different homes can pick the same address; the second is refused, either at the computer's check (nothing is sent) or, if both passed it, by the anchor after its device signed: that device hears "refused" and keeps its package; if its node is not in its chain by the Enroll's NotAfter, it was not added.
- **Server, endpoint and relay.** From `entry` in `chain.json`, set by `writ chain bundle`; the anchor's address is the entry's `url` (the `-rpc` of `writ chain bundle`, by default the first of `chain.json`). Without an entry the command refuses and says how to set it.

1. The passphrase of NAME is asked once, after steps 2–4 and the TLS probe of step 5, and before the invitation is made. The home then syncs again and repeats steps 2 and 4 on the new head, checking that the chosen key is still a subject and the chosen era still outlives the Enroll's validity, so the package and the mailbox open name the same fresh head, and the key file is read only once. It is read from the terminal only: `WRIT_PASSPHRASE_FILE` is not used, because typing the device's code is the owner's consent. It is read from standard input when that is a terminal, with echo off, a byte at a time so the code that follows stays unread (a closed terminal ends the prompt with an error), and otherwise from the controlling terminal (`/dev/tty`); a program without a terminal (WritBar, `macos/README.md`) gives `writ` a pseudo-terminal as standard input, so the passphrase is still typed, never stored. Other commands ask on `/dev/tty` only. The key is wiped from memory when it is no longer needed. The wipe is best effort: Go may keep its own copies of a key, for either algorithm.
2. The command refuses when NAME has queued operations that take a counter (a queued Revoke does not count), because the Enroll takes the next counter. It also refuses when this clock is so far ahead of the chain that the anchor would refuse the mailbox, or more than 30 seconds behind it, when the mailbox would close before the invitation ends. It brings the home to the verified head and refuses without one. The Enroll is valid for `invite_seconds` + `max_lag_seconds` + 2 × `timeout_seconds` + 60 seconds after the head, so one that was never confirmed cannot land much later; the command refuses when the network's NotAfter window is shorter than that.
3. Before anything is shown, it checks a trial Enroll with random keys against the verified state, so a wrong `-as`, `-era`, area or IPv4 fails at once.
4. It builds the package with the builder of `writ chain bundle` from the anchor's address and the entry's server key, endpoint and relay. The server must still be a node in force, and its name is read from the state. The genesis, the network name and the anchor keys come from the home, and the trusted block is the verified head.
5. It connects to the anchor at the package's address, notes which anchor key the anchor's TLS certificate is bound to, and opens a mailbox there. The open is signed with NAME's key and names the verified head. The box lives 45 seconds longer than the invitation, so the last notice can still be delivered.
6. It shows the invitation as a QR code (when colour is on) and as a `writ1:` string to paste, valid for `invite_seconds`, with its end in local time and the time left.
7. It waits for the device's request and prints the device's name, platform and node key; a Linux or macOS device joining as a personal device gets a reminder that a server is invited with `-area`.
8. It builds the Enroll: the device's node key, WireGuard key and name, the flags' owner, tags and IPv4, the next counter, and the `NotAfter` above. It checks the Enroll against the verified state with every rule of the fold except signatures: new keys, the name and its quarantine, the address, the right on the area or to own devices, the device and node limits, the daily limit and the era. If the network would refuse it, the mailbox is closed and no offer is sent. A key, name or address that is taken is named: the device's own keys already in the network (make new keys on the device), the node holding the name or IPv4 address, or, for a retired node's name or address in quarantine, the time it is free again.
9. It shows the Enroll and sends the offer. The owner types the 6-digit code the device shows; an empty line cancels, one wrong code closes the invitation, and the prompt ends when the invitation expires; in each case the device is told the invitation was cancelled.
10. It shows a second code, which the owner checks against the device (the iPhone shows it among three codes and asks the owner to tap the one the computer shows; `writ-agent join` asks for it to be typed), then waits for the device's signature over the Enroll.
11. It syncs again, repeats the check on the new head, signs last, and sends the operation to the anchors. Once the verified chain holds this Enroll (the node at its reference has the device's key), it tells the device the block and prints the node's reference. The device is told the invitation was cancelled when the Enroll was never sent (the repeated check fails, or signing fails), and that it was refused when an anchor refused the Enroll and the verified chain, synced without error, does not hold it.
12. If the outcome cannot be known (no anchor answered, the sync failed, or the anchor reports a commit the verified chain does not yet show), the command fails with "the outcome is unknown", names the Enroll's `NotAfter` and closes the box. Check `writ chain show`. Any other local failure after the device signed tells the device the invitation was cancelled. Ctrl-C ends the command at once, as for every other command, and the box expires on its own. Before the Mac signs the Enroll it cannot land; after that it may land until the `NotAfter` shown with the Enroll.

Nothing is queued: a refused or cancelled invitation leaves no draft and uses no counter.

With `-json` the command prints its steps for a program, one JSON object per line on standard output, instead of the text, the QR code and the code prompt: `{"event":"start","as","era","until"}` (the chosen key, its era and the era's end), `{"event":"passphrase","as"}` (just before the passphrase is asked on the terminal), `{"event":"ticket","ticket","expires"}` (step 6), `{"event":"request","name","platform","node","personal","ipv4","new_ipv4","op"}` (steps 7 and 8, after the checks pass; `op` is the Enroll as the text mode shows it), `{"event":"code"}` (the device's code is read from standard input, a line as in the text mode, an empty line cancels), `{"event":"confirm","code"}` (step 10), `{"event":"signed"}` (the device's signature verified: from here the command syncs, signs and submits, and stopping it no longer means nothing was sent) and `{"event":"added","name","ref","node","block"}` (step 11). Times are Unix seconds; fields that are false, zero or empty are left out. A failure ends the command as in the text mode: a non-zero status and `writ: …` on standard error. The passphrase is asked on the terminal as without the flag. Other notes of the sync may still appear on standard output as text lines; a reader skips lines that are not JSON.

Only one `writ` command at a time runs in a home: each recognised command takes an exclusive lock on `lock` in the home, and a second one fails with "another writ command is using this home".
