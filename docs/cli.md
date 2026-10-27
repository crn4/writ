# writ CLI

The CLI keeps keys, builds operations, collects their signatures offline and, until the anchors exist, applies them to a local chain. `config.json` is read from `$WRIT_HOME` (default `~/.writ`); `keys/`, `queue/` and `dev/` live under `home` from the config, which defaults to `$WRIT_HOME` and must be absolute.

## Config

`config.json` is optional; unknown fields and trailing data are refused.

| Field | Default | Meaning |
| --- | --- | --- |
| `home` | `$WRIT_HOME` | absolute directory of `keys/`, `queue/`, `dev/` |
| `kdf.time`, `kdf.memory_kib`, `kdf.threads` | 3, 65536, 4 | Argon2id parameters for new key files (bounds 1–16, 8 MiB–4 GiB, 1–16; a key file whose parameters are outside them is refused when opened) |
| `sig_cache_log` | 16 | signature cache of 2^k entries (k ≤ 24) |
| `recent_issue` | 604800 | seconds: an orphan issued by a revoked subject's key this long before the revocation is highlighted (≤ 2^32−1, 0 turns it off) |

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

Signer slots follow the operation's roles: the author (unless the root), then the keys the operation introduces in order (Grant subject, Rotate new key, Invite key, Enroll node, the replaced node when its name is transferred, AnchorSet freshness keys, RootKeys keys). The replaced node's key is taken from the state. `writ sign` shows the whole operation before it asks for the passphrase, refuses a key that has no slot, puts a signature into the slot of the key, and signs with a root key of a root operation at its index in the root keys, up to the threshold. A draft decodes only in canonical form and only if its slots match the operation.

## Queue

`queue/AUTHOR/COUNTER.draft`, one directory per author key id (`root` for the root). Counters are taken strictly in order after the last counter on the chain; a Revoke has no counter and is stored as `revoke-ID.draft`, ID being 16 hex digits of SHA-256 of its signed bytes. `writ dev block` submits, per author, every complete Revoke and the complete drafts from the next counter on, stopping at the first that still waits for signatures, and names the drafts it skipped and why (waiting, stale, unreadable). Applied drafts leave the queue. A rejected draft stays, and the later drafts of its author are not applied after it; since the counter is signed, the repair is `writ queue drop REF -later` and creating the operations again. A draft rejected for the daily limit stays queued with the later ones and goes through on the next day. Dropping a counter with later counters queued needs `-later`.

## Dev chain

`dev/genesis.json` (chain id, time, parameters, root keys and threshold, anchors) and `dev/blocks`, a sequence of `[time, [transaction], AppHash]` appended with fsync. Opening replays every block and refuses the log if any AppHash differs or a record is cut short, as after a crash in the middle of a write; the dev chain is then started again by removing `dev/` and running `dev init`. Each block is one second or the given duration after the previous one; `dev tick` makes an empty block without submitting the queue. `dev show` lists the anchors with their validator keys, the subjects, eras and facts; `dev orphans` lists the orphans; `writ queue` lists the drafts with their missing signatures and the reasons drafts would be skipped.

## Chain

`writ chain genesis -root NAMES -name LABEL [-threshold N] [-chain ID] [-time UNIX] -out FILE` writes a writ genesis without anchors for `writ-anchor testnet` (chain id `writ` by default, a random network prefix, the network name LABEL: the DNS label of the names `….LABEL.internal`, `[a-z0-9-]{1,63}`, never changed). `writ chain init -genesis FILE -rpc URL` makes the home follow a real chain: FILE is an anchor's `config/genesis.json`, URL the `https://` address of its TLS service (`docs/anchor.md`); the anchor's certificate is checked against the anchors of the home's own state. `chain/` then holds the writ genesis (or `base`, the state after H, for a chain started by Regenesis), the blocks applied so far (the format of `dev/blocks`) and `chain.json`; the chain before a Regenesis is kept in `chain.N`:

| Field | Default | Meaning |
| --- | --- | --- |
| `rpc` | — | `https://host:port` of the anchor's TLS service |
| `anchor_keys` | none | freshness public keys of anchors (`{"alg", "public"}`) whose TLS certificates are accepted besides those of the anchors in the home's state |
| `timeout_seconds` | 30 | per request, and for waiting for the next block after a submit (CometBFT waits up to 10 s for a commit) |
| `max_lag_seconds` | 120 | operations are built and submitted only while the chain's time is within this of the clock |
| `poll_ms` | 200 | how often to ask for the next block |
| `max_answer_bytes` | 67108864 | largest RPC answer read |

Every command that reads the state first fetches the new blocks, applies them itself and checks the AppHash after each against the next block's header and the first against the genesis. A mismatch or a block the fold refuses stops the command; an unreachable anchor leaves the last applied block, with a note. The headers are not verified yet: the hash check catches an anchor that diverged, not one that lies — a lying anchor can show a consistent history of its own and claim that an operation was committed. Until the light client checks the headers, the anchor at URL decides what the CLI sees; the time check above refuses to sign or submit while the chain's time is far from the clock, which catches a halted chain and withheld blocks. After a mismatch, remove `chain/` and run `chain init` again.

`writ chain submit` sends the complete drafts, Revokes first, one at a time, waits for each to be committed and leaves rejected ones queued with the reason; `writ chain show` is `dev show` for the chain. A home has either a dev chain or a chain.

## Commands

```
writ key new NAME [-alg ed25519|p256] | key show NAME | key list
writ dev init -root NAMES [-threshold N] -anchor NAMES [-chain ID] [-name LABEL] [-time UNIX]
writ dev block [-after DURATION] | dev tick DURATION | dev show | dev orphans
writ op KIND ...                        (writ op help)
writ sign DRAFT -key NAME          DRAFT is NAME:COUNTER or NAME:revoke-ID
writ queue | queue drop DRAFT [-later]
writ chain genesis -root NAMES -name LABEL [-threshold N] [-chain ID] [-time UNIX] -out FILE
writ chain init -genesis FILE -rpc URL | chain sync | chain submit | chain show | chain regenesis -record FILE -rpc URL
writ regen draft -export FILE -chain ID -anchors SPECS [-time UNIX] [-app-version N] -out FILE | regen sign FILE -key NAME | regen show FILE
```

Regenesis: see `docs/regenesis.md`.

A reference is `NAME:COUNTER` for an era and `NAME:COUNTER.INDEX` for a fact (`root:COUNTER` for the root, or the full 64-digit key id in hex instead of a name, as keys without a local name are printed); `.INDEX` defaults to 0; an Enroll creates the node at index 0 and its tags from 1. Durations are `N`, `Ns`, `Nm`, `Nh` or `Nd` counted from the last block time, not the clock; `-term` and `-expires` also take an absolute `@UNIX`. `op grant -limit` sets both the node and the device limit, `-facts` defaults to ten times it; `op invite` defaults to `-uses 1 -expires 1d`. `op enroll-invite` is signed by the invite key and the node, so it takes `-invite` instead of `-as` and `-era`. The node of `op enroll` and `op enroll-invite` is a local key name or the public key itself, `ALG:HEX` as `writ-agent init` prints it; the agent then adds the node's signature (`writ-agent sign`). A subject named in `-subject` of a Revoke, in `-guards`, in an `@NAME` tag or as the owner of a personal device is the subject of that key, so the names keep working after Rotate. Before an Adopt is queued, every referenced era and fact is shown with its author, the block that introduced it, its orphan time, its removal time and, for a node, its key; orphanhood is judged as after the complete Revokes in the queue, so a Revoke and the Adopt of its orphans go into one block. A reference that would not be an orphan is refused. An orphan whose author belongs to a revoked subject and was introduced less than `recent_issue` before the revocation is highlighted, in the Adopt display and in `dev orphans`: check to whom and when it was issued before adopting it.

`dev init` needs at least one anchor and a threshold above half of the root keys; it defaults to `-chain writ-dev`, `-name dev`, `-threshold 1` and the current time. The anchors get random validator keys whose first byte is the anchor's index, shown by `dev show`, which `op anchor-set -remove` takes.
