# writ CLI

The CLI keeps keys, builds operations, collects their signatures offline and, until the anchors exist, applies them to a local chain. Everything lives under `$WRIT_HOME` (default `~/.writ`): `config.json`, `keys/`, `queue/`, `dev/`.

## Config

`config.json` is optional; unknown fields and trailing data are refused.

| Field | Default | Meaning |
| --- | --- | --- |
| `kdf.time`, `kdf.memory_kib`, `kdf.threads` | 3, 65536, 4 | Argon2id parameters for new key files (bounds 1–16, 8 MiB–4 GiB, 1–16) |
| `sig_cache_log` | 16 | signature cache of 2^k entries (k ≤ 24) |

The passphrase is read from the terminal, or from the file named by `WRIT_PASSPHRASE_FILE` (mode 0600).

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

Signer slots follow the operation's roles: the author (unless the root), then the keys the operation introduces in order (Grant subject, Rotate new key, Invite key, Enroll node, the replaced node when its name is transferred, AnchorSet freshness keys, RootKeys keys). The replaced node's key is taken from the state. `writ sign` shows the whole operation before it asks for the passphrase, refuses a key that has no slot, puts a signature into the slot of the key, and signs with a root key of a root operation at its index in the root keys, up to the threshold. A draft decodes only in canonical form and only if its slots match the operation.

## Queue

`queue/AUTHOR/COUNTER.draft`, one directory per author key id (`root` for the root). Counters are taken strictly in order after the last counter on the chain; a Revoke has no counter and is stored as `revoke-ID.draft`. `writ dev block` submits, per author, every complete Revoke and the complete drafts from the next counter on, stopping at the first that still waits for signatures, and names the drafts it skipped and why (waiting, stale, unreadable). Applied drafts leave the queue. A rejected draft stays, and the later drafts of its author are not applied after it; since the counter is signed, the repair is `writ queue drop REF -later` and creating the operations again. Dropping a counter with later counters queued needs `-later`.

## Dev chain

`dev/genesis.json` (chain id, time, parameters, root keys and threshold, anchors) and `dev/blocks`, a sequence of `[time, [transaction], AppHash]` appended with fsync. Opening replays every block and refuses the log if any AppHash differs or a record is cut short, as after a crash in the middle of a write; the dev chain is then started again. Each block is one second or the given duration after the previous one.

## Commands

```
writ key new NAME [-alg ed25519|p256] | key show NAME | key list
writ dev init -root NAMES [-threshold N] -anchor NAMES [-chain ID] [-time UNIX]
writ dev block [-after DURATION] | dev tick DURATION | dev show | dev orphans
writ op KIND -as NAME [-era REF] ...     (writ op help)
writ sign DRAFT -key NAME          DRAFT is NAME:COUNTER or NAME:revoke-ID
writ queue | queue drop DRAFT [-later]
```

A reference is `NAME:COUNTER` for an era and `NAME:COUNTER.INDEX` for a fact (`root:COUNTER` for the root, or a key id in hex instead of a name); an Enroll creates the node at index 0 and its tags from 1. A subject named in `-subject` of a Revoke, in `-guards`, in an `@NAME` tag or as the owner of a personal device is the subject of that key, so the names keep working after Rotate. Before an Adopt is queued, every referenced era and fact is shown with its author, the block that introduced it, its orphan time, its removal time and, for a node, its key; orphanhood is judged as after the complete Revokes in the queue, so a Revoke and the Adopt of its orphans go into one block. A reference that would not be an orphan is refused.
