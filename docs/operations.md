# Operation encoding

Wire format of log operations. Rules for when an operation is valid are in `architecture.md`; this document fixes only bytes and the facts needed to read them the same way everywhere.

## Codec

Deterministic CBOR (RFC 8949 §4.2.1), restricted to: unsigned integers, byte strings, text strings, arrays of definite length, `true`, `false`, `null`. Every item uses its shortest head. Maps, tags, negative integers, floats and indefinite lengths are rejected. A decoder accepts input only if re-encoding the decoded value yields the same bytes.

- Every structure is an array of fixed length.
- `null` appears only where a field below is marked `?`. Lists are never `null`; a list marked `+` has at least one element.
- A list marked `set` is sorted by the encoded bytes of its elements, bytewise lexicographic (shorter prefix first), strictly ascending — no duplicates. Other lists keep their order and the order has meaning.
- Text strings are labels `[a-z0-9-]{1,63}`.
- Time is Unix seconds; block time is the CometBFT block time rounded down to a second. Durations are seconds.
- Limits, `enrollments`, `counter` and `FactRef.index` are at most 2³² − 1; a kind or variant number outside its table is rejected, never truncated.
- List lengths, path depth and operation size are bounded by network parameters; a decoder rejects input over a bound before allocating for it.

## Identifiers

| Name | Encoding | Meaning |
|---|---|---|
| `PubKey` | `[alg, bytes]` | `alg` 1 = Ed25519 (32 bytes), 2 = P-256 compressed (33 bytes) |
| `KeyID` | bytes(32) | `SHA-256("writ/key\x00" ‖ alg ‖ bytes)`, `alg` as one byte; a WireGuard key is `alg` 3 = X25519 (32 bytes); 32 zero bytes are rejected everywhere |
| `SubjectID` | bytes(32) | KeyID of the subject's first key |
| `EraRef` | `[author KeyID?, counter]` | the era introduced by that `grant`; `null` author = the root |
| `FactRef` | `[author KeyID?, counter, index]` | the fact introduced by that operation at position `index` |
| `Path` | `[label, ...]+` | depth ≤ parameter; the first label is never `user` |
| `Tag` | `[0, Path]` or `[1, SubjectID]` | a path tag, or the implicit `user/<id>` tag; used only as an Allow end |
| `AreaItem` | `[Path, subtree]` | `subtree` = true covers the path and every path below it |
| `Owner` | `[0, SubjectID]` or `[1, Path]` | personal or infrastructure ownership |
| `Prefix` | `[address, bits]` | address bytes(4) with `bits` ≤ 32, or bytes(16) with `bits` ≤ 128 and not IPv4-mapped; host bits zero |
| `PortRange` | `[proto, low, high]` | `proto` 6 or 17 with 1 ≤ `low` ≤ `high` ≤ 65535; any other `proto` ≤ 255 with `low` = `high` = 0 |
| `Cap` | `[action, [AreaItem] set]` | action 1 `grant`, 2 `enroll`, 3 `enroll-own`, 4 `invite`, 5 `rule`, 6 `route`, 7 `route-own`, 8 `pool`; the area is empty for `route-own` and non-empty for every other action |

A key's first authored operation has `counter` 1. The root's counter is separate from every key's.

## Envelope

```
Envelope  = [Op, RootSigs?, [Signature]]
Op        = [chainID, author KeyID?, era EraRef?, counter?, notAfter, kind, body]
RootSigs  = [[keyIndex, Signature]+]      keyIndex strictly ascending, exactly threshold entries
Signature = bytes(64)                      Ed25519 R‖S, or P-256 r‖s with low s
```

- `chainID` is bytes(1..50), equal to the current ChainID. Format changes go through Regenesis, which changes the ChainID, so the operation carries no version.
- `author` = `null` means the root: `RootSigs` holds threshold signatures by the root keys of the state before the operation, indexed in their order, and the author role is absent from `[Signature]`. Otherwise `RootSigs` is `null` and the first signature is the author's.
- The other signatures follow in the role order of the kind (table below). The number of signatures is exactly the number of roles.
- At most 32 signatures, 32 root signatures and 32 root keys; `keyIndex` < 32.
- Every signer signs `"writ/op\x00" ‖ encoded Op`; `kind` is inside the signed bytes.
- `counter` is `null` exactly for the two Revoke kinds.
- `era` is `null` exactly in these cases, and present otherwise: the root as author; a guard's `revoke-era`; a subject's `revoke-era` of its own era and `revoke-subject` of itself; the owner's `retire` of a personal device; a node's or a pool's own `retire` (author = node or pool key); an `enroll` by invite (author = invite key). The role is read from this: an issuer's `revoke-era` names the issuer's era.
- An operation is identified by `SHA-256` of its signed bytes, never of the envelope: signatures are malleable.

## Kinds

| Kind | Name | Body | Signers after the author |
|---|---|---|---|
| 1 | `grant` | `[subject PubKey, label?, [Cap] set, nodeLimit, deviceLimit, factLimit, term, guards [SubjectID] set]` | subject key |
| 2 | `extend` | `[EraRef, term]` | — |
| 3 | `revoke-era` | `[EraRef]` | — |
| 4 | `revoke-subject` | `[SubjectID]` | — |
| 5 | `rotate` | `[new PubKey]` | new key |
| 6 | `enroll` | `[node PubKey, wireguard bytes(32), Owner?, name, ipv4 bytes(4)?, tags [Path] set?, Replace?]` | node key; old node key if `Replace.transfer` |
| 7 | `invite` | `[invite PubKey, tags [Path] set, owner Path, enrollments, expiry, nodeLifetime?]` | invite key |
| 8 | `assert` | `[Fact]` | — |
| 9 | `retract` | `[[FactRef]+ set]` | — |
| 10 | `retire` | `[node FactRef]` | — |
| 11 | `adopt` | `[eras [EraRef] set, facts [FactRef] set]`, not both empty | — |
| 12 | `anchor-set` | `[remove [bytes(32)] set, add [Anchor] set]`, not both empty | for each added anchor in order: its freshness key |
| 13 | `root-keys` | `[[PubKey]+, threshold]` | each new key in order |
| 14 | `pool` | `[pool PubKey, tags [Path] set, owner Path, memberLimit]` | pool key |

```
Replace = [node FactRef, transfer]
Fact    = [0, node FactRef, Path]                                         node tag
        | [1, source Tag, destination Tag, [PortRange]+ set, [Prefix] set]  Allow
        | [2, node FactRef, [Prefix]+ set]                                Route
Anchor  = [validator bytes(32), freshness PubKey]
```

- `grant`: `[Cap]` has at most one Cap per action. `subject` is either a key never introduced (a new subject, with a `label`) or the current key of a subject that is not revoked (`label` is `null`). Guards are existing subjects that are not revoked; a non-root Grant has no guards.
- `enroll`: a direct enrollment has `Owner` and `tags`; an enrollment by invite has both `null` and takes them from the invite, and has no `Replace`. `ipv4` is `null` for a node without IPv4. The node is introduced at index 0 and its tags at 1…n in `tags` order.
- `invite` and `assert` introduce one fact at index 0. `nodeLifetime` is `null` or ≥ 1.
- `pool` introduces the pool at index 0 and its tags at 1…n in `tags` order; `memberLimit` ≥ 1.
- An Allow names exactly one source tag and one destination tag; a user tag appears only here. Its `[Prefix]` is non-empty only when the destination is a gateway.
- Within one operation the parts apply in order, each checked against the state after the previous one: `adopt` — eras, then facts, each in list order; `enroll` — the replaced node's removal, the node, then its tags.

## Delegation

A pool admits a pool member with a delegation signed by the pool key. It is not an operation and never enters the log; a pool member presents it to nodes in its introduce packet.

```
SignedDelegation = [Delegation, Signature]
Delegation       = [chainID, pool PubKey, member PubKey, wireguard bytes(32), notAfter, trustHeight, trustHash bytes(32), label]
```

- The codec rules above apply, except that `label` is a text string of 0–64 bytes of printable ASCII (0x20–0x7e), not an LDH label.
- `chainID` is bytes(1..50); `member` differs from `pool`; `wireguard` is not 32 zero bytes; `notAfter` and `trustHeight` are at least 1.
- `trustHeight` and `trustHash` are a header of the chain verified by the signer (its height and block hash): the trusted header the pool member's light client starts from.
- The pool key signs `"writ/delegation\x00" ‖ encoded Delegation`.
- The encoded `SignedDelegation` is at most 380 bytes, and a decoder rejects longer input before reading it: the introduce packet is at most 512 bytes, a 4-byte magic, a 32-byte KeyID, a 16-byte cookie, a 16-byte member nonce, the delegation and a 64-byte pool member signature (512 − 4 − 32 − 16 − 16 − 64 = 380). The largest delegation the fields allow (a 50-byte chainID, P-256 keys, 64-bit times, a 64-byte label) is 346 bytes.
