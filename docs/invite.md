# Inviting a device

An owner adds a new device without copying keys, packages or drafts by hand. The owner runs `writ invite` on a Mac and shows the new device an invitation. The device and the Mac then exchange four sealed messages through a mailbox on the anchor. The owner types a code from the device into the Mac, then confirms on the device the code the Mac shows next. The Mac signs the Enroll last.

This document describes the protocol in package `invite`. The mailbox on the anchor is described in `docs/anchor.md`, the owner's command `writ invite` in `docs/cli.md`, and the device sides, `writ-agent join` for Linux and macOS and the phones' Join a network (iPhone and Android), in `docs/agent.md`, `ios/README.md` and `android/README.md`.

## What each party learns

- **A holder of the invitation who has neither the device nor the Mac.** From the invitation alone, learns the network's chain ID and the anchor's address and key, and through the anchor the whole log, which anyone who reaches the anchor can read. If that holder answers before the device, the holder also receives A: the network package (genesis, anchor keys, the trusted block, the key, name and endpoint of the node a phone reaches directly, every anchor with its relay) and the Enroll (owner or area, tags, IPv4). The holder gets no signature, and the Mac's code check fails and closes the invitation.
- **The anchor and the network.** See the mailbox ID (a hash of the Mac's one-time key), the sizes and times of the messages, and the device's IP address. They can delay or drop messages, which is a matter of availability only.
- **Someone who replaces the invitation on its way to the device** (clipboard, message). Can run a session with the device and another with the Mac. To pass, the code the device shows must equal the code the Mac expects. Neither code depends on anything the attacker can choose after seeing the other side's randomness, so one attempt succeeds with probability 10⁻⁶. The device also signs only after the owner confirms the Mac's second code on it, so an attacker who controls only the device's session gets no signature while the owner checks it: `writ-agent join` has it typed (one attempt, 10⁻⁶); a phone shows it among three codes, two of them random, with "None of these", and any choice but the right one ends the invitation. In that attack the Mac shows no second code at all (it waits for a request, or its code check failed and closed the invitation), so an owner who taps without looking at the Mac still picks the replacer's code with probability 1/3; the bound on a phone is the owner's attention, not 10⁻⁶. Both bounds hold only while the attacker cannot change what the device's terminal shows or what the owner types into it: a terminal multiplexer, or a jump host that sees the device's session in clear, can show the owner the code the Mac expects from the attacker's own session with it, and so have the attacker's keys enrolled by the Mac; such a party usually controls the device already.

## The invitation

The invitation is a string: `writ1:` followed by base64url (no padding) of a canonical array. Its fields:
- version;
- chain ID;
- the anchor's https URL, with a port and no path;
- the anchor's freshness key, which pins the anchor's TLS (`anchortls`);
- `E_M`, the Mac's one-time X25519 public key;
- `c = SHA-256("writ/invite-commit\0" ‖ E_M ‖ N_M)[:16]`, a commitment to the Mac's 32-byte nonce `N_M`;
- the expiry time, in Unix seconds, at most 5 minutes after the Mac creates the invitation.

It carries no secret and no network package, and it is not a URL. A device reads it from its own camera or from stdin, never from a link.

The mailbox ID is `SHA-256("writ/invite-mailbox\0" ‖ E_M)`.

## The mailbox

- The Mac opens a box on the anchor under the mailbox ID, signed with its subject key, and receives a token. Only the Mac can then write A and N, read R and S, or cancel.
- The device writes R and S and reads A and N. It needs no credential: the box ID comes from the invitation, and everything in the box is sealed.
- A second, different R closes the box. This is a tripwire only; the Mac also accepts just one R.
- The client package `invite/mailbox` reaches the box over TLS pinned to the anchor key named in the invitation. It follows no redirects. A read that times out or is answered 429 is retried at most once a second until the caller gives up.

## Session keys

- The device creates a one-time X25519 key `e_D`, once per invitation.
- `PRK = HKDF-Extract(SHA-256, X25519(e_D, E_M), "writ/invite\0" ‖ SHA-256(canonical array of the invitation) ‖ E_M ‖ e_D)`.
- An all-zero shared secret (a low-order point) ends the session.
- Each message has its own key, `HKDF-Expand(PRK, label, 32)`, for the labels `request`, `offer`, `signature` and `notice`.
- Each message is sealed with ChaCha20-Poly1305, nonce 0 and the label as associated data. Each key seals exactly one message.

## Messages

1. **R, device → Mac.** `[e_D, seal(request, [node key, WireGuard key, name, platform])]`.
   - The name must be a label (`a–z`, `0–9`, `-`, at most 63 bytes), and the platform is linux, macos, ios or android (1 to 4 on the wire). Either side therefore prints them without escaping.
2. **A, Mac → device.** `seal(offer, [N_M, network package, Enroll operation bytes])`.
   - The device checks that `N_M` matches `c`.
   - The device exposes the package and the operation only after the owner's second code is confirmed, so nothing from an unconfirmed session is saved or trusted.
   - It checks the package: the same chain ID, the invitation's anchor URL among the package's anchors, and the anchor key among the package's keys.
   - It checks the operation: canonical bytes, kind Enroll, this chain ID, its own node and WireGuard keys, its own name and no Replace.
   - The device shows a code only after these checks pass.
3. **Codes.**
   - Device code: `HKDF-Expand(PRK, "code" ‖ SHA-256(R) ‖ SHA-256(N_M), 8)`, read as a big-endian unsigned 64-bit number, `mod 10⁶`, printed as 6 digits.
   - The owner types it into the Mac, and the Mac allows one attempt.
   - The Mac then shows its second code, made the same way from `"confirm" ‖ SHA-256(R) ‖ SHA-256(N_M) ‖ SHA-256(A)`. The owner confirms it on the device, which allows one attempt: `writ-agent join` asks for it to be typed; a phone computes it itself and shows it among two random codes and "None of these", and any other choice ends the invitation.
   - A is not part of the device code. The device sees A from an attacker who already knows everything else, so including A would let that attacker search A for a match.
4. **S, device → Mac.** `seal(signature, node signature over the operation)`.
   - The Mac checks the signature against the node key from R, over its own copy of the operation, and adds it to the draft. It checks the operation again on its verified head, and signs last.
5. **N, Mac → device.** `seal(notice, [added | refused | cancelled, height])`. The height is above zero exactly when the outcome is added, and added comes only after a valid S.
   - Refused means an anchor refused the Enroll the Mac sent; cancelled means the Mac never sent it. After a wrong device code, or when the owner's prompt runs out of time, the Mac can still send cancelled and nothing else, so a device that confirmed early and signed learns that its signature will never be used.
   - The device shows N but relies on it only to stop: after cancelled it may discard its keys, since the Enroll never left the Mac. Added, refused, a garbled N or a box that closes after the device sent S leave the device to confirm the outcome from its own verified chain: an Enroll an anchor refused could still be included before its NotAfter.

## Rules on each side

- **The Mac accepts exactly one R per invitation.**
- **The device sends exactly one R per invitation.** `invite.Guest` cannot know whether an invitation was used before, so this rule belongs to each device front end: one `Guest` per scan or paste of the owner's, no automatic retry, and a used invitation refused until it expires. Each retry would give someone who replaced the invitation another 10⁻⁶ chance.
- **Any error ends the invitation for good on that side.** That includes a wrong code, a message out of order, a message that does not open, an expired invitation or a cancel.
- **These rules do not depend on the anchor.** `invite.Host` and `invite.Guest` enforce them within one session.
