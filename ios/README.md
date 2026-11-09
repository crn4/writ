# writ for iPhone

A SwiftUI app and a Packet Tunnel network extension on top of the phone core (`agent/cmd/writ-ios`, see `docs/agent.md`, "Phone"). The phone is a personal device of `me` and a client only: it reaches the server of the network package through the tunnel, by address and by name, and checks the chain itself.

```
ios/
  build-core.sh          builds the Go core as a C archive for iphoneos/arm64 into Core/
  Core/module.modulemap  the WritCore module over Core/writ.h and Core/libwrit.a (both built, not in git)
  Shared/                Core.swift (calls into the archive), Store.swift (Keychain, App Group files)
  App/                   the app: the main screen, Join a network, Devices, Gateways, Details and Advanced (Keys, Network package, Sign)
  Tunnel/                the Packet Tunnel provider
  Writ.xcodeproj         targets Writ (de.klementev.writ), Tunnel (de.klementev.writ.tunnel) and Core (runs build-core.sh)
```

The archive is linked into both the app and the extension. The app needs the core while the tunnel is off (to make the keys, read a package and sign the Enroll), and a provider message reaches the extension only while the tunnel runs. The keys live only in the Keychain (`group.de.klementev.writ`, this device only, after first unlock, no iCloud); the app and the extension read them there and hand them to the core for the call. The network package and the core's ledger live in the App Group container under `writ/`, protected until first unlock and excluded from backups.

Without chosen routes the tunnel routes only the network's /48 (the phone's own address is a /128 in it) and sends only the names of `NETWORK.internal` to the server's DNS service, through the tunnel; everything else, including the core's own TLS to the anchor, uses the normal network. While the core is not fresh the tunnel has no peer, so packets to the network are dropped. The VPN is started by hand; there is no On Demand.

The app is one screen: the VPN switch and the state in words (Connected with the time of the last check, Connecting, Paused: out of date, Trust expired, Start over, The package doesn't match the network, Stopped, Off, Not set up; after the extension stops on a refused ledger or an expired trust, the reason it gave stays on the Off screen with its fix until the VPN is turned on again), one banner per problem with at most one action, the gateways and the devices; Details has the block, addresses, relay, DNS, memory, the log, Check now, About and Start over (the app's version and build, the core's revision, the network's protocol, Copy version info); Join a network (on the main screen while the phone is not set up) adds the phone with an invitation; Advanced has the keys, the network package (and its removal) and signing a draft, for setting up by hand. Devices are the phone's peers with the core's `state`; since the phone keeps no persistent keepalive, the words are about recent contact (Contact N ago, Last contact N ago, No contact yet), not whether a device is on. The main screen lists all devices when there are at most 5, otherwise up to 4 with recent contact and All devices (N), a screen with search, the filters All, Recent, Earlier and Relay and groups that fold.

Networks behind the owner's other devices (a Mac acting as a gateway, `docs/agent.md`, "Gateway" and "Phone"): the gateways are the owner's personal devices that are the phone's peers and have IPv4 Routes in force. The main screen has one row per gateway under Reach networks through (those in use first, up to 3, then All gateways (N)), "Through <name>" with a one-line summary (for example 5 of 6 networks active) and a switch; tapping the row opens the gateway: the same switch and each of its networks with its state and what it means. Switching it on chooses all of that gateway's prefixes, including those it publishes later; it writes `writ/gateways.json` in the App Group and asks the extension to reload it. A gateway whose prefixes overlap those of a chosen gateway cannot be switched on and says why; if two chosen gateways come to overlap later, the overlapping prefixes go through neither. The extension routes the chosen prefixes into the tunnel (`NEIPv4Settings`: the phone's IPv4 address as a /32, the chosen prefixes as included routes) right after the core starts (those the stored ledger gives; a new ledger gives none until its first plan), at once when the choice changes and within 30 s when the phone's IPv4 address or a chosen gateway's Routes change (5 s while it is not known yet; until then the source is 192.0.0.8 and the packets are dropped in the tunnel). The phone needs an IPv4 address in the network (enrol it with `-ipv4`), the package needs the anchor's relay (`writ chain bundle … -relay IP:PORT`), and the gateway reaches the phone only through that relay.

## Build

Needs Go and Xcode with the iOS SDK.

```sh
xcodebuild -project ios/Writ.xcodeproj -scheme Writ -sdk iphoneos -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

For the simulator (Apple silicon; the tunnel does not come up there, the rest of the app runs):

```sh
xcodebuild -project ios/Writ.xcodeproj -scheme Writ -sdk iphonesimulator -destination 'platform=iOS Simulator,name=iPhone 17' ARCHS=arm64 build
```

The Core target runs `build-core.sh` on every build (Go's cache makes it quick). The minimum iOS is the build setting `IPHONEOS_DEPLOYMENT_TARGET` of the project (27.0, both configurations); `build-core.sh` takes the same value. Set it to the phone's iOS version if that is older; the Swift code needs iOS 16 or later.

## Once, by hand

1. Xcode → Settings → Accounts: sign in with the Apple ID of the paid developer account.
2. Open `ios/Writ.xcodeproj`. For the targets Writ and Tunnel, Signing & Capabilities: choose the Team, keep "Automatically manage signing". Xcode creates the App IDs `de.klementev.writ` and `de.klementev.writ.tunnel` with the capabilities of the entitlements files: Network Extensions (Packet Tunnel) and App Groups (`group.de.klementev.writ`). If the App Group is not created, create it once at developer.apple.com → Identifiers → App Groups and tick it in both targets. The Keychain items use the App Group as their access group, so Keychain Sharing is not needed.
3. Connect the iPhone by cable, tap "Trust This Computer", then Settings → Privacy & Security → Developer Mode → on, and restart the phone. Xcode registers the device.
4. Select the iPhone as the run destination and Run (scheme Writ).
5. On the first "Turn on" the phone asks to add a VPN configuration: allow it.

## Join a network

1. Mac: `writ invite -as me -era root:2 -bundle phone.json -personal` (`docs/cli.md`; `phone.json` from `writ chain bundle`, step 2 below). It shows a QR code.
2. Phone: Join a network, check the name (lowercase letters, digits and dashes), Scan the invitation. The scanner reads QR codes only and takes only a writ invitation, never a link; there is no paste on a phone (the simulator build has one, for testing).
3. Type the code the phone shows into the Mac, then the code the Mac shows into the phone. One try each: a wrong code ends the invitation.
4. The phone saves the network package and signs; the Mac sends the Enroll. Added: turn the VPN on. Refused for now or Outcome unknown: the package stays; if the phone is not in the network by the time shown, remove the package in Advanced, Network package, and ask for a new invitation. Cancelled: nothing is saved.

The phone uses its keys from the Keychain, making them if there are none. An invitation works once on a phone: the phone records it (in `invitations` in the app group's directory) before it answers, and refuses it again until it expires. The screen stays awake while joining; after the codes the phone finishes in the background for as long as iOS allows, and an interrupted wait ends as Outcome unknown.

## Enrol the phone by hand

The commands follow `docs/quickstart.md`: `me` holds the era `root:2`, `ops` the era `root:1`, the server is the Enroll `ops:1` and `203.0.113.10` its public IPv4 address. Drafts and the package cross the Universal Clipboard (same Apple ID on the Mac and the phone, Handoff on) as base64.

1. Phone, Keys: "Create keys". Copy the node key and the WireGuard key to the Mac.
2. Mac: write the network package and copy it:

   ```sh
   writ chain bundle -server ops:1 -endpoint 203.0.113.10:51820 -out phone.json
   base64 -i phone.json | pbcopy
   ```

   Phone, Network: "Paste package", compare the network, the anchor and the trusted block with what the command printed, "Save".
3. Mac: queue the Enroll, sign it as `me` and copy the draft (`writ op` prints the draft's name, `queued me:N`):

   ```sh
   writ op enroll -as me -era root:2 -node ed25519:<node> -wg <wireguard> -name iphone -personal
   writ sign me:N -key me
   ME=$(writ key show me | awk '/^id/ {print $2}')
   base64 -i ~/.writ/queue/$ME/N.draft | pbcopy
   ```

   Phone, Sign: "Paste draft", read what will be signed (an Enroll of this phone's keys in this network), "Sign and copy".
4. Mac: put the signed draft back and submit:

   ```sh
   pbpaste | base64 -d > ~/.writ/queue/$ME/N.draft
   writ queue
   writ chain submit
   ```

5. Mac: the Allow `@me → infra/server tcp:3000` of the quickstart already covers the phone. Names need the server's DNS too:

   ```sh
   writ op allow -as ops -era root:1 -from @me -to infra/server -ports udp:53
   writ sign ops:N -key ops
   writ chain submit
   ```

6. Phone, Tunnel: "Turn on". The status turns fresh within a second or two of the first start or of a reboot of the phone (the first freshness round is checked against the wall clock); then `http://server.infra.home.internal:3000` opens in Safari.

A new package (after "Trust expired" or "The package doesn't match the network") is made with step 2 and saved in Advanced, Network package; turn the tunnel off and on to use it. A package for the same network and keys never removes this iPhone's history: a newer trusted block is checked by climbing from it, a wrong one is used only while it is saved, and saving the working package again restores the phone. "Start over…" (on the Start over and Stopped banners and in Details) asks first, turns the VPN off, removes the copy of the history and replays it from the beginning; the keys, the package and the chosen gateways stay.

To enrol the phone again (for example to give it an IPv4 address): turn the tunnel off, then Keys: "New keys". The old keys are deleted from the Keychain for good and the chosen networks are cleared; the core starts a new ledger for the new keys on the next start. Copy the new keys to the Mac (step 1) and enrol them with steps 2–4, the Enroll with `-replace <the old Enroll>` and a new name (`writ op enroll … -name iphone2 -personal -ipv4 100.64.0.11 -replace me:2.0`): the old node leaves the network with that Enroll, and its name and address stay held for the quarantine (7 days by default). The app cannot co-sign a transfer of the old name (`-transfer`): that needs the old node's key, and the app signs only with its current keys. Choose the networks behind your devices again on the Tunnel screen.
