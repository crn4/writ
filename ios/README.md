# writ for iPhone

A SwiftUI app and a Packet Tunnel network extension on top of the phone core (`cmd/writ-ios`, see `docs/agent.md`, "Phone"). The phone is a personal device of `me` and a client only: it reaches the server of the network package through the tunnel, by address and by name, and checks the chain itself.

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

Without chosen routes the tunnel routes only the network's /48 (the phone's own address is a /128 in it) and the network's IPv4 range 100.64.0.0/10 (the tunnel's IPv4 address is the phone's own, or the unassigned 192.0.0.8 until the core knows it), and it sends only the names of `NETWORK.internal` to the server's DNS service, through the tunnel; everything else, including the core's own TLS to the anchors, uses the normal network. While the core is not fresh the tunnel has no peer, so packets to the network are dropped. The VPN is started by hand; there is no On Demand. A packet to an address in 100.64.0.0/10 that no peer holds is dropped in the tunnel. The tunnel's routes are enforced over the local network's (`enforceRoutes`, local networks not excluded), so a local network with a longer route into the network's addresses or a chosen gateway prefix, including a Wi‑Fi whose own subnet lies in them, does not get that traffic: its hosts in those ranges are reached only through the tunnel while the VPN is on (so unreachable unless a chosen gateway forwards to them), and if its DNS server lies there while no gateway's DNS is in use (other names then go to the Wi‑Fi's resolver), names outside the network stop resolving there and the phone looks offline until the VPN is turned off (expected from the SDK's description; to be confirmed on a device, as are DHCP and a captive portal on such a network). The app saves this with every start from its switch; the tunnel refuses to start with a configuration saved by an older version (a start from Settings or Control Center before the VPN was first turned on with the app's switch after an update), and the app then asks to turn the VPN on with its own switch once. While the VPN is on, hosts in 100.64.0.0/10 that the phone would reach through its default route (a carrier's own services) are unreachable.

The app is one screen: the VPN switch and the state in words (Connected with the time of the last check, Connecting, Paused: out of date, Trust expired, Update the app, Start over, The package doesn't match the network, Stopped, Off, Not set up; after the extension stops on a refused ledger or an expired trust, the reason it gave stays on the Off screen with its fix until the VPN is turned on again), one banner per problem with at most one action, the gateways and the devices; Details has the block, the anchors (N of M answering among those asked so far, and how many are not asked yet, at most 3 that do not answer with why, and the Anchors screen with search and the groups Not answering, Not asked yet and Answering, folded above 5), addresses, relay, DNS, memory, the log, Check now, About and Start over (the app's version and build, the core's revision, the rules version in force at the head (shown as Protocol), Copy version info); Join a network (on the main screen while the phone is not set up) adds the phone with an invitation; Advanced has the network package (to paste a newer one) and Leave this network. Devices are the phone's peers with the core's `state`; since the phone keeps no persistent keepalive, the words are about recent contact (Contact N ago, Last contact N ago, No contact yet), not whether a device is on. The main screen lists all devices when there are at most 5, otherwise up to 4 with recent contact and All devices (N), a screen with search, the filters All, Recent, Earlier and Relay and groups that fold.

Networks behind the owner's other devices (a Mac acting as a gateway, `docs/agent.md`, "Gateway" and "Phone"): the gateways are the owner's personal devices that are the phone's peers and have IPv4 Routes in force. The main screen has one row per gateway under Reach networks through (those in use first, up to 3, then All gateways (N)), "Through <name>" with a one-line summary (for example 5 of 6 networks active) and a switch; tapping the row opens the gateway: the same switch and each of its networks with its state and what it means. Switching it on chooses all of that gateway's prefixes, including those it publishes later; it writes `writ/gateways.json` in the App Group and asks the extension to reload it. A gateway whose prefixes overlap those of a chosen gateway cannot be switched on and says why; if two chosen gateways come to overlap later, the overlapping prefixes go through neither. The extension routes the chosen prefixes into the tunnel (`NEIPv4Settings`: the phone's IPv4 address as a /32, the chosen prefixes as included routes beside 100.64.0.0/10) right after the core starts (those the stored ledger gives; a new ledger gives none until its first plan), at once when the choice changes, and as soon as the core installs the plan that carries a new IPv4 address, a gateway's changed Routes or the gateway's DNS, also the first plan after a start (until the address is known the source is 192.0.0.8 and the packets are dropped in the tunnel). The phone needs an IPv4 address in the network (`writ invite` gives one), the package needs a relay (`writ chain bundle … -relay RELAYS`, one per anchor), and the gateway reaches the phone only through the relay the phone registered on (the gateway's agent registers on every relay of its config).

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

1. Mac, once per network: `writ chain bundle -server ops:1 -endpoint 203.0.113.10:51820 -relay 203.0.113.10:26662` (`docs/cli.md`) tells `writ invite` which server and relay new devices use. Run it again when one of them changes.
2. Mac: `writ invite`. It picks the inviting key and era, prints them, asks for the passphrase and shows a QR code.
3. Phone: Join a network, check the name (lowercase letters, digits and dashes; capitals become lowercase, and a character that is not allowed is named in red under the field), Scan the invitation. The phone asks for the camera the first time; if the camera was refused, the screen says so and opens Settings. The scanner reads QR codes only and takes only a writ invitation, never a link; there is no paste on a phone (the simulator build has one, for testing).
4. Type the code the phone shows into the Mac. The Mac then shows a second code: tap the same code among the three on the phone. A wrong code on either side, or "None of these", ends the invitation, and the Mac signs nothing. If the phone's choice came before the Mac took its code and the Mac then refused the code or ran out of time, the Mac tells the phone the invitation was cancelled and the phone removes what it saved.
5. The phone saves the network package and signs; the Mac sends the Enroll with a new IPv4 address. Added: turn the VPN on. Refused for now or Outcome unknown: the package stays; if the phone is not in the network by the time shown, leave the network in Advanced and ask for a new invitation. Cancelled: nothing is saved.

The phone resolves names through the server's DNS, so the owner allows `@me` to the server on `udp:53` once (`writ op allow -as ops -era root:1 -from @me -to infra/server -ports udp:53`, `docs/quickstart.md`).

Each join makes new keys: the old ones in the Keychain, if any, are replaced and the chosen gateways are cleared before the phone answers, so a key is never offered twice. Join is offered only while the phone has no network package. An invitation works once on a phone: the phone records it (in `invitations` in the app group's directory) before it answers, and refuses it again until it expires. The screen stays awake while joining; after the codes the phone finishes in the background for as long as iOS allows, and an interrupted wait ends as Outcome unknown.

Advanced, Leave this network deletes the keys, the network package, the chosen gateways and the copy of the history; it is offered only while the VPN is off, and says so. The network keeps the phone's entry until the owner retires it (`writ op retire`); to come back, the phone joins again with a new invitation and a new name (the old name and address stay held for the quarantine, 7 days by default).

A new package (after "Trust expired", "The package doesn't match the network", or when the app says the package is of the first version, with a single anchor) is made on the Mac with `writ chain bundle … -out phone.json`, copied as base64 (`base64 -i phone.json | pbcopy`, Universal Clipboard) and saved in Advanced, Network package; turn the tunnel off and on to use it. A package for the same network and keys never removes this iPhone's history before a new one checks: a newer trusted block is reached from a snapshot below it, built beside the old history and swapped in only once the block's hash matches (or, with snapshots off or none to take, by climbing from the old history), a wrong one is used only while it is saved, and saving the working package again restores the phone. "Start over…" (on the Start over and Stopped banners and in Details) asks first, turns the VPN off, removes the copy of the history and fetches it again; the keys, the package and the chosen gateways stay.
