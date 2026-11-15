# WritBar

A menu bar app for a Mac that runs the writ agent as a launchd daemon (`docs/agent.md`, macOS service). It reads only the agent's status socket, `/var/run/writ-agent/status.sock`, which accepts no commands and answers only root and the user named in the agent's `status.user`; set it to the user who runs the app (`"status": {"user": "<name>"}` in `/etc/writ/agent.json`, then restart the agent). It never touches the control socket.

The icon shows the state:

| Icon | State |
| --- | --- |
| the whole mark (`menubar-connected`) | connected: fresh and the tunnel is up |
| the mark with its last link (the right upstroke) faint (`menubar-attention`) | connected with anchor trouble: an anchor of the status's `anchors` has failed at least twice while others answered (`fails` ≥ 2, `error` neither empty nor `ahead`) and gave no counted answer for 10 min or none since the agent started (a round usually asks one anchor, so with 4 anchors a dead one shows typically 15–35 min after it stops) — with one such anchor the network still works on the others and the menu names the anchor and why; with more it says how many are failing and that a third or more failing stops the network (`defaults write org.writ.bar anchorWarningSeconds N` changes the 10 min) |
| the mark with every link faint (`menubar-connecting`) | connecting: not fresh yet or stale, starting (the daemon is loaded and its status socket has been gone for less than 30 s), fresh but not in the network, or busy (the agent has turned the app away for more than 30 s since its last answer); an error the agent reports other than an expired trust never changes the icon by itself: the state follows `fresh` and `up`, and Details offers **Copy error text** |
| the whole mark faint (`menubar-off`) | off: no status socket and the daemon is not loaded |
| the mark without its last link and with an exclamation mark (`menubar-error`) | error: the trust expired (the status's `code` is `expired`), the daemon is loaded but its status socket has been gone for 30 s (Not starting), or the socket gives no readable answer (also when the socket refuses the connection because `status.user` is not this user) |

When the agent closes the connection without an answer because it is serving as many callers as it allows, the menu keeps the last answer for up to 30 s.

The menu starts with the state in words (Connected, Connected · anchor trouble, Paused: out of date, Trust expired, Connecting, Not in the network, Starting, Not starting, Off, Busy, No answer; an expired trust shows as Trust expired while the agent keeps running (as after a reboot), or as Not starting when the agent exits on it and launchd keeps restarting it: Not starting means the daemon is loaded but its status socket has been gone for 30 s, often for that reason, see `sudo tail /var/log/writ-agent.log`) and when the network was last checked; Details lists every anchor with its last answer or why it failed. Then the network, this Mac (its addresses are copied from the submenu) and the devices: `X of Y online`, each device with a green dot, a grey ring or a dotted ring (the state's colour as well as its shape and word; the state line has its own coloured mark) and the words online · direct or via relay, offline · last seen N ago, or never connected (the agent's `state`; an older agent without it is judged here by the same 3-minute rule). With up to 5 devices the menu lists them all; with more it lists up to 5 online devices, most recent contact first, says how many more are online, and **All devices (N)…** (⌘D) opens a window with search by name or address, the filters All, Online, Offline and Via relay with their counts, and the groups Online, Offline and Never connected, which fold (a group of more than 5 starts folded, except Online). **Details** has the block number, the last check, how long access stays valid, DNS, **Copy error text** when the agent reports an error, and below it the app's version, build and revision, the agent's revision, the network and its protocol, and **Copy version info**. The status is read every 10 s while the menu is closed and once when it opens; while it is open the menu does not change, so its submenus stay put.

**Invite a device…** (⌘I) opens a window that runs `writ invite -json` (`docs/cli.md`, "Invite") from `/usr/local/bin/writ`, `/opt/homebrew/bin/writ` or `~/go/bin/writ`, the first that exists, as the logged-in user with the usual home (`~/.writ` or `WRIT_HOME`). It does not hold the key and checks nothing itself: the command does every check and signs. The window chooses a personal device or a server in an area, with tags and an IPv4 address under Advanced; asks for the key's passphrase in a secure field ("Inviting as" the chosen key and era) and types it into a pseudo-terminal the app gives `writ` as standard input, once `writ` has turned the terminal's echo off (the passphrase is never stored or passed on the command line); shows the invitation as a QR code with the time left and as text to copy for `sudo writ-agent join`; shows the device's request (name, platform, personal or server, IPv4, node key, and the Enroll under What will be signed) and asks for the code the device shows; then shows the second code, to choose on an iPhone or to type on a Linux or macOS device, and the result. Cancel types an empty code while the code is asked (the device is told the invitation was cancelled) and otherwise stops `writ`, which leaves nothing behind before the device's signature. Once the device has signed (`writ` says so), Cancel is gone: `writ` signs, submits and waits for the block, and closing the window or quitting the app leaves it running to the end; if it stops anyway, the window says the device may still be added and to check `writ chain show`. Closing the window or quitting the app before that stops `writ`. Another invitation can start only after `writ` has exited.

**Disconnect…** and **Connect…** run `launchctl bootout system/org.writ.agent` and `launchctl bootstrap system /Library/LaunchDaemons/org.writ.agent.plist` after the system asks for an administrator's password; the app itself runs as the logged-in user and holds no privileges. Disconnecting lasts until the next boot, when launchd loads the daemon again.

## Build

Needs Xcode (macOS 15 or later):

```sh
macos/WritBar/build.sh      # builds macos/WritBar/build/WritBar.app, signed ad hoc
cd macos/WritBar && swift test
```

## Run and start at login

Run it from the build directory with `open macos/WritBar/build/WritBar.app`, or copy `WritBar.app` to `/Applications` first. **Open at Login** in the menu registers the app as a login item (System Settings, General, Login Items) from where it is; move the app before turning it on.
