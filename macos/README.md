# WritBar

A menu bar app for a Mac that runs the writ agent as a launchd daemon (`docs/agent.md`, macOS service). It reads only the agent's status socket, `/var/run/writ-agent/status.sock`, which accepts no commands and answers only root and the user named in the agent's `status.user`; set it to the user who runs the app (`"status": {"user": "<name>"}` in `/etc/writ/agent.json`, then restart the agent). It never touches the control socket.

The icon shows the state:

| Icon | State |
| --- | --- |
| `network` | connected: fresh and the tunnel is up |
| `network.badge.shield.half.filled` | connecting: not fresh yet or stale, starting, or fresh but not in the network |
| `network.slash` | off: no status socket and the daemon is not loaded |
| `exclamationmark.triangle` | error: the agent reports an error while not connected, or the socket gives no readable answer (also when the socket refuses the connection because `status.user` is not this user) |

When the agent closes the connection without an answer because it is serving as many callers as it allows, the menu keeps the last answer for up to 30 s.

The menu shows the network, this Mac's name and addresses, each peer with the age of its last handshake and whether it is relayed (its addresses are copied from its submenu), the chain height, how long the node stays fresh, the last freshness round, DNS, the last error and the agent's revision. The status is read every 2 s while the menu is open and every 10 s otherwise.

**Disconnect…** and **Connect…** run `launchctl bootout system/org.writ.agent` and `launchctl bootstrap system /Library/LaunchDaemons/org.writ.agent.plist` after the system asks for an administrator's password; the app itself runs as the logged-in user and holds no privileges. Disconnecting lasts until the next boot, when launchd loads the daemon again.

## Build

Needs Xcode (macOS 13 or later):

```sh
macos/WritBar/build.sh      # builds macos/WritBar/build/WritBar.app, signed ad hoc
cd macos/WritBar && swift test
```

## Run and start at login

Run it from the build directory with `open macos/WritBar/build/WritBar.app`, or copy `WritBar.app` to `/Applications` first. **Open at Login** in the menu registers the app as a login item (System Settings, General, Login Items) from where it is; move the app before turning it on.
