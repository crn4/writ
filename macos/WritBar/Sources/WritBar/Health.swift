import Foundation

enum Health: Equatable, CaseIterable {
    case connected
    case attention
    case connecting
    case off
    case error

    var icon: String {
        switch self {
        case .connected: return "menubar-connected"
        case .attention: return "menubar-attention"
        case .connecting: return "menubar-connecting"
        case .off: return "menubar-off"
        case .error: return "menubar-error"
        }
    }
}

struct Summary: Equatable {
    static let log = "/var/log/writ-agent.log"
    static let stuck: Int64 = 30
    static let anchorWarning: Int64 = 600
    static let anchorWarningKey = "anchorWarningSeconds"

    let health: Health
    let title: String
    let detail: String
    let explain: String

    init(_ reading: Reading, loaded: Bool, now: Int64, noSocketSince: Int64? = nil, anchorWarning: Int64 = Summary.anchorWarning) {
        switch reading {
        case .status(let s) where s.code == "update":
            (health, title, detail) = (.error, "Update writ", "Not connected · the network runs newer rules")
            explain = "The network switched to rules this version of writ does not know. Install the new release."
        case .status(let s) where s.code == "expired":
            (health, title, detail) = (.error, "Trust expired", "Not connected · needs a new network package")
            explain = "Offline longer than the network's trusting period."
        case .status(let s) where s.code == "snapshot":
            (health, title) = (.connecting, "Waiting for a snapshot")
            detail = s.error.isEmpty ? "Asking the anchors for the network's state" : s.error
            explain = "This Mac's ledger is empty or below its trusted block, so it downloads the network's state from an anchor first. On a slow link this takes a while."
        case .status(let s) where s.code == "starting":
            (health, title, detail, explain) = (.connecting, "Starting", "Opening the ledger", "")
        case .noSocket where loaded && noSocketSince.map { now - $0 >= Self.stuck } == true:
            (health, title, detail) = (.error, "Not starting", "The agent keeps stopping")
            explain = "Often: offline past the trusting period. sudo tail \(Self.log)"
        case .status(let s) where s.fresh && s.up:
            if let trouble = Self.anchorTrouble(s, now: now, after: anchorWarning) {
                (health, title, detail) = (.attention, "Connected · anchor trouble", trouble)
                explain = Self.failing(s, now: now, after: anchorWarning) > 1
                    ? "If a third or more of the anchors fail, the network stops. Check them now."
                    : "The network still works on the other anchors; with a third or more failing it stops."
            } else {
                (health, title, detail, explain) = (.connected, "Connected", Self.checked(s, now: now), "")
            }
        case .status(let s) where s.fresh:
            (health, title, detail) = (.connecting, "Not in the network", "Up to date, but this Mac has no place in the network")
            explain = "No enrolled node in force has this Mac's keys."
        case .status(let s) where s.lastRound == 0:
            (health, title, detail, explain) = (.connecting, "Connecting", "First check of the network", "")
        case .status(let s):
            (health, title, detail) = (.connecting, "Paused: out of date", Self.checked(s, now: now))
            explain = AnchorList.ownReference(s.anchors ?? [])
                ? "Restart the Mac: its saved time reference is ahead of the network, so no anchor's answer counts."
                : "Traffic waits until this Mac confirms who is in the network."
        case .noSocket where loaded:
            (health, title, detail, explain) = (.connecting, "Starting", "The agent is starting", "")
        case .noSocket:
            (health, title, detail, explain) = (.off, "Off", "The agent is not running", "")
        case .busy:
            (health, title, detail, explain) = (.connecting, "Busy", "The agent is answering other callers", "")
        case .noAnswer(let why):
            (health, title, detail, explain) = (.error, "No answer", why, "")
        }
    }

    static func troubled(_ a: AgentStatus.Anchor, now: Int64, after: Int64) -> Bool {
        guard a.lastTry > 0, !["", "ahead", "late"].contains(a.error), a.fails >= 2 else { return false }
        return a.lastOk == 0 || now - a.lastOk >= after
    }

    static func failing(_ s: AgentStatus, now: Int64, after: Int64) -> Int {
        (s.anchors ?? []).filter { troubled($0, now: now, after: after) }.count
    }

    static func anchorTrouble(_ s: AgentStatus, now: Int64, after: Int64) -> String? {
        let bad = (s.anchors ?? []).filter { troubled($0, now: now, after: after) }
        guard let first = bad.first else { return nil }
        if bad.count > 1 { return "\(bad.count) anchors are failing" }
        return anchorLine(first, now: now)
    }

    static func anchorLine(_ a: AgentStatus.Anchor, now: Int64) -> String {
        let host = Self.host(a.url)
        let since = a.lastOk > 0 ? " · last answer \(Format.ago(now - a.lastOk))" : ""
        switch a.error {
        case "": return a.lastTry > 0 ? "Anchor \(host) answers · checked \(Format.ago(now - a.lastTry))" : "Anchor \(host) not asked yet"
        case "ahead": return "Anchor \(host) is ahead of this Mac · checked \(Format.ago(now - a.lastTry))"
        case "unreachable": return "Anchor \(host) is not answering" + since
        case "tls": return "Anchor \(host) fails the TLS check" + since
        case "reference": return "Anchor \(host): its pulse is not counted: older than this Mac's saved time reference allows" + since
        case "late": return "Anchor \(host) answered after the time limit, as after this Mac slept" + since
        case "http 503": return "Anchor \(host) is not ready: clock not synchronized, no pulse yet, or its pulse is stale" + since
        case "invalid": return "Anchor \(host): its answer fails verification" + since
        case "stale": return "Anchor \(host): its pulse is not counted: behind or too old" + since
        default: return "Anchor \(host) answers \(a.error)" + since
        }
    }

    static func host(_ url: String) -> String {
        var h = url
        if let r = h.range(of: "://") { h = String(h[r.upperBound...]) }
        if h.hasPrefix("["), let close = h.firstIndex(of: "]") { return String(h[h.index(after: h.startIndex)..<close]) }
        if let colon = h.lastIndex(of: ":") { h = String(h[..<colon]) }
        return h
    }

    static func checked(_ s: AgentStatus, now: Int64) -> String {
        guard s.lastRound > 0 else { return "Not checked yet" }
        let ago = Format.ago(now - s.lastRound)
        if !s.roundOk { return "Last check failed \(ago) · retrying" }
        return s.fresh ? "Up to date · checked \(ago)" : "Last check \(ago)"
    }
}

enum Format {
    static func age(_ seconds: Int64) -> String {
        switch seconds {
        case ..<0: return "0 s"
        case ..<60: return "\(seconds) s"
        case ..<3600: return "\(seconds / 60) min"
        case ..<86400: return "\(seconds / 3600) h"
        default: return "\(seconds / 86400) d"
        }
    }

    static func ago(_ seconds: Int64) -> String { age(seconds) + " ago" }

    static func clock(_ seconds: Int64) -> String {
        let s = max(seconds, 0)
        return String(format: "%lld:%02lld", s / 60, s % 60)
    }
}
