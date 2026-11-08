import Foundation

enum Health: Equatable, CaseIterable {
    case connected
    case connecting
    case off
    case error

    var icon: String {
        switch self {
        case .connected: return "menubar-connected"
        case .connecting: return "menubar-connecting"
        case .off: return "menubar-off"
        case .error: return "menubar-error"
        }
    }
}

struct Summary: Equatable {
    static let expired = "follow: the trusted header is older than the trusting period"
    static let old = "follow: the ledger is older than the trusting period"
    static let log = "/var/log/writ-agent.log"
    static let stuck: Int64 = 30

    static func expired(_ error: String) -> Bool { error.contains(expired) || error.contains(old) }

    let health: Health
    let title: String
    let detail: String
    let explain: String

    init(_ reading: Reading, loaded: Bool, now: Int64, noSocketSince: Int64? = nil) {
        switch reading {
        case .status(let s) where Self.expired(s.error):
            (health, title, detail) = (.error, "Trust expired", "Not connected · needs a new network package")
            explain = "Offline longer than the network's trusting period."
        case .noSocket where loaded && noSocketSince.map { now - $0 >= Self.stuck } == true:
            (health, title, detail) = (.error, "Not starting", "The agent keeps stopping")
            explain = "Often: offline past the trusting period. sudo tail \(Self.log)"
        case .status(let s) where s.fresh && s.up:
            (health, title, detail, explain) = (.connected, "Connected", Self.checked(s, now: now), "")
        case .status(let s) where s.fresh:
            (health, title, detail) = (.connecting, "Not in the network", "Up to date, but this Mac has no place in the network")
            explain = "No enrolled node in force has this Mac's keys."
        case .status(let s) where s.lastRound == 0:
            (health, title, detail, explain) = (.connecting, "Connecting", "First check of the network", "")
        case .status(let s):
            (health, title, detail) = (.connecting, "Paused: out of date", Self.checked(s, now: now))
            explain = "Traffic waits until this Mac confirms who is in the network."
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
