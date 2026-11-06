import Foundation

enum Health: Equatable {
    case connected
    case connecting
    case off
    case error

    var symbol: String {
        switch self {
        case .connected: return "network"
        case .connecting: return "network.badge.shield.half.filled"
        case .off: return "network.slash"
        case .error: return "exclamationmark.triangle"
        }
    }
}

struct Summary: Equatable {
    let health: Health
    let title: String

    init(_ reading: Reading, loaded: Bool) {
        switch reading {
        case .status(let s) where s.fresh && s.up:
            (health, title) = (.connected, "Connected")
        case .status(let s) where !s.error.isEmpty:
            (health, title) = (.error, "Error")
        case .status(let s) where !s.fresh:
            (health, title) = (.connecting, "Connecting")
        case .status:
            (health, title) = (.connecting, "Not in the network")
        case .noSocket where loaded:
            (health, title) = (.connecting, "Starting")
        case .noSocket:
            (health, title) = (.off, "Off")
        case .busy:
            (health, title) = (.connecting, "Busy")
        case .noAnswer:
            (health, title) = (.error, "No answer")
        }
    }
}

enum Format {
    static func age(_ seconds: Int64) -> String {
        switch seconds {
        case ..<0: return "0s"
        case ..<60: return "\(seconds)s"
        case ..<3600: return "\(seconds / 60)m"
        case ..<86400: return "\(seconds / 3600)h"
        default: return "\(seconds / 86400)d"
        }
    }

    static func clock(_ seconds: Int64) -> String {
        let s = max(seconds, 0)
        return String(format: "%lld:%02lld", s / 60, s % 60)
    }

    static func handshake(_ at: Int64, now: Int64) -> String {
        at == 0 ? "no handshake" : age(now - at) + " ago"
    }
}
