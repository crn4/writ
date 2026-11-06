import SwiftUI

@main
struct WritBarApp: App {
    @StateObject private var agent = Agent()

    var body: some Scene {
        MenuBarExtra {
            StatusMenu(agent: agent)
        } label: {
            Image(nsImage: MenuIcon.image(agent.summary.health))
                .accessibilityLabel("writ: \(agent.summary.title)")
        }
        .menuBarExtraStyle(.menu)
    }
}

@MainActor
enum MenuIcon {
    private static let connected = load(.connected)
    private static let connecting = load(.connecting)
    private static let off = load(.off)
    private static let error = load(.error)

    static func image(_ health: Health) -> NSImage {
        switch health {
        case .connected: return connected
        case .connecting: return connecting
        case .off: return off
        case .error: return error
        }
    }

    private static func load(_ health: Health) -> NSImage {
        let image = Bundle.module.image(forResource: health.icon)!
        image.isTemplate = true
        return image
    }
}

struct StatusMenu: View {
    @ObservedObject var agent: Agent

    var body: some View {
        let summary = agent.summary
        let now = Int64(Date().timeIntervalSince1970)
        Text("writ: \(summary.title)")
        if let s = agent.status {
            Text("Network: \(s.network)")
            Divider()
            Text("This Mac: \(s.name.isEmpty ? "no name" : s.name)")
            AddressItems(ipv6: s.ipv6, ipv4: s.ipv4)
            Divider()
            if s.peers.isEmpty {
                Text("No peers")
            } else {
                Text("Peers (\(s.peers.count))")
                ForEach(s.peers, id: \.ipv6) { p in
                    Menu("\(p.name.isEmpty ? p.ipv6 : p.name) · \(Format.handshake(p.handshake, now: now))\(p.relayed ? " · relayed" : "")") {
                        AddressItems(ipv6: p.ipv6, ipv4: p.ipv4)
                    }
                }
            }
            Divider()
            Text("Height \(s.height)")
            Text(s.fresh ? "Fresh for \(Format.clock(s.freshLeft))" : "Not fresh")
            if s.lastRound > 0 {
                Text("Last round \(Format.age(now - s.lastRound)) ago\(s.roundOk ? "" : ", failed")")
            }
            Text("DNS: \(s.dns)")
            if !s.error.isEmpty {
                Text("Error: \(s.error)")
            }
            if !s.version.isEmpty {
                Text("Agent \(s.version)")
            }
        } else if case .noAnswer(let why) = agent.reading {
            Text(why)
        }
        if !agent.actionError.isEmpty {
            Text(agent.actionError)
        }
        Divider()
        if agent.loaded {
            Button("Disconnect…") { agent.turnOff() }
        } else {
            Button("Connect…") { agent.turnOn() }
        }
        Toggle("Open at Login", isOn: Binding(get: { agent.startsAtLogin }, set: { agent.setStartsAtLogin($0) }))
        Button("Quit") { NSApplication.shared.terminate(nil) }
    }
}

struct AddressItems: View {
    let ipv6: String
    let ipv4: String

    var body: some View {
        if !ipv6.isEmpty {
            Button("Copy \(ipv6)") { Agent.copy(ipv6) }
        }
        if !ipv4.isEmpty {
            Button("Copy \(ipv4)") { Agent.copy(ipv4) }
        }
    }
}
