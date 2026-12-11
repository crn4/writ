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
        Window("Devices", id: DevicesWindow.id) {
            DevicesWindow(agent: agent)
        }
        .defaultSize(width: 680, height: 520)
        .defaultLaunchBehavior(.suppressed)
        Window("Anchors", id: AnchorsWindow.id) {
            AnchorsWindow(agent: agent)
        }
        .defaultSize(width: 680, height: 520)
        .defaultLaunchBehavior(.suppressed)
        Window("Invite a device", id: InviteWindow.id) {
            InviteWindow()
        }
        .windowResizability(.contentSize)
        .defaultLaunchBehavior(.suppressed)
    }
}

@MainActor
enum MenuIcon {
    private static let connected = load(.connected)
    private static let attention = load(.attention)
    private static let connecting = load(.connecting)
    private static let off = load(.off)
    private static let error = load(.error)

    static func image(_ health: Health) -> NSImage {
        switch health {
        case .connected: return connected
        case .attention: return attention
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
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let summary = agent.summary
        Section {
            Label { Text(summary.title) } icon: { Image(nsImage: Glyph.image(summary.symbol, summary.color)) }
            Text(summary.detail)
            if !summary.explain.isEmpty {
                Text(summary.explain)
            }
        }
        if let s = agent.status {
            Text("Network \(s.network)")
            Divider()
            Menu("This Mac  \(Device.short(s.name).isEmpty ? "no name" : Device.short(s.name))") {
                AddressItems(name: s.name, ipv6: s.ipv6, ipv4: s.ipv4)
            }
            Divider()
            DeviceItems(list: DeviceList(s.peers, now: now), up: s.up, now: now) {
                NSApp.activate()
                openWindow(id: DevicesWindow.id)
            }
            Divider()
            Menu("Details") {
                DetailItems(status: s, now: now, about: agent.about) {
                    NSApp.activate()
                    openWindow(id: AnchorsWindow.id)
                }
            }
        } else {
            Menu("Details") {
                AboutItems(about: agent.about)
            }
        }
        if !agent.actionError.isEmpty {
            Text(agent.actionError)
        }
        Divider()
        Button("Invite a device…") {
            NSApp.activate()
            openWindow(id: InviteWindow.id)
        }
        .keyboardShortcut("i")
        if agent.loaded {
            Button("Disconnect…") { agent.turnOff() }
        } else {
            Button("Connect…") { agent.turnOn() }
        }
        Toggle("Open at Login", isOn: Binding(get: { agent.startsAtLogin }, set: { agent.setStartsAtLogin($0) }))
        Button("Quit writ") { NSApplication.shared.terminate(nil) }
    }
}

struct DeviceItems: View {
    let list: DeviceList
    let up: Bool
    let now: Int64
    let openAll: () -> Void

    var body: some View {
        if !up {
            Text("Devices")
            Text("Shown again when this Mac is connected.")
        } else if list.all.isEmpty {
            Text("No devices")
        } else {
            Text("Devices · " + list.heading)
            ForEach(list.menu) { d in
                Menu {
                    Text(d.contact(now: now))
                    AddressItems(name: d.peer.name, ipv6: d.peer.ipv6, ipv4: d.peer.ipv4)
                } label: {
                    Label { Text("\(d.name)  \(d.line(now: now))") } icon: { Image(nsImage: Glyph.image(d.state.symbol, d.state.color)) }
                }
            }
            if list.moreOnline > 0 {
                Text("\(String(list.moreOnline)) more online")
            }
            if list.needsWindow {
                Button("All devices (\(String(list.all.count)))…", action: openAll)
                    .keyboardShortcut("d")
            }
        }
    }
}

struct DetailItems: View {
    let status: AgentStatus
    let now: Int64
    let about: About
    let openAnchors: () -> Void

    var body: some View {
        Text("Block \(String(status.height))")
        Text(Summary.checked(status, now: now))
        if status.fresh {
            Text("Stays valid \(Format.clock(status.freshLeft)) more")
        }
        Text("DNS \(status.dns)")
        if let anchors = status.anchors, !anchors.isEmpty {
            let list = AnchorList(anchors)
            Divider()
            Text(list.heading)
            ForEach(Array(list.menu.enumerated()), id: \.offset) { Text(Summary.anchorLine($0.element, now: now)) }
            if let more = list.moreLine {
                Text(more)
            }
            Button("All anchors…", action: openAnchors)
        }
        if !status.error.isEmpty {
            Button("Copy error text") { Agent.copy(status.error) }
        }
        Divider()
        AboutItems(about: about)
    }
}

struct AboutItems: View {
    let about: About

    var body: some View {
        ForEach(about.lines, id: \.self) { Text($0) }
        Button("Copy version info") { Agent.copy(about.text) }
    }
}

struct AddressItems: View {
    let name: String
    let ipv6: String
    let ipv4: String

    var body: some View {
        if !name.isEmpty {
            Button("Copy \(name)") { Agent.copy(name) }
        }
        if !ipv6.isEmpty {
            Button("Copy \(ipv6)") { Agent.copy(ipv6) }
        }
        if !ipv4.isEmpty {
            Button("Copy \(ipv4)") { Agent.copy(ipv4) }
        }
    }
}

@MainActor
enum Glyph {
    private static var cache: [String: NSImage] = [:]

    static func image(_ symbol: String, _ color: NSColor) -> NSImage {
        let key = symbol + color.description
        if let i = cache[key] { return i }
        let config = NSImage.SymbolConfiguration(pointSize: 13, weight: .regular).applying(.init(paletteColors: [color]))
        let image = NSImage(systemSymbolName: symbol, accessibilityDescription: nil)?.withSymbolConfiguration(config) ?? NSImage()
        image.isTemplate = false
        cache[key] = image
        return image
    }
}

extension PeerState {
    var color: NSColor {
        switch self {
        case .online: return .systemGreen
        case .offline: return .secondaryLabelColor
        case .never: return .tertiaryLabelColor
        }
    }
}

extension Summary {
    var color: NSColor {
        switch health {
        case .connected: return .systemGreen
        case .attention: return .systemYellow
        case .connecting: return .systemOrange
        case .off: return .secondaryLabelColor
        case .error: return .systemRed
        }
    }

    var symbol: String {
        switch health {
        case .connected: return "checkmark.circle.fill"
        case .attention: return "exclamationmark.circle"
        case .connecting: return title == "Paused: out of date" ? "clock" : "circle.dashed"
        case .off: return "slash.circle"
        case .error: return "exclamationmark.triangle.fill"
        }
    }
}
