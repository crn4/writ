import NetworkExtension
import SwiftUI

@MainActor
final class TunnelControl: ObservableObject {
    static let provider = "de.klementev.writ.tunnel"

    @Published private(set) var state: NEVPNStatus = .invalid
    @Published private(set) var status: CoreStatus?
    @Published var error: String?
    private var manager: NETunnelProviderManager?

    func load() async {
        do {
            manager = try await NETunnelProviderManager.loadAllFromPreferences().first
            state = manager?.connection.status ?? .invalid
            if state == .disconnected { await fetchLastError() }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func start() async {
        error = nil
        do {
            guard try Store.loadPackage() != nil, try Store.loadKeys() != nil else {
                throw CoreError("create keys and save a network package first")
            }
            let manager = self.manager ?? NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.provider
            proto.serverAddress = "writ"
            manager.protocolConfiguration = proto
            manager.localizedDescription = "writ"
            manager.isOnDemandEnabled = false
            manager.isEnabled = true
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
            self.manager = manager
            try manager.connection.startVPNTunnel()
            state = .connecting
        } catch {
            self.error = error.localizedDescription
        }
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
    }

    private func fetchLastError() async {
        do {
            try await manager?.connection.fetchLastDisconnectError()
        } catch {
            self.error = error.localizedDescription
        }
    }

    func choose(_ gateways: [String]) async {
        error = nil
        do {
            try Store.saveGateways(gateways)
        } catch {
            self.error = error.localizedDescription
            return
        }
        await poll("routes")
    }

    func poll(_ message: String = "status") async {
        let previous = state
        state = manager?.connection.status ?? .invalid
        if state == .disconnected, previous != .disconnected {
            await fetchLastError()
        }
        guard state == .connected, let session = manager?.connection as? NETunnelProviderSession else {
            status = nil
            return
        }
        let reply: Data? = await withCheckedContinuation { done in
            do {
                try session.sendProviderMessage(Data(message.utf8)) { done.resume(returning: $0) }
            } catch {
                done.resume(returning: nil)
            }
        }
        status = reply.flatMap { try? Core.decodeStatus($0) }
    }
}

struct TunnelScreen: View {
    @StateObject private var control = TunnelControl()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Field(title: "VPN", value: Self.name(control.state))
                    switch control.state {
                    case .connected, .connecting, .reasserting:
                        Button("Turn off") { control.stop() }
                        Button("Refresh now") { Task { await control.poll("round") } }
                    default:
                        Button("Turn on") { Task { await control.start() } }
                    }
                }
                if let status = control.status {
                    RoutesSection(status: status) { gateways in Task { await control.choose(gateways) } }
                    StatusSection(status: status)
                }
                if let error = control.error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Tunnel")
            .task {
                await control.load()
                while !Task.isCancelled {
                    await control.poll()
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }

    static func name(_ state: NEVPNStatus) -> String {
        switch state {
        case .connected: "on"
        case .connecting: "connecting"
        case .disconnecting: "disconnecting"
        case .reasserting: "reconnecting"
        case .disconnected: "off"
        default: "not configured"
        }
    }
}

struct RoutesSection: View {
    let status: CoreStatus
    let choose: ([String]) -> Void

    private var gateways: [GatewayEntry] { status.gateways ?? [] }
    private var chosen: [String] { gateways.filter(\.on).map(\.gateway) }

    var body: some View {
        if !gateways.isEmpty || status.routesError != nil {
            Section("Networks behind your devices") {
                ForEach(gateways, id: \.gateway) { gw in
                    let name = gw.name ?? String(gw.gateway.prefix(16))
                    let prefixes = gw.prefixes ?? []
                    Toggle(isOn: Binding(get: { gw.on }, set: { on in
                        choose(on ? chosen + [gw.gateway] : chosen.filter { $0 != gw.gateway })
                    })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Through \(name)")
                            if !gw.on, let blocked = gw.blocked {
                                Text("Unavailable: \(blocked)").font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                    .disabled(!gw.on && gw.blocked != nil)
                    DisclosureGroup(prefixes.count == 1 ? "1 network" : "\(prefixes.count) networks") {
                        if prefixes.isEmpty {
                            Text("no Routes in force").font(.caption).foregroundStyle(.secondary)
                        }
                        ForEach(prefixes, id: \.self) { p in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(p.prefix).font(.system(.body, design: .monospaced))
                                Text(p.state).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                if !chosen.isEmpty, status.ipv4 == nil {
                    Text("This phone has no IPv4 address in the network yet: the chosen networks go into the tunnel and are dropped there until it has one (enrol it with an IPv4 address).").foregroundStyle(.red)
                }
                if !chosen.isEmpty, status.relay == nil {
                    Text("The network package names no relay: make a new one with -relay.").foregroundStyle(.red)
                }
                if let routesError = status.routesError { Text(routesError).foregroundStyle(.red) }
            }
        }
    }
}

struct StatusSection: View {
    let status: CoreStatus

    var body: some View {
        Section("Status") {
            Text(Self.verdict(status)).bold()
            Field(title: "peers", value: "\(status.peers)")
            Field(title: "height", value: "\(status.height), trusted \(status.trustedHeight)")
            Field(title: "standing", value: status.standing)
            if let address = status.address { Field(title: "this phone", value: address) }
            if let ipv4 = status.ipv4 { Field(title: "this phone, IPv4", value: ipv4) }
            if let relay = status.relay { Field(title: "relay", value: "\(relay), \(status.relayRegistered == true ? "registered" : "not registered")") }
            if status.dns == "gateway", let servers = status.dnsServers {
                Field(title: "DNS", value: "through the gateway: \(servers.joined(separator: ", ")), public if silent")
            } else if status.dns == "server" {
                Field(title: "DNS", value: "the network's names only")
            }
            if status.conflicts > 0 { Field(title: "conflicting roots", value: "\(status.conflicts)") }
            Field(title: "memory", value: Self.memory(status))
        }
        if let log = status.log, !log.isEmpty {
            Section("Log") {
                Text(log.suffix(20).joined(separator: "\n")).font(.system(.caption2, design: .monospaced)).textSelection(.enabled)
            }
        }
    }

    static func verdict(_ s: CoreStatus) -> String {
        if s.standing == "refused" {
            if let refusal = s.refusal, refusal.contains("trusting period") {
                return "Trust expired, new package needed: run writ chain bundle on the Mac and paste it."
            }
            return "Start over: the ledger was refused (\(s.refusal ?? "unknown")). Paste a new network package."
        }
        if let error = s.error { return "Stopped: \(error)" }
        if !s.running { return "Stopped" }
        if s.standing == "pending" { return "Catching up with the trusted block" }
        if !s.fresh { return "Not fresh: no access until a freshness round succeeds (about 2.5 min after a start)" }
        return s.up ? "Fresh, tunnel up" : "Fresh, tunnel not up yet"
    }

    static func memory(_ s: CoreStatus) -> String {
        let mb = { (b: UInt64) in String(format: "%.1f MB", Double(b) / 1_048_576) }
        var parts = ["Go heap \(mb(s.heapBytes))", "Go total \(mb(s.goMemoryBytes))", "\(s.goroutines) goroutines"]
        if let f = s.footprintBytes { parts.append("footprint \(mb(f))") }
        if let a = s.availableBytes { parts.append("available \(mb(a))") }
        return parts.joined(separator: ", ")
    }
}
