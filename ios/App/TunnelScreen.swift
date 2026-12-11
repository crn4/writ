import NetworkExtension
import SwiftUI
import UIKit

@MainActor
final class TunnelControl: ObservableObject {
    static let provider = "de.klementev.writ.tunnel"

    @Published private(set) var state: NEVPNStatus = .invalid
    @Published private(set) var status: CoreStatus?
    @Published var error: String?
    @Published private(set) var failure: String?
    @Published private(set) var starting = false
    @Published private(set) var configured = false
    private var manager: NETunnelProviderManager?

    func load() async {
        configured = ((try? Store.loadKeys()) ?? nil) != nil && ((try? Store.loadPackage()) ?? nil) != nil
        do {
            manager = try await NETunnelProviderManager.loadAllFromPreferences().first
            state = manager?.connection.status ?? .invalid
            if state == .disconnected { await fetchLastError() }
        } catch {
            self.error = error.localizedDescription
        }
    }

    func start() async {
        guard !starting else { return }
        starting = true
        defer { starting = false }
        error = nil
        failure = nil
        do {
            guard try Store.loadPackage() != nil, try Store.loadKeys() != nil else {
                throw CoreError("join a network first")
            }
            let manager = self.manager ?? NETunnelProviderManager()
            if self.manager != nil { try await manager.loadFromPreferences() }
            Self.configure(manager)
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

    static func configure(_ manager: NETunnelProviderManager) {
        let proto = NETunnelProviderProtocol()
        proto.providerBundleIdentifier = provider
        proto.serverAddress = "writ"
        proto.enforceRoutes = true
        proto.excludeLocalNetworks = false
        manager.protocolConfiguration = proto
        manager.localizedDescription = "writ"
        manager.isOnDemandEnabled = false
    }

    func stop() {
        manager?.connection.stopVPNTunnel()
    }

    func startOver() async {
        error = nil
        guard manager != nil else {
            error = "the VPN settings are not loaded; reopen the app and try again"
            return
        }
        stop()
        var stopped = false
        for _ in 0..<50 {
            let s = manager?.connection.status ?? .invalid
            if s == .disconnected || s == .invalid {
                stopped = true
                break
            }
            try? await Task.sleep(for: .milliseconds(200))
        }
        guard stopped else {
            error = "the VPN did not turn off; try again"
            return
        }
        do {
            try Core.reset(dir: Store.directory())
            failure = nil
        } catch {
            self.error = error.localizedDescription
            return
        }
        await start()
    }

    var off: Bool { !starting && (state == .disconnected || state == .invalid) }

    var running: Bool {
        switch state {
        case .connected, .connecting, .reasserting: return true
        default: return starting
        }
    }

    private func fetchLastError() async {
        do {
            try await manager?.connection.fetchLastDisconnectError()
        } catch {
            failure = error.localizedDescription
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

enum Route: Hashable {
    case devices, gateways, details, advanced, package, join, anchors
    case gateway(String)

    @ViewBuilder var screen: some View {
        switch self {
        case .devices: DevicesScreen()
        case .gateways: AllGatewaysScreen()
        case .details: DetailsScreen()
        case .anchors: AnchorsScreen()
        case .advanced: AdvancedScreen()
        case .package: PackageScreen()
        case .join: JoinScreen()
        case .gateway(let id): GatewayScreen(id: id)
        }
    }
}

enum Words {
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

enum Tone {
    case ok, busy, warn, error, off

    var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .busy: return "arrow.triangle.2.circlepath"
        case .warn: return "clock"
        case .error: return "exclamationmark.triangle.fill"
        case .off: return "slash.circle"
        }
    }

    var color: Color {
        switch self {
        case .ok: return .green
        case .busy: return .accentColor
        case .warn: return .orange
        case .error: return .red
        case .off: return .secondary
        }
    }
}

struct Problem: Equatable {
    let tone: Tone
    let title: String
    let body: String
    let fix: String?
}

struct PhoneSummary: Equatable {
    let tone: Tone
    let title: String
    let detail: String
    let problem: Problem?

    init(vpn: NEVPNStatus, status s: CoreStatus?, now: Int64, failure: String? = nil, configured: Bool = true) {
        switch vpn {
        case .connecting, .reasserting:
            (tone, title, detail, problem) = (.busy, "Connecting…", "Starting the tunnel", nil)
            return
        case .disconnecting:
            (tone, title, detail, problem) = (.busy, "Turning off…", "", nil)
            return
        case .connected:
            break
        case .invalid where !configured:
            (tone, title, detail, problem) = (.off, "Not set up", "Join a network below", nil)
            return
        default:
            (tone, title, detail) = (.off, "Off", "Turn on to reach your devices")
            problem = failure.map { Self.stopped(Self.coded($0)) }
            return
        }
        guard let s else {
            (tone, title, detail, problem) = (.busy, "Connecting…", "Waiting for the tunnel", nil)
            return
        }
        if s.standing == "refused" || s.error != nil || s.code == "expired" {
            let p = Self.stopped((s.code, s.standing == "refused" ? "ledger refused: " + (s.refusal ?? "unknown") : s.error ?? ""))
            (tone, title, detail, problem) = (.error, p.title, "Not connected", p)
            return
        }
        if !s.running {
            (tone, title, detail, problem) = (.error, "Stopped", "Not connected", nil)
            return
        }
        if s.standing == "pending" || (!s.fresh && s.lastRound == 0) {
            (tone, title, detail) = (.busy, "Connecting…", "First check of the network")
            problem = Problem(tone: .busy, title: "Catching up with the network", body: "Access starts after the first successful check. Usually about 2.5 minutes. If it never ends, paste a newer network package, or use Start over in Details.", fix: nil)
            return
        }
        if !s.fresh {
            (tone, title, detail) = (.warn, "Paused: out of date", Self.checked(s, now: now))
            problem = AnchorList.ownReference(s.anchors ?? [])
                ? Problem(tone: .warn, title: "Restart the iPhone", body: "Its saved time reference is ahead of the network, so no anchor's answer counts and traffic is paused. Restarting the iPhone clears it; if it does not, Start over is in Details.", fix: nil)
                : Problem(tone: .warn, title: "Traffic paused", body: "writ only passes traffic while this iPhone has recently confirmed who is in the network. Retrying now. If it stays paused for long, Start over is in Details.", fix: nil)
            return
        }
        if !s.up {
            (tone, title, detail) = (.warn, "Not in the network", "Up to date, but this iPhone has no place in the network")
            problem = nil
            return
        }
        (tone, title, detail, problem) = (.ok, "Connected", Self.checked(s, now: now), nil)
    }

    static func coded(_ text: String) -> (String?, String) {
        guard text.hasPrefix("["), let end = text.firstIndex(of: "]") else { return (nil, text) }
        let code = String(text[text.index(after: text.startIndex)..<end])
        return (code, text[text.index(after: end)...].trimmingCharacters(in: .whitespaces))
    }

    static func stopped(_ coded: (String?, String)) -> Problem {
        let (code, reason) = coded
        if code == "expired" {
            return Problem(tone: .error, title: "Trust expired",
                           body: "This iPhone was offline longer than the network allows, so it can't check the network on its own any more. On the Mac run writ chain bundle and paste the new package; the keys stay the same.",
                           fix: "Paste a new network package")
        }
        if code == "update" {
            return Problem(tone: .error, title: "Update the app",
                           body: "The network switched to rules this version of the app does not know, so it stopped following the network. Install the new version; the keys and this iPhone's history stay.",
                           fix: nil)
        }
        if code == "package" {
            return Problem(tone: .error, title: "The network package can't be used",
                           body: reason + " Make a new package on the Mac with writ chain bundle and paste it; the keys and this iPhone's history stay.",
                           fix: "Paste a new network package")
        }
        if code == "settings" {
            return Problem(tone: .error, title: "Turn the VPN on here",
                           body: "The VPN was started with settings saved by an older version of this app, which let a local network take the network's traffic. Turn it on with the switch in this app once; after that, Settings and Control Center work too.",
                           fix: nil)
        }
        if code == "root" {
            return Problem(tone: .error, title: "The package doesn't match the network",
                           body: "Its trusted block is not on the network's chain. Make a new package on the Mac with writ chain bundle and paste it; this iPhone's history is kept. If a new package does not help, the network was rebuilt: use Start over in Details.",
                           fix: "Paste a new network package")
        }
        if code == "busy" {
            return Problem(tone: .warn, title: "The network is busy",
                           body: "No anchor gave this iPhone the network's history this time (\(reason)). Check that the iPhone is online, then turn the VPN on again in a minute; nothing was saved, so the next start asks again.",
                           fix: nil)
        }
        if code == "refused" || code == "conflict" || code == "diverged" {
            return Problem(tone: .error, title: "Start over", body: "This iPhone's copy of the network's history was refused (\(reason)). Start over fetches it again; the keys and the package stay.", fix: ProblemBanner.startOver)
        }
        return Problem(tone: .error, title: "Stopped", body: reason + " If this repeats, Start over fetches the network's history on this iPhone again; the keys and the package stay.", fix: ProblemBanner.startOver)
    }

    static func checked(_ s: CoreStatus, now: Int64) -> String {
        guard let at = s.lastRound, at > 0 else { return "Not checked yet" }
        if s.roundOk == false { return "Last check failed \(Words.ago(now - at)) · retrying" }
        return s.fresh ? "Up to date · checked \(Words.ago(now - at))" : "Last check \(Words.ago(now - at))"
    }
}

enum Contact: String, CaseIterable {
    case online, offline, never

    static func of(_ d: DeviceEntry) -> Contact { Contact(rawValue: d.state) ?? (d.handshake == 0 ? .never : .offline) }

    var symbol: String {
        switch self {
        case .online: return "circle.fill"
        case .offline: return "circle"
        case .never: return "circle.dotted"
        }
    }

    var section: String {
        switch self {
        case .online: return "Recent contact"
        case .offline: return "Earlier"
        case .never: return "No contact yet"
        }
    }

    func line(_ d: DeviceEntry, now: Int64) -> String {
        let path = d.relayed ? "via relay" : "direct"
        switch self {
        case .online: return "Contact \(Words.ago(now - d.handshake)) · \(path)"
        case .offline: return "Last contact \(Words.ago(now - d.handshake))"
        case .never: return "No contact yet"
        }
    }
}

extension DeviceEntry {
    var shortName: String {
        let n = name.split(separator: ".").first.map(String.init) ?? ""
        return n.isEmpty ? ipv6 : n
    }

    func matches(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return q.isEmpty || [name, ipv6, ipv4].contains { $0.lowercased().contains(q) }
    }
}

enum AnchorState: String, CaseIterable {
    case failing, notAsked, answering

    static func of(_ a: AnchorEntry) -> AnchorState {
        if a.lastTry == 0 { return .notAsked }
        return ["", "ahead", "late"].contains(a.error) ? .answering : .failing
    }

    var section: String {
        switch self {
        case .failing: return "Not answering"
        case .notAsked: return "Not asked yet"
        case .answering: return "Answering"
        }
    }

    var symbol: String {
        switch self {
        case .failing: return "exclamationmark.circle"
        case .notAsked: return "circle.dotted"
        case .answering: return "circle.fill"
        }
    }
}

struct AnchorList: Equatable {
    static let shortList = 3

    let all: [AnchorEntry]

    init(_ anchors: [AnchorEntry]) {
        let rank: [AnchorState: Int] = [.failing: 0, .notAsked: 1, .answering: 2]
        all = anchors.enumerated().sorted { a, b in
            let (x, y) = (a.element, b.element)
            let (sx, sy) = (AnchorState.of(x), AnchorState.of(y))
            if sx != sy { return rank[sx]! < rank[sy]! }
            if sx == .failing {
                if (x.lastOk == 0) != (y.lastOk == 0) { return x.lastOk == 0 }
                if x.fails != y.fails { return x.fails > y.fails }
                if x.lastOk != y.lastOk { return x.lastOk < y.lastOk }
            }
            return a.offset < b.offset
        }.map(\.element)
    }

    var answering: Int { all.filter { AnchorState.of($0) == .answering }.count }
    var failing: [AnchorEntry] { all.filter { AnchorState.of($0) == .failing } }
    var notAsked: Int { all.filter { AnchorState.of($0) == .notAsked }.count }
    var summary: String {
        let asked = all.count - notAsked
        if asked == 0 && notAsked > 0 { return "not asked yet" }
        return "\(answering) of \(asked) answering" + (notAsked > 0 ? " · \(notAsked) not asked yet" : "")
    }
    var menu: [AnchorEntry] { Array(failing.prefix(Self.shortList)) }
    var more: Int { failing.count - menu.count }
    var moreLine: String? { more > 0 ? "+\(more) more not answering" : nil }

    static func ownReference(_ anchors: [AnchorEntry]) -> Bool {
        3 * anchors.filter { $0.error == "reference" }.count > anchors.count
    }

    static func matches(_ a: AnchorEntry, _ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return q.isEmpty || a.url.lowercased().contains(q)
    }

    func sections(query: String) -> [(AnchorState, [AnchorEntry])] {
        let kept = all.filter { Self.matches($0, query) }
        return AnchorState.allCases.compactMap { s in
            let a = kept.filter { AnchorState.of($0) == s }
            return a.isEmpty ? nil : (s, a)
        }
    }

    static func host(_ url: String) -> String {
        var h = url
        if let r = h.range(of: "://") { h = String(h[r.upperBound...]) }
        if h.hasPrefix("["), let close = h.firstIndex(of: "]") { return String(h[h.index(after: h.startIndex)..<close]) }
        if let colon = h.lastIndex(of: ":") { h = String(h[..<colon]) }
        return h
    }

    static func line(_ a: AnchorEntry, now: Int64) -> String {
        let since = a.lastOk > 0 ? " · last answer \(Words.ago(now - a.lastOk))" : ""
        switch a.error {
        case "": return a.lastTry > 0 ? "Answers · checked \(Words.ago(now - a.lastTry))" : "Not asked yet"
        case "ahead": return "Ahead of this iPhone · checked \(Words.ago(now - a.lastTry))"
        case "unreachable": return "Not answering" + since
        case "tls": return "Fails the TLS check" + since
        case "reference": return "Its pulse is not counted: older than this iPhone's saved time reference allows" + since
        case "late": return "Answered after the time limit, as after this iPhone slept" + since
        case "http 503": return "Not ready: clock not synchronized, no pulse yet, or its pulse is stale" + since
        case "invalid": return "Its answer fails verification" + since
        case "stale": return "Its pulse is not counted: behind the network or this iPhone's last check, older than its own clock allows, for a block past the trusting period, or past the trusting period of this iPhone's last check" + since
        default: return "Answers \(a.error)" + since
        }
    }
}

struct AnchorRow: View {
    let anchor: AnchorEntry
    let now: Int64

    var body: some View {
        let s = AnchorState.of(anchor)
        HStack(spacing: 10) {
            Image(systemName: s.symbol).foregroundStyle(s == .answering ? Color.green : s == .failing ? Color.orange : Color.secondary).font(.caption).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(AnchorList.host(anchor.url))
                Text(AnchorList.line(anchor, now: now)).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .contextMenu {
            Button("Copy \(anchor.url)") { UIPasteboard.general.string = anchor.url }
        }
    }
}

struct AnchorsScreen: View {
    @EnvironmentObject private var control: TunnelControl
    @State private var query = ""
    @State private var folded: [AnchorState: Bool] = [:]

    private func expanded(_ s: AnchorState, count: Int) -> Binding<Bool> {
        Binding(
            get: { !query.isEmpty || !(folded[s] ?? (s == .answering && count > 5)) },
            set: { on in
                guard query.isEmpty else { return }
                folded[s] = !on
            })
    }

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let list = AnchorList(control.status?.anchors ?? [])
        List {
            if list.all.isEmpty {
                Text("Shown while the VPN is on.").foregroundStyle(.secondary)
            }
            ForEach(list.sections(query: query), id: \.0) { s, group in
                Section(isExpanded: expanded(s, count: group.count)) {
                    ForEach(group, id: \.url) { a in AnchorRow(anchor: a, now: now) }
                } header: {
                    Text("\(s.section) · \(group.count)")
                }
            }
        }
        .listStyle(.sidebar)
        .searchable(text: $query, prompt: "Search address")
        .navigationTitle("Anchors")
    }
}

struct HomeScreen: View {
    static let shortDevices = 4
    static let shortGateways = 3
    static let explain = "The iPhone talks to a device only while you use it, so this shows recent contact, not whether the device is on."

    @EnvironmentObject private var control: TunnelControl
    @State private var network = ""

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let summary = PhoneSummary(vpn: control.state, status: control.status, now: now, failure: control.failure, configured: control.configured)
        List {
            Section {
                Toggle(isOn: Binding(get: { control.running }, set: { on in
                    if on { Task { await control.start() } } else { control.stop() }
                })) {
                    Text("VPN").fontWeight(.semibold)
                }
                StateRow(tone: summary.tone, title: summary.title, detail: summary.detail)
            }
            if let p = summary.problem {
                Section { ProblemBanner(problem: p) }
            }
            if let error = control.error {
                Section { ProblemBanner(problem: Problem(tone: .error, title: "Couldn't do that", body: error, fix: nil)) }
            }
            if control.running, control.status?.up != true, !Store.chosenGateways().isEmpty {
                Section {
                    ProblemBanner(problem: Problem(tone: .warn, title: "Internet names wait for writ", body: "A gateway is chosen, so this iPhone asks only the gateway for names, and only once writ is up. Until then names outside the network fail. Switch gateways off to use the internet without them.", fix: ProblemBanner.gatewaysOff))
                }
            }
            if let s = control.status, summary.tone == .ok || summary.tone == .warn {
                GatewaySections(status: s, limit: Self.shortGateways)
                DeviceSection(devices: s.devices ?? [], now: now)
            }
            if !control.configured {
                Section {
                    NavigationLink(value: Route.join) {
                        Label("Join a network", systemImage: "qrcode.viewfinder")
                    }
                } footer: {
                    Text("On the Mac, run writ invite and scan the code it shows.")
                }
            }
            Section {
                NavigationLink(value: Route.details) {
                    Label("Details", systemImage: "info.circle")
                }
                NavigationLink(value: Route.advanced) {
                    Label("Advanced", systemImage: "key")
                }
            } footer: {
                Text("Details: block, address, relay, DNS, version. Advanced: network package, leaving the network.")
            }
        }
        .navigationTitle("writ")
        .navigationSubtitle(network.isEmpty ? "" : "Network \(network)")
        .onAppear {
            loadNetwork()
            Task { await control.load() }
        }
    }

    private func loadNetwork() {
        let keys = (try? Store.loadKeys()) ?? Data()
        network = ((try? Store.loadPackage()).flatMap { $0 }).flatMap { try? Core.inspect($0, keys: keys).network } ?? ""
    }
}

struct StateRow: View {
    let tone: Tone
    let title: String
    let detail: String

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: tone.symbol).foregroundStyle(tone.color).font(.title3).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).fontWeight(.semibold)
                if !detail.isEmpty {
                    Text(detail).font(.subheadline).foregroundStyle(.secondary)
                }
            }
        }
        .accessibilityElement(children: .combine)
    }
}

struct ProblemBanner: View {
    static let startOver = "Start over…"
    static let gatewaysOff = "Switch gateways off"

    let problem: Problem
    @EnvironmentObject private var control: TunnelControl
    @State private var confirming = false

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            StateRow(tone: problem.tone, title: problem.title, detail: problem.body)
            if problem.fix == Self.startOver {
                Button(Self.startOver) { confirming = true }
                    .fontWeight(.semibold)
                    .confirmationDialog("Fetch the network's history on this iPhone again?", isPresented: $confirming, titleVisibility: .visible) {
                        Button("Start over", role: .destructive) { Task { await control.startOver() } }
                    } message: {
                        Text("The VPN turns off, this iPhone's copy of the history is removed and fetched again. The keys and the network package stay.")
                    }
            } else if problem.fix == Self.gatewaysOff {
                Button(Self.gatewaysOff) { Task { await control.choose([]) } }
                    .fontWeight(.semibold)
            } else if let fix = problem.fix {
                NavigationLink(fix, value: Route.package)
                    .fontWeight(.semibold)
            }
        }
        .padding(.vertical, 4)
    }
}

struct GatewaySections: View {
    let status: CoreStatus
    let limit: Int
    @EnvironmentObject private var control: TunnelControl

    private var gateways: [GatewayEntry] { (status.gateways ?? []).sorted { $0.on && !$1.on } }
    private var chosen: [String] { gateways.filter(\.on).map(\.gateway) }

    var body: some View {
        if !gateways.isEmpty || status.routesError != nil {
            Section {
                ForEach(gateways.prefix(limit), id: \.gateway) { gw in
                    GatewayRow(gw: gw, chosen: chosen)
                }
                if gateways.count > limit {
                    NavigationLink("All gateways (\(String(gateways.count)))", value: Route.gateways)
                }
            } header: {
                HStack {
                    Text("Reach networks through")
                    Spacer()
                    Text("\(chosen.count) of \(gateways.count) in use")
                }
            }
            if !chosen.isEmpty, status.ipv4 == nil {
                Section {
                    ProblemBanner(problem: Problem(tone: .warn, title: "No IPv4 address yet", body: "These networks are IPv4, but this iPhone has no IPv4 address in writ, so their traffic is dropped. Ask the network owner to give it one.", fix: nil))
                }
            }
            if !chosen.isEmpty, status.relay == nil {
                Section {
                    ProblemBanner(problem: Problem(tone: .warn, title: "No relay in the network package", body: "Gateways are reached only through the relay. Make a new package on the Mac with -relay and paste it.", fix: "Paste a new network package"))
                }
            }
            if let e = status.routesError {
                Section { ProblemBanner(problem: Problem(tone: .error, title: "Routes not used", body: e, fix: nil)) }
            }
            if status.dns == "gateway", let g = status.dnsGateway, g.silent(now: Int64(Date().timeIntervalSince1970)) {
                Section {
                    ProblemBanner(problem: Problem(tone: .warn, title: "The gateway's DNS is not answering", body: "Names outside the network fail until it answers: the gateway may be asleep or off its VPN. Switch the gateway off above to use the internet without it.", fix: nil))
                }
            }
        }
    }
}

struct GatewayRow: View {
    let gw: GatewayEntry
    let chosen: [String]
    @EnvironmentObject private var control: TunnelControl

    var body: some View {
        HStack(spacing: 12) {
            NavigationLink(value: Route.gateway(gw.gateway)) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Through \(Self.name(gw))")
                    Text(Self.summary(gw)).font(.caption).foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            GatewaySwitch(gw: gw, chosen: chosen)
        }
    }

    static func name(_ gw: GatewayEntry) -> String {
        gw.name.map { $0.split(separator: ".").first.map(String.init) ?? $0 } ?? String(gw.gateway.prefix(16))
    }

    static func summary(_ gw: GatewayEntry) -> String {
        let prefixes = gw.prefixes ?? []
        if !gw.on, let blocked = gw.blocked { return "Can't be on: \(blocked)" }
        if prefixes.isEmpty { return "Offers no networks now" }
        let n = prefixes.count == 1 ? "1 network" : "\(String(prefixes.count)) networks"
        guard gw.on else { return n }
        let active = prefixes.filter { $0.state == "in force" }.count
        if active == prefixes.count { return "\(n) · all active" }
        return active == 0 ? "\(n) · none active" : "\(String(active)) of \(n) active"
    }

    static func word(_ state: String) -> String {
        switch state {
        case "in force": return "active"
        case "not checked yet": return "checking…"
        case "no Route in force": return "no longer offered"
        case "no Allow to the prefix": return "no access"
        default: return state
        }
    }

    static func short(_ state: String) -> String {
        let w = word(state)
        return w == state ? "not used" : w
    }

    static func explain(_ state: String, gateway: String) -> String {
        switch state {
        case "in force": return "Traffic to it goes through \(gateway)."
        case "not checked yet": return "Waiting for the next check."
        case "no Route in force": return "\(gateway) no longer routes it."
        case "no Allow to the prefix": return "This iPhone may not reach it. The network owner can allow it."
        default: return ""
        }
    }
}

struct GatewaySwitch: View {
    let gw: GatewayEntry
    let chosen: [String]
    @EnvironmentObject private var control: TunnelControl

    var body: some View {
        Toggle("Through \(GatewayRow.name(gw))", isOn: Binding(get: { gw.on }, set: { on in
            let next = on ? chosen + [gw.gateway] : chosen.filter { $0 != gw.gateway }
            Task { await control.choose(next) }
        }))
        .labelsHidden()
        .disabled(!gw.on && gw.blocked != nil)
    }
}

struct GatewayScreen: View {
    let id: String
    @EnvironmentObject private var control: TunnelControl

    var body: some View {
        let gateways = control.status?.gateways ?? []
        let chosen = gateways.filter(\.on).map(\.gateway)
        List {
            if let gw = gateways.first(where: { $0.gateway == id }) {
                let name = GatewayRow.name(gw)
                Section {
                    Toggle(isOn: Binding(get: { gw.on }, set: { on in
                        let next = on ? chosen + [gw.gateway] : chosen.filter { $0 != gw.gateway }
                        Task { await control.choose(next) }
                    })) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Use \(name)")
                            Text(GatewayRow.summary(gw)).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    .disabled(!gw.on && gw.blocked != nil)
                } footer: {
                    Text("When on, traffic to these networks leaves through \(name). Turn it on only where you trust that device.")
                }
                Section("Networks") {
                    if (gw.prefixes ?? []).isEmpty {
                        Text("\(name) offers no networks now").foregroundStyle(.secondary)
                    }
                    ForEach(gw.prefixes ?? [], id: \.self) { p in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text(p.prefix).font(.system(.body, design: .monospaced))
                                Spacer()
                                Text(GatewayRow.short(p.state)).foregroundStyle(p.state == "in force" ? Color.green : Color.secondary)
                            }
                            let why = GatewayRow.explain(p.state, gateway: name)
                            if p.state != "in force" {
                                Text(why.isEmpty ? p.state : why).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
            } else if control.status == nil {
                Text("Shown while the VPN is connected.").foregroundStyle(.secondary)
            } else {
                Text("This gateway is no longer offered.").foregroundStyle(.secondary)
            }
        }
        .navigationTitle("Gateway")
    }
}

struct AllGatewaysScreen: View {
    @EnvironmentObject private var control: TunnelControl

    var body: some View {
        List {
            if let s = control.status {
                GatewaySections(status: s, limit: .max)
            }
        }
        .navigationTitle("Gateways")
    }
}

struct DeviceSection: View {
    let devices: [DeviceEntry]
    let now: Int64

    var body: some View {
        let recent = devices.filter { Contact.of($0) == .online }.count
        Section {
            if devices.isEmpty {
                Text("No devices yet").foregroundStyle(.secondary)
            }
            let shown = devices.count <= HomeScreen.shortDevices + 1 ? devices : Array(devices.filter { Contact.of($0) == .online }.prefix(HomeScreen.shortDevices))
            ForEach(shown, id: \.ipv6) { d in DeviceRow(device: d, now: now) }
            if shown.count < devices.count {
                NavigationLink(value: Route.devices) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("All devices (\(devices.count))").foregroundStyle(Color.accentColor).fontWeight(.semibold)
                        Text("\(recent - shown.count) more with recent contact · \(devices.count - recent) earlier").font(.caption).foregroundStyle(.secondary)
                    }
                }
            }
        } header: {
            HStack {
                Text("Devices")
                Spacer()
                Text("\(recent) of \(devices.count) recent contact")
            }
        } footer: {
            Text(HomeScreen.explain)
        }
    }
}

struct DeviceRow: View {
    let device: DeviceEntry
    let now: Int64

    var body: some View {
        let c = Contact.of(device)
        HStack(spacing: 10) {
            Image(systemName: c.symbol).foregroundStyle(c == .online ? Color.green : Color.secondary).font(.caption).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(device.shortName)
                Text(c.line(device, now: now)).font(.caption).foregroundStyle(.secondary)
            }
        }
        .accessibilityElement(children: .combine)
        .contextMenu {
            Button("Copy \(device.ipv6)") { UIPasteboard.general.string = device.ipv6 }
            if !device.ipv4.isEmpty {
                Button("Copy \(device.ipv4)") { UIPasteboard.general.string = device.ipv4 }
            }
        }
    }
}

struct DevicesScreen: View {
    enum Filter: String, CaseIterable, Identifiable {
        case all = "All", recent = "Recent", earlier = "Earlier", relay = "Relay"
        var id: String { rawValue }

        func keeps(_ d: DeviceEntry) -> Bool {
            switch self {
            case .all: return true
            case .recent: return Contact.of(d) == .online
            case .earlier: return Contact.of(d) != .online
            case .relay: return Contact.of(d) == .online && d.relayed
            }
        }
    }

    @EnvironmentObject private var control: TunnelControl
    @State private var query = ""
    @State private var filter = Filter.all
    @State private var folded: [Contact: Bool] = [:]

    private func expanded(_ c: Contact, count: Int) -> Binding<Bool> {
        Binding(
            get: { !query.isEmpty || filter != .all || !(folded[c] ?? (c != .online && count > 5)) },
            set: { on in
                guard query.isEmpty, filter == .all else { return }
                folded[c] = !on
            })
    }

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let devices = control.status?.devices ?? []
        let kept = devices.filter { filter.keeps($0) && $0.matches(query) }
        List {
            Picker("Show", selection: $filter) {
                ForEach(Filter.allCases) { f in Text("\(f.rawValue) \(devices.filter(f.keeps).count)").tag(f) }
            }
            .pickerStyle(.segmented)
            ForEach(Contact.allCases, id: \.self) { c in
                let group = kept.filter { Contact.of($0) == c }
                if !group.isEmpty {
                    Section(isExpanded: expanded(c, count: group.count)) {
                        ForEach(group, id: \.ipv6) { d in DeviceRow(device: d, now: now) }
                    } header: {
                        Text("\(c.section) · \(group.count)")
                    }
                }
            }
        }
        .listStyle(.sidebar)
        .searchable(text: $query, prompt: "Search name or address")
        .navigationTitle("Devices")
    }
}

struct DetailsScreen: View {
    @EnvironmentObject private var control: TunnelControl

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        List {
            if let s = control.status {
                Section("Network") {
                    Field(title: "Block", value: "\(String(s.height)), trusted \(String(s.trustedHeight))")
                    Field(title: "Last check", value: PhoneSummary.checked(s, now: now))
                    if s.fresh, let left = s.freshLeft { Field(title: "Stays valid", value: "\(Words.clock(left)) more") }
                    Field(title: "Standing", value: s.standing)
                    if let address = s.address { Field(title: "This iPhone", value: address) }
                    if let ipv4 = s.ipv4 { Field(title: "This iPhone, IPv4", value: ipv4) }
                    if let relay = s.relay { Field(title: "Relay", value: "\(relay), \(s.relayRegistered == true ? "registered" : "not registered")") }
                    if s.dns == "gateway", let servers = s.dnsServers {
                        Field(title: "DNS", value: "through the gateway: \(servers.joined(separator: ", "))")
                        if let g = s.dnsGateway { Field(title: "Gateway DNS", value: StatusWords.gatewayDNS(g, now: now)) }
                    } else if s.dns == "server" {
                        Field(title: "DNS", value: "the network's names only")
                    }
                    if let anchors = s.anchors, !anchors.isEmpty {
                        let list = AnchorList(anchors)
                        NavigationLink(value: Route.anchors) {
                            Field(title: "Anchors", value: list.summary)
                        }
                        ForEach(list.menu, id: \.url) { a in AnchorRow(anchor: a, now: now) }
                        if let more = list.moreLine {
                            Text(more).font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if s.conflicts > 0 { Field(title: "Conflicting roots", value: "\(s.conflicts)") }
                    Field(title: "Memory", value: StatusWords.memory(s))
                    Button("Check now") { Task { await control.poll("round") } }
                }
            } else {
                Section { Text("Shown while the VPN is on.").foregroundStyle(.secondary) }
            }
            AboutSection(status: control.status)
            Section {
                ProblemBanner(problem: Problem(tone: .off, title: "Start over", body: "Removes this iPhone's copy of the network's history and fetches it again. The keys and the network package stay.", fix: ProblemBanner.startOver))
            }
            if let log = control.status?.log, !log.isEmpty {
                Section("Log") {
                    Text(log.map(LogTime.local).joined(separator: "\n")).font(.system(.caption2, design: .monospaced)).textSelection(.enabled)
                }
            }
        }
        .navigationTitle("Details")
    }
}

struct AboutSection: View {
    let status: CoreStatus?

    var lines: [String] {
        let info = Bundle.main.infoDictionary ?? [:]
        let app = "writ \(info["CFBundleShortVersionString"] as? String ?? "?") (\(info["CFBundleVersion"] as? String ?? "?"))"
        guard let s = status else { return [app, "Core: shown while the VPN is on"] }
        return [app, "Core \(s.version ?? "unknown")", "Protocol \(s.protocol.map { String($0) } ?? "unknown")"]
    }

    var body: some View {
        Section("About") {
            ForEach(lines, id: \.self) { Text($0) }
            Button("Copy version info") { UIPasteboard.general.string = lines.joined(separator: "\n") }
        }
    }
}

enum StatusWords {
    static func gatewayDNS(_ g: GatewayDNS, now: Int64) -> String {
        var parts = ["\(g.answered) of \(g.asked) answered" + (g.answered > 0 ? ", last in \(g.lastMs) ms" : "")]
        if g.late > 0 {
            parts.append("\(g.late) without an answer" + (g.lateAt.map { ", last \(Words.ago(now - $0))" } ?? ""))
        }
        return parts.joined(separator: "; ")
    }

    static func memory(_ s: CoreStatus) -> String {
        let mb = { (b: UInt64) in String(format: "%.1f MB", Double(b) / 1_048_576) }
        var parts = ["Go heap \(mb(s.heapBytes))", "Go total \(mb(s.goMemoryBytes))", "\(s.goroutines) goroutines"]
        if let f = s.footprintBytes { parts.append("footprint \(mb(f))") }
        if let a = s.availableBytes { parts.append("available \(mb(a))") }
        return parts.joined(separator: ", ")
    }
}

enum LogTime {
    private static let utc: ISO8601DateFormatter = {
        let f = ISO8601DateFormatter()
        f.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return f
    }()
    private static let shown: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "yyyy-MM-dd HH:mm:ss"
        return f
    }()
    private static let stamp = try? NSRegularExpression(pattern: "(time|until)=([0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:.]+Z)")

    static func local(_ line: String) -> String {
        guard let stamp else { return line }
        let source = line as NSString
        let out = NSMutableString(string: line)
        for m in stamp.matches(in: line, range: NSRange(location: 0, length: source.length)).reversed() {
            guard let date = utc.date(from: source.substring(with: m.range(at: 2))) else { continue }
            out.replaceCharacters(in: m.range, with: source.substring(with: m.range(at: 1)) + "=" + shown.string(from: date))
        }
        return out as String
    }
}
