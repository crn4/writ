import Foundation

enum PeerState: String, CaseIterable {
    case online
    case offline
    case never

    static let onlineSeconds: Int64 = 180

    static func of(_ p: AgentStatus.Peer, now: Int64) -> PeerState {
        if let s = p.state.flatMap(PeerState.init(rawValue:)) { return s }
        if p.handshake == 0 { return .never }
        return now - p.handshake < onlineSeconds ? .online : .offline
    }

    var symbol: String {
        switch self {
        case .online: return "circle.fill"
        case .offline: return "circle"
        case .never: return "circle.dotted"
        }
    }

    var section: String {
        switch self {
        case .online: return "Online"
        case .offline: return "Offline"
        case .never: return "Never connected"
        }
    }
}

struct Device: Identifiable, Equatable {
    let peer: AgentStatus.Peer
    let state: PeerState

    var id: String { peer.ipv6 }
    var name: String { Device.short(peer.name).isEmpty ? peer.ipv6 : Device.short(peer.name) }
    var path: String { peer.relayed ? "via relay" : "direct" }

    func line(now: Int64) -> String {
        switch state {
        case .online: return "online · \(path)"
        case .offline: return "offline · last seen \(Format.ago(now - peer.handshake))"
        case .never: return "never connected"
        }
    }

    func contact(now: Int64) -> String {
        peer.handshake == 0 ? "No contact yet" : "Last contact \(Format.ago(now - peer.handshake))"
    }

    func matches(_ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return q.isEmpty || [peer.name, peer.ipv6, peer.ipv4].contains { $0.lowercased().contains(q) }
    }

    static func short(_ name: String) -> String {
        name.split(separator: ".").first.map(String.init) ?? ""
    }
}

struct DeviceList: Equatable {
    static let shortList = 5

    let all: [Device]

    init(_ peers: [AgentStatus.Peer], now: Int64) {
        let rank: [PeerState: Int] = [.online: 0, .offline: 1, .never: 2]
        all = peers.map { Device(peer: $0, state: PeerState.of($0, now: now)) }
            .enumerated()
            .sorted { a, b in
                let (x, y) = (a.element, b.element)
                if x.state != y.state { return rank[x.state]! < rank[y.state]! }
                if x.peer.handshake != y.peer.handshake { return x.peer.handshake > y.peer.handshake }
                return a.offset < b.offset
            }
            .map(\.element)
    }

    var online: Int { all.filter { $0.state == .online }.count }
    var heading: String { "\(online) of \(all.count) online" }

    var menu: [Device] {
        all.count <= Self.shortList ? all : Array(all.filter { $0.state == .online }.prefix(Self.shortList))
    }

    var moreOnline: Int { all.count <= Self.shortList ? 0 : online - menu.count }
    var needsWindow: Bool { all.count > Self.shortList }
}

enum DeviceFilter: String, CaseIterable, Identifiable {
    case all = "All"
    case online = "Online"
    case offline = "Offline"
    case relayed = "Via relay"

    var id: String { rawValue }

    func keeps(_ d: Device) -> Bool {
        switch self {
        case .all: return true
        case .online: return d.state == .online
        case .offline: return d.state != .online
        case .relayed: return d.state == .online && d.peer.relayed
        }
    }

    func count(_ list: DeviceList) -> Int { list.all.filter(keeps).count }
}

struct DeviceSection: Identifiable, Equatable {
    let state: PeerState
    let devices: [Device]
    var id: String { state.rawValue }
}

extension DeviceList {
    func sections(filter: DeviceFilter, query: String) -> [DeviceSection] {
        let kept = all.filter { filter.keeps($0) && $0.matches(query) }
        return PeerState.allCases.compactMap { s in
            let d = kept.filter { $0.state == s }
            return d.isEmpty ? nil : DeviceSection(state: s, devices: d)
        }
    }
}
