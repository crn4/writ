import Foundation

enum AnchorState: String, CaseIterable {
    case failing
    case notAsked
    case answering

    static func of(_ a: AgentStatus.Anchor) -> AnchorState {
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

struct AnchorSection: Identifiable, Equatable {
    let state: AnchorState
    let anchors: [AgentStatus.Anchor]
    var id: String { state.rawValue }
}

struct AnchorList: Equatable {
    static let shortList = 3

    let all: [AgentStatus.Anchor]

    init(_ anchors: [AgentStatus.Anchor]) {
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
    var failing: [AgentStatus.Anchor] { all.filter { AnchorState.of($0) == .failing } }
    var notAsked: Int { all.filter { AnchorState.of($0) == .notAsked }.count }
    var heading: String { "Anchors: " + AnchorList.counts(answering: answering, asked: all.count - notAsked, notAsked: notAsked) }

    static func counts(answering: Int, asked: Int, notAsked: Int) -> String {
        if asked == 0 && notAsked > 0 { return "not asked yet" }
        return "\(answering) of \(asked) answering" + (notAsked > 0 ? " · \(notAsked) not asked yet" : "")
    }
    var menu: [AgentStatus.Anchor] { Array(failing.prefix(Self.shortList)) }
    var more: Int { failing.count - menu.count }
    var moreLine: String? { more > 0 ? "+\(more) more not answering" : nil }

    static func ownReference(_ anchors: [AgentStatus.Anchor]) -> Bool {
        3 * anchors.filter { $0.error == "reference" }.count > anchors.count
    }

    static func matches(_ a: AgentStatus.Anchor, _ query: String) -> Bool {
        let q = query.trimmingCharacters(in: .whitespaces).lowercased()
        return q.isEmpty || a.url.lowercased().contains(q)
    }

    func sections(query: String) -> [AnchorSection] {
        let kept = all.filter { Self.matches($0, query) }
        return AnchorState.allCases.compactMap { s in
            let a = kept.filter { AnchorState.of($0) == s }
            return a.isEmpty ? nil : AnchorSection(state: s, anchors: a)
        }
    }
}
