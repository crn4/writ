import SwiftUI

struct AnchorsWindow: View {
    static let id = "anchors"
    static let foldAnswering = 5

    @ObservedObject var agent: Agent
    @State private var query = ""
    @State private var folded: [AnchorState: Bool] = [:]

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let list = AnchorList(agent.status?.anchors ?? [])
        let sections = list.sections(query: query)
        VStack(alignment: .leading, spacing: 10) {
            TextField("Search address", text: $query)
                .textFieldStyle(.roundedBorder)
            List {
                ForEach(sections) { section in
                    DisclosureGroup(isExpanded: expanded(section)) {
                        ForEach(Array(section.anchors.enumerated()), id: \.offset) { _, a in
                            AnchorRow(anchor: a, now: now)
                        }
                    } label: {
                        Text(section.state.section + "  " + String(section.anchors.count)).font(.headline)
                    }
                }
            }
            .listStyle(.inset(alternatesRowBackgrounds: true))
            Text(footer(list: list, sections: sections))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .padding(14)
        .frame(minWidth: 560, minHeight: 360)
    }

    private func expanded(_ section: AnchorSection) -> Binding<Bool> {
        Binding(
            get: { !query.isEmpty || !(folded[section.state] ?? (section.state == .answering && section.anchors.count > Self.foldAnswering)) },
            set: { on in
                guard query.isEmpty else { return }
                folded[section.state] = !on
            })
    }

    private func footer(list: AnchorList, sections: [AnchorSection]) -> String {
        let shown = sections.reduce(0) { $0 + $1.anchors.count }
        if !query.isEmpty { return "\(shown) of \(list.all.count) anchors match" }
        return list.heading + " · not answering first"
    }
}

struct AnchorRow: View {
    let anchor: AgentStatus.Anchor
    let now: Int64

    var body: some View {
        let state = AnchorState.of(anchor)
        HStack(spacing: 10) {
            Image(systemName: state.symbol)
                .foregroundStyle(state == .answering ? Color.green : state == .failing ? Color.orange : Color.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(Summary.host(anchor.url)).fontWeight(.medium)
                Text(Summary.anchorLine(anchor, now: now)).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            Text(anchor.url).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .contextMenu {
            Button("Copy \(anchor.url)") { Agent.copy(anchor.url) }
        }
    }
}
