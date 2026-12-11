import SwiftUI

struct DevicesWindow: View {
    static let id = "devices"
    static let foldOffline = 5

    @ObservedObject var agent: Agent
    @State private var query = ""
    @State private var filter = DeviceFilter.all
    @State private var open: Set<PeerState> = [.online]
    @State private var touched = false

    var body: some View {
        let now = Int64(Date().timeIntervalSince1970)
        let list = DeviceList(agent.status?.peers ?? [], now: now)
        let sections = list.sections(filter: filter, query: query)
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                TextField("Search name or address", text: $query)
                    .textFieldStyle(.roundedBorder)
                Picker("Show", selection: $filter) {
                    ForEach(DeviceFilter.allCases) { f in
                        Text(f.rawValue + " " + String(f.count(list))).tag(f)
                    }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                .fixedSize()
            }
            List {
                ForEach(sections) { section in
                    DisclosureGroup(isExpanded: expanded(section, list: list)) {
                        ForEach(section.devices) { d in
                            DeviceRow(device: d, now: now)
                        }
                    } label: {
                        Text(section.state.section + "  " + String(section.devices.count)).font(.headline)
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

    private func expanded(_ section: DeviceSection, list: DeviceList) -> Binding<Bool> {
        Binding(
            get: {
                if !query.isEmpty || filter != .all { return true }
                if touched { return open.contains(section.state) }
                return section.state == .online || section.devices.count <= Self.foldOffline
            },
            set: { on in
                guard query.isEmpty, filter == .all else { return }
                if !touched {
                    open = Set(list.sections(filter: .all, query: "").filter { $0.state == .online || $0.devices.count <= Self.foldOffline }.map(\.state))
                    touched = true
                }
                if on { open.insert(section.state) } else { open.remove(section.state) }
            })
    }

    private func footer(list: DeviceList, sections: [DeviceSection]) -> String {
        guard agent.status?.up == true else { return "Shown when this Mac is connected." }
        let shown = sections.reduce(0) { $0 + $1.devices.count }
        if !query.isEmpty || filter != .all { return "\(shown) of \(list.all.count) devices match" }
        return "\(list.all.count) devices · \(list.heading) · most recent contact first"
    }
}

struct DeviceRow: View {
    let device: Device
    let now: Int64

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: device.state.symbol)
                .foregroundStyle(device.state == .online ? Color.green : Color.secondary)
                .accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(device.name).fontWeight(.medium)
                Text(device.line(now: now)).font(.caption).foregroundStyle(.secondary)
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 2) {
                if !device.peer.name.isEmpty {
                    Text(device.peer.name).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                        .textSelection(.enabled)
                }
                Text(device.peer.ipv6).font(.system(.caption, design: .monospaced)).foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .contextMenu {
            if !device.peer.name.isEmpty {
                Button("Copy \(device.peer.name)") { Agent.copy(device.peer.name) }
            }
            Button("Copy \(device.peer.ipv6)") { Agent.copy(device.peer.ipv6) }
            if !device.peer.ipv4.isEmpty {
                Button("Copy \(device.peer.ipv4)") { Agent.copy(device.peer.ipv4) }
            }
        }
    }
}
