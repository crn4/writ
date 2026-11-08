import Foundation

struct About: Equatable {
    let app: String
    let agent: String
    let network: String

    init(bundle: [String: Any], status: AgentStatus?) {
        let version = bundle["CFBundleShortVersionString"] as? String ?? "?"
        let build = bundle["CFBundleVersion"] as? String ?? "?"
        let revision = bundle["WritRevision"] as? String ?? ""
        app = "WritBar \(version) (\(build))" + (revision.isEmpty ? "" : " · \(revision)")
        guard let s = status else {
            (agent, network) = ("Agent: no answer", "")
            return
        }
        agent = "Agent " + (s.version.isEmpty ? "unknown" : s.version)
        network = s.protocol.map { "Network \(s.network) · protocol \($0)" } ?? "Network \(s.network)"
    }

    var lines: [String] { [app, agent, network].filter { !$0.isEmpty } }
    var text: String { lines.joined(separator: "\n") }
}
