import Foundation
import Network
import NetworkExtension
import os

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let monitor = NWPathMonitor()
    private var lastPath: [String]?
    private var watch: Task<Void, Never>?
    private var ending = false

    override func startTunnel(options: [String: NSObject]?) async throws {
        let dir = try Store.directory()
        guard let package = try Store.loadPackage() else { throw CoreError("no network package") }
        guard let keys = try Store.loadKeys() else { throw CoreError("no keys") }
        let info = try Core.inspect(package, keys: keys)
        try await setTunnelNetworkSettings(Self.settings(info))
        try Core.start(dir: dir, package: package, keys: keys)
        monitor.pathUpdateHandler = { [weak self] path in self?.pathUpdated(path) }
        monitor.start(queue: DispatchQueue(label: "de.klementev.writ.path"))
        watch = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(30))
                self?.cancelIfStopped()
            }
        }
    }

    private func cancelIfStopped() {
        guard !ending, let data = try? Core.status(), let status = try? Core.decodeStatus(data),
              !status.running, status.standing != "stopped" else { return }
        ending = true
        watch?.cancel()
        cancelTunnelWithError(CoreError(status.refusal ?? status.error ?? "the core stopped"))
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        ending = true
        watch?.cancel()
        monitor.cancel()
        Core.stop()
    }

    override func wake() {
        Core.wake()
    }

    override func handleAppMessage(_ messageData: Data) async -> Data? {
        if messageData == Data("round".utf8) {
            Core.wake()
        }
        defer { cancelIfStopped() }
        guard let status = try? Core.status(),
              var report = try? JSONSerialization.jsonObject(with: status) as? [String: Any] else { return nil }
        report["footprint_bytes"] = Self.footprint()
        report["available_bytes"] = os_proc_available_memory()
        return try? JSONSerialization.data(withJSONObject: report)
    }

    private func pathUpdated(_ path: Network.NWPath) {
        let current = [String(describing: path.status)] + path.availableInterfaces.map(\.name)
        defer { lastPath = current }
        if let lastPath, lastPath != current {
            Core.pathChanged()
        }
    }

    static func settings(_ info: PackageInfo) throws -> NEPacketTunnelNetworkSettings {
        guard let address = info.address else { throw CoreError("the package gives no address for these keys") }
        let prefix = info.prefix.split(separator: "/")
        guard prefix.count == 2, let length = Int(prefix[1]) else { throw CoreError("bad network prefix \(info.prefix)") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: try host(info.endpoint))
        let ipv6 = NEIPv6Settings(addresses: [address], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route(destinationAddress: String(prefix[0]), networkPrefixLength: NSNumber(value: length))]
        settings.ipv6Settings = ipv6
        let dns = NEDNSSettings(servers: [info.dnsServer])
        dns.matchDomains = [info.matchDomain]
        dns.matchDomainsNoSearch = true
        settings.dnsSettings = dns
        settings.mtu = NSNumber(value: info.mtu)
        return settings
    }

    static func host(_ endpoint: String) throws -> String {
        if endpoint.hasPrefix("["), let close = endpoint.firstIndex(of: "]") {
            return String(endpoint[endpoint.index(after: endpoint.startIndex)..<close])
        }
        guard let colon = endpoint.lastIndex(of: ":") else { throw CoreError("bad endpoint \(endpoint)") }
        return String(endpoint[..<colon])
    }

    static func footprint() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count)
            }
        }
        return result == KERN_SUCCESS ? info.phys_footprint : 0
    }
}
