import Foundation
import Network
import NetworkExtension
import os

struct Routing: Equatable {
    let ipv4: String?
    let prefixes: [String]
    let dns: String?
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let monitor = NWPathMonitor()
    private var lastPath: [String]?
    private var watch: Task<Void, Never>?
    private var ending = false
    private var info: PackageInfo?
    @MainActor private var applied: Routing?
    @MainActor private var applying: Task<Void, Never>?

    override func startTunnel(options: [String: NSObject]?) async throws {
        guard VPNConfig.enforced(protocolConfiguration) else {
            let p = protocolConfiguration
            throw CoreError("[settings] the VPN settings were saved by an older version of the app (enforceRoutes \(p.enforceRoutes), excludeLocalNetworks \(p.excludeLocalNetworks)): turn the VPN on in the app")
        }
        let dir = try Store.directory()
        guard let package = try Store.loadPackage() else { throw CoreError("no network package") }
        guard let keys = try Store.loadKeys() else { throw CoreError("no keys") }
        let info: PackageInfo
        do {
            info = try Core.inspect(package, keys: keys)
        } catch {
            throw CoreError("[package] " + error.localizedDescription)
        }
        self.info = info
        var first: Routing?
        if !Store.chosenGateways().isEmpty {
            guard let dns = Self.virtualDNS(info.prefix) else { throw CoreError("bad network prefix \(info.prefix)") }
            first = Routing(ipv4: nil, prefixes: [], dns: dns)
        }
        try await setTunnelNetworkSettings(Self.settings(info, first))
        try Core.start(dir: dir, package: package, keys: keys)
        guard let routing = Self.routing(previous: nil) else {
            Core.stop()
            throw CoreError("the core gives no status")
        }
        do {
            try await setTunnelNetworkSettings(Self.settings(info, routing))
        } catch {
            Core.stop()
            throw error
        }
        await MainActor.run { applied = routing }
        monitor.pathUpdateHandler = { [weak self] path in self?.pathUpdated(path) }
        monitor.start(queue: DispatchQueue(label: "de.klementev.writ.path"))
        watch = Task { [weak self] in
            var seen: UInt64 = 0
            while !Task.isCancelled {
                seen = await Core.waitChange(after: seen, seconds: 30)
                self?.cancelIfStopped()
                await self?.reapply()
            }
        }
    }

    private func cancelIfStopped() {
        guard !ending, let data = try? Core.status(), let status = try? Core.decodeStatus(data),
              !status.running, status.standing != "stopped" else { return }
        ending = true
        watch?.cancel()
        cancelTunnelWithError(CoreError("[\(status.code ?? "failed")] " + (status.refusal.map { "ledger refused: " + $0 } ?? status.error ?? "the core stopped")))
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

    @MainActor private func reapply() async {
        let previous = applying
        let next = Task { [weak self] in
            await previous?.value
            guard let self, !self.ending, let info = self.info, let routing = Self.routing(previous: self.applied) else { return }
            guard routing != self.applied, let settings = try? Self.settings(info, routing) else { return }
            do {
                try await self.setTunnelNetworkSettings(settings)
                self.applied = routing
            } catch {
                self.applied = nil
            }
        }
        applying = next
        await next.value
    }

    static func routing(previous: Routing?) -> Routing? {
        guard let data = try? Core.status(), let status = try? Core.decodeStatus(data), status.running else { return nil }
        if status.up {
            return Routing(ipv4: status.ipv4, prefixes: (status.routes ?? []).map(\.prefix), dns: status.dns == "gateway" ? status.dnsAddress : nil)
        }
        let chosen = !Store.chosenGateways().isEmpty
        return Routing(ipv4: previous?.ipv4 ?? status.ipv4, prefixes: chosen ? previous?.prefixes ?? (status.routes ?? []).map(\.prefix) : [],
                       dns: chosen ? status.dnsAddress : nil)
    }

    override func handleAppMessage(_ messageData: Data) async -> Data? {
        if messageData == Data("round".utf8) {
            Core.wake()
        }
        if messageData == Data("routes".utf8) {
            try? Core.reload()
            await reapply()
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

    static func settings(_ info: PackageInfo, _ routing: Routing?) throws -> NEPacketTunnelNetworkSettings {
        guard let address = info.address else { throw CoreError("the package gives no address for these keys") }
        let prefix = info.prefix.split(separator: "/")
        guard prefix.count == 2, let length = Int(prefix[1]) else { throw CoreError("bad network prefix \(info.prefix)") }
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: try host(info.endpoint))
        let ipv6 = NEIPv6Settings(addresses: [address], networkPrefixLengths: [128])
        ipv6.includedRoutes = [NEIPv6Route(destinationAddress: String(prefix[0]), networkPrefixLength: NSNumber(value: length))]
        settings.ipv6Settings = ipv6
        let ipv4 = NEIPv4Settings(addresses: [routing?.ipv4 ?? unassigned], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = try [route(carrierGrade)] + (routing?.prefixes ?? []).map(route)
        settings.ipv4Settings = ipv4
        if let server = routing?.dns {
            let dns = NEDNSSettings(servers: [server])
            dns.matchDomains = [""]
            settings.dnsSettings = dns
        } else {
            let dns = NEDNSSettings(servers: [info.dnsServer])
            dns.matchDomains = [info.matchDomain]
            dns.matchDomainsNoSearch = true
            settings.dnsSettings = dns
        }
        settings.mtu = NSNumber(value: info.mtu)
        return settings
    }

    static let unassigned = "192.0.0.8"
    static let carrierGrade = "100.64.0.0/10"

    static func virtualDNS(_ prefix: String) -> String? {
        guard let base = prefix.split(separator: "/").first else { return nil }
        var a = in6_addr()
        guard inet_pton(AF_INET6, String(base), &a) == 1 else { return nil }
        withUnsafeMutableBytes(of: &a) { $0[15] = 0x53 }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &a, &buf, socklen_t(buf.count)) != nil else { return nil }
        return String(cString: buf)
    }

    static func route(_ prefix: String) throws -> NEIPv4Route {
        let parts = prefix.split(separator: "/")
        guard parts.count == 2, let bits = UInt32(parts[1]), bits >= 1, bits <= 32 else { throw CoreError("bad route \(prefix)") }
        let mask = UInt32.max << (32 - bits)
        let text = [24, 16, 8, 0].map { String((mask >> UInt32($0)) & 255) }.joined(separator: ".")
        return NEIPv4Route(destinationAddress: String(parts[0]), subnetMask: text)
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
