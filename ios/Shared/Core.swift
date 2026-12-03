import Foundation
import NetworkExtension
import WritCore

struct CoreError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

enum VPNConfig {
    static func enforced(_ proto: NEVPNProtocol?) -> Bool {
        guard let proto else { return false }
        return proto.enforceRoutes && !proto.excludeLocalNetworks
    }
}

struct JoinCodes: Decodable {
    let device: String
    let host: String
}

struct PackageInfo: Decodable {
    let network: String
    let chainId: String
    let anchor: String
    let trustHeight: UInt64
    let trustHash: String
    let server: String
    let serverName: String
    let endpoint: String
    let prefix: String
    let dnsServer: String
    let matchDomain: String
    let virtualDns: String
    let address: String?
    let relay: String?
    let mtu: Int
}

struct RouteEntry: Decodable, Hashable {
    let gateway: String
    let name: String?
    let prefix: String
    let state: String
}

struct PrefixEntry: Decodable, Hashable {
    let prefix: String
    let state: String
}

struct GatewayEntry: Decodable, Hashable {
    let gateway: String
    let name: String?
    let on: Bool
    let blocked: String?
    let prefixes: [PrefixEntry]?
}

struct DeviceEntry: Decodable, Hashable {
    let name: String
    let ipv6: String
    let ipv4: String
    let handshake: Int64
    let relayed: Bool
    let state: String
}

struct AnchorEntry: Decodable, Hashable {
    let url: String
    let lastTry: Int64
    let lastOk: Int64
    let error: String
    let fails: UInt32
}

struct CoreStatus: Decodable {
    let running: Bool
    let error: String?
    let fresh: Bool
    let up: Bool
    let peers: Int
    let devices: [DeviceEntry]?
    let anchors: [AnchorEntry]?
    let freshLeft: Int64?
    let lastRound: Int64?
    let roundOk: Bool?
    let version: String?
    let `protocol`: UInt64?
    let height: UInt64
    let trustedHeight: Int64
    let standing: String
    let refusal: String?
    let code: String?
    let conflicts: UInt64
    let address: String?
    let ipv4: String?
    let relay: String?
    let relayRegistered: Bool?
    let routes: [RouteEntry]?
    let gateways: [GatewayEntry]?
    let routesError: String?
    let dns: String?
    let dnsAddress: String?
    let dnsServers: [String]?
    let dnsGateway: GatewayDNS?
    let heapBytes: UInt64
    let goMemoryBytes: UInt64
    let goroutines: UInt64
    let log: [String]?
    let footprintBytes: UInt64?
    let availableBytes: UInt64?
}

struct GatewayDNS: Decodable {
    let asked: UInt64
    let answered: UInt64
    let late: UInt64
    let lastMs: Int64
    let lateAt: Int64?
    let answeredAt: Int64?

    func silent(now: Int64) -> Bool {
        guard let late = lateAt, now >= late, now - late < 120 else { return false }
        return late >= (answeredAt ?? 0)
    }
}

struct JoinResult: Decodable {
    let outcome: String
    let height: UInt64?
    let notAfter: UInt64?
    let network: String?
}

enum Core {
    typealias Output = (UnsafeMutablePointer<UnsafeMutablePointer<UInt8>?>, UnsafeMutablePointer<Int>) -> Int32

    static func generateKeys() throws -> Data {
        try call { WritKeys($0, $1) }
    }

    static func inspect(_ package: Data, keys: Data) throws -> PackageInfo {
        try decode(call { out, n in bytes(package) { p, pn in bytes(keys) { WritInspect(p, pn, $0, $1, out, n) } } })
    }

    static func start(dir: URL, package: Data, keys: Data) throws {
        _ = try call { out, n in
            dir.path.withCString { d in
                bytes(package) { p, pn in bytes(keys) { WritStart(UnsafeMutablePointer(mutating: d), p, pn, $0, $1, -1, out, n) } }
            }
        }
    }

    static func joinStart(dir: URL, ticket: String, keys: Data, name: String) throws -> JoinCodes {
        try decode(call { out, n in
            dir.path.withCString { d in
                name.withCString { nm in
                    bytes(Data(ticket.utf8)) { t, tn in
                        bytes(keys) { WritJoinStart(UnsafeMutablePointer(mutating: d), t, tn, $0, $1, UnsafeMutablePointer(mutating: nm), out, n) }
                    }
                }
            }
        })
    }

    static func joinConfirm(_ code: String) throws -> JoinResult {
        try decode(call { out, n in code.withCString { WritJoinConfirm(UnsafeMutablePointer(mutating: $0), out, n) } })
    }

    static func joinCancel() { WritJoinCancel() }

    static func reload() throws {
        _ = try call { WritReload($0, $1) }
    }

    static func stop() { WritStop() }

    static func reset(dir: URL) throws {
        _ = try call { out, n in dir.path.withCString { WritReset(UnsafeMutablePointer(mutating: $0), out, n) } }
    }
    static func wake() { WritWake() }
    static func pathChanged() { WritPathChanged() }

    static func waitChange(after: UInt64, seconds: Int32) async -> UInt64 {
        await withCheckedContinuation { done in
            DispatchQueue.global(qos: .utility).async { done.resume(returning: WritWaitChange(after, seconds * 1000)) }
        }
    }

    static func status() throws -> Data {
        try call { WritStatus($0, $1) }
    }

    static func decodeStatus(_ data: Data) throws -> CoreStatus { try decode(data) }

    private static func decode<T: Decodable>(_ data: Data) throws -> T {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(T.self, from: data)
    }

    private static func bytes<R>(_ data: Data, _ body: (UnsafeMutablePointer<UInt8>?, Int) -> R) -> R {
        data.withUnsafeBytes { body(UnsafeMutablePointer(mutating: $0.bindMemory(to: UInt8.self).baseAddress), $0.count) }
    }

    private static func call(_ body: Output) throws -> Data {
        var out: UnsafeMutablePointer<UInt8>?
        var count = 0
        let code = body(&out, &count)
        var result = Data()
        if let out {
            result = Data(bytes: out, count: count)
            memset_s(out, count, 0, count)
            WritFree(out)
        }
        if code != 0 {
            throw CoreError(String(decoding: result, as: UTF8.self))
        }
        return result
    }
}
