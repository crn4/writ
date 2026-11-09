import Foundation
import WritCore

struct CoreError: LocalizedError {
    let errorDescription: String?
    init(_ text: String) { errorDescription = text }
}

struct PublicKeys: Decodable {
    let node: String
    let wireguard: String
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

struct CoreStatus: Decodable {
    let running: Bool
    let error: String?
    let fresh: Bool
    let up: Bool
    let peers: Int
    let devices: [DeviceEntry]?
    let freshLeft: Int64?
    let lastRound: Int64?
    let roundOk: Bool?
    let version: String?
    let `protocol`: UInt64?
    let height: UInt64
    let trustedHeight: Int64
    let standing: String
    let refusal: String?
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
    let heapBytes: UInt64
    let goMemoryBytes: UInt64
    let goroutines: UInt64
    let log: [String]?
    let footprintBytes: UInt64?
    let availableBytes: UInt64?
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

    static func publicKeys(_ keys: Data) throws -> PublicKeys {
        try decode(call { out, n in bytes(keys) { WritPublic($0, $1, out, n) } })
    }

    static func inspect(_ package: Data, keys: Data) throws -> PackageInfo {
        try decode(call { out, n in bytes(package) { p, pn in bytes(keys) { WritInspect(p, pn, $0, $1, out, n) } } })
    }

    static func describe(_ package: Data, draft: Data) throws -> String {
        String(decoding: try call { out, n in bytes(package) { p, pn in bytes(draft) { WritDescribe(p, pn, $0, $1, out, n) } } }, as: UTF8.self)
    }

    static func sign(_ package: Data, keys: Data, draft: Data) throws -> String {
        let signed = try call { out, n in
            bytes(package) { p, pn in bytes(keys) { k, kn in bytes(draft) { WritSign(p, pn, k, kn, $0, $1, out, n) } } }
        }
        return String(decoding: signed, as: UTF8.self)
    }

    static func start(dir: URL, package: Data, keys: Data) throws {
        _ = try call { out, n in
            dir.path.withCString { d in
                bytes(package) { p, pn in bytes(keys) { WritStart(UnsafeMutablePointer(mutating: d), p, pn, $0, $1, -1, out, n) } }
            }
        }
    }

    static func joinStart(dir: URL, ticket: String, keys: Data, name: String) throws -> String {
        let code = try call { out, n in
            dir.path.withCString { d in
                name.withCString { nm in
                    bytes(Data(ticket.utf8)) { t, tn in
                        bytes(keys) { WritJoinStart(UnsafeMutablePointer(mutating: d), t, tn, $0, $1, UnsafeMutablePointer(mutating: nm), out, n) }
                    }
                }
            }
        }
        return String(decoding: code, as: UTF8.self)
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
