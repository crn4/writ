import Foundation

struct AgentStatus: Decodable, Equatable {
    struct Peer: Decodable, Equatable {
        let name: String
        let ipv6: String
        let ipv4: String
        let handshake: Int64
        let relayed: Bool
        let state: String?
    }

    struct Anchor: Decodable, Equatable {
        let url: String
        let lastTry: Int64
        let lastOk: Int64
        let error: String
        let fails: UInt32
    }

    let version: String
    let network: String
    let name: String
    let ipv6: String
    let ipv4: String
    let fresh: Bool
    let freshLeft: Int64
    let lastRound: Int64
    let roundOk: Bool
    let up: Bool
    let height: UInt64
    let `protocol`: UInt64?
    let dns: String
    let error: String
    let code: String?
    let peers: [Peer]
    let anchors: [Anchor]?

    static func decode(_ data: Data) -> AgentStatus? {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try? decoder.decode(AgentStatus.self, from: data)
    }
}

enum Reading: Equatable {
    case status(AgentStatus)
    case noSocket
    case busy
    case noAnswer(String)
}

enum StatusReader {
    static let socketPath = "/var/run/writ-agent/status.sock"
    static let maxAnswer = 4 << 20

    static func read(path: String = socketPath, timeout: Int = 2) -> Reading {
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return .noAnswer(String(cString: strerror(errno))) }
        defer { close(fd) }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var addr = sockaddr_un()
        let bytes = Array(path.utf8)
        guard bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { return .noAnswer("socket path too long") }
        addr.sun_family = sa_family_t(AF_UNIX)
        addr.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
        let connected = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        if connected != 0 {
            return errno == ENOENT || errno == ECONNREFUSED ? .noSocket : .noAnswer(String(cString: strerror(errno)))
        }
        var data = Data()
        var buf = [UInt8](repeating: 0, count: 64 << 10)
        while true {
            let n = Darwin.read(fd, &buf, buf.count)
            if n == 0 { break }
            if n < 0 { return .noAnswer(String(cString: strerror(errno))) }
            data.append(buf, count: n)
            if data.count > maxAnswer { return .noAnswer("answer too long") }
        }
        if data.isEmpty { return .busy }
        guard let status = AgentStatus.decode(data) else { return .noAnswer("unreadable answer") }
        return .status(status)
    }
}
