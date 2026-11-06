import XCTest
@testable import WritBar

final class WritBarTests: XCTestCase {
    static let sample = """
    {"version":"abc","network":"home","name":"mac.home.internal","ipv6":"fd00::1","ipv4":"100.64.0.1","fresh":true,"fresh_left":250,
    "last_round":1800000000,"round_ok":true,"up":true,"height":42,"dns":"integrated","error":"",
    "peers":[{"name":"nas.home.internal","ipv6":"fd00::2","ipv4":"","handshake":1800000000,"relayed":true}]}
    """

    func status(fresh: Bool = true, up: Bool = true, error: String = "") -> AgentStatus {
        var json = Self.sample
        json = json.replacingOccurrences(of: "\"fresh\":true", with: "\"fresh\":\(fresh)")
        json = json.replacingOccurrences(of: "\"up\":true", with: "\"up\":\(up)")
        json = json.replacingOccurrences(of: "\"error\":\"\"", with: "\"error\":\"\(error)\"")
        return AgentStatus.decode(Data(json.utf8))!
    }

    func testDecode() {
        let s = status()
        XCTAssertEqual(s.network, "home")
        XCTAssertEqual(s.freshLeft, 250)
        XCTAssertEqual(s.lastRound, 1_800_000_000)
        XCTAssertTrue(s.roundOk)
        XCTAssertEqual(s.peers.first?.relayed, true)
        XCTAssertNil(AgentStatus.decode(Data("{\"network\":\"home\"}".utf8)))
    }

    func testSummary() {
        let cases: [(String, Reading, Bool, Health, String)] = [
            ("fresh and up", .status(status()), true, .connected, "Connected"),
            ("stale", .status(status(fresh: false, up: false)), true, .connecting, "Connecting"),
            ("stale with an error", .status(status(fresh: false, up: false, error: "anchor down")), true, .error, "Error"),
            ("fresh, not enrolled", .status(status(up: false)), true, .connecting, "Not in the network"),
            ("loaded, no socket yet", .noSocket, true, .connecting, "Starting"),
            ("not loaded", .noSocket, false, .off, "Off"),
            ("no answer", .noAnswer("timed out"), true, .error, "No answer"),
            ("busy", .busy, true, .connecting, "Busy"),
        ]
        for (name, reading, loaded, health, title) in cases {
            let s = Summary(reading, loaded: loaded)
            XCTAssertEqual(s.health, health, name)
            XCTAssertEqual(s.title, title, name)
        }
    }

    func testFormat() {
        XCTAssertEqual(Format.age(-3), "0s")
        XCTAssertEqual(Format.age(59), "59s")
        XCTAssertEqual(Format.age(61), "1m")
        XCTAssertEqual(Format.age(7200), "2h")
        XCTAssertEqual(Format.age(200_000), "2d")
        XCTAssertEqual(Format.clock(250), "4:10")
        XCTAssertEqual(Format.clock(-1), "0:00")
        XCTAssertEqual(Format.clock(3600), "60:00")
        XCTAssertEqual(Format.handshake(0, now: 10), "no handshake")
        XCTAssertEqual(Format.handshake(5, now: 10), "5s ago")
    }

    @MainActor
    func testMenuIcons() {
        for health in Health.allCases {
            let image = MenuIcon.image(health)
            XCTAssertTrue(image.isTemplate, health.icon)
            XCTAssertEqual(image.size, NSSize(width: 18, height: 18), health.icon)
            XCTAssertEqual(Set(image.representations.map(\.pixelsWide)), [18, 36], health.icon)
        }
    }

    func serve(_ answer: Data) throws -> String {
        let path = NSTemporaryDirectory() + "wb-\(UUID().uuidString.prefix(8)).sock"
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: Array(path.utf8)) }
        let bound = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { Darwin.bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        XCTAssertEqual(bound, 0)
        XCTAssertEqual(listen(fd, 1), 0)
        addTeardownBlock { close(fd); unlink(path) }
        DispatchQueue.global().async {
            let c = accept(fd, nil, nil)
            answer.withUnsafeBytes { _ = write(c, $0.baseAddress, $0.count) }
            close(c)
        }
        return path
    }

    func testRead() throws {
        XCTAssertEqual(StatusReader.read(path: NSTemporaryDirectory() + "none.sock"), .noSocket)
        XCTAssertEqual(StatusReader.read(path: try serve(Data(Self.sample.utf8))), .status(status()))
        XCTAssertEqual(StatusReader.read(path: try serve(Data("not json".utf8))), .noAnswer("unreadable answer"))
        XCTAssertEqual(StatusReader.read(path: try serve(Data())), .busy)
        XCTAssertEqual(StatusReader.read(path: String(repeating: "a", count: 200)), .noAnswer("socket path too long"))
    }
}
