import XCTest
@testable import WritBar

final class WritBarTests: XCTestCase {
    static let now: Int64 = 1_800_000_100
    static let sample = """
    {"version":"abc","network":"home","name":"mac.home.internal","ipv6":"fd00::1","ipv4":"100.64.0.1","fresh":true,"fresh_left":250,
    "last_round":1800000062,"round_ok":true,"up":true,"height":10032,"protocol":0,"dns":"integrated","error":"",
    "peers":[{"name":"nas.home.internal","ipv6":"fd00::2","ipv4":"","handshake":1800000000,"relayed":true,"state":"online"}]}
    """

    func status(fresh: Bool = true, up: Bool = true, error: String = "", code: String = "", lastRound: Int64 = 1_800_000_062, roundOk: Bool = true) -> AgentStatus {
        var json = Self.sample
        json = json.replacingOccurrences(of: "\"fresh\":true", with: "\"fresh\":\(fresh)")
        json = json.replacingOccurrences(of: "\"up\":true", with: "\"up\":\(up)")
        json = json.replacingOccurrences(of: "\"error\":\"\"", with: "\"error\":\"\(error)\"" + (code.isEmpty ? "" : ",\"code\":\"\(code)\""))
        json = json.replacingOccurrences(of: "\"last_round\":1800000062", with: "\"last_round\":\(lastRound)")
        json = json.replacingOccurrences(of: "\"round_ok\":true", with: "\"round_ok\":\(roundOk)")
        return AgentStatus.decode(Data(json.utf8))!
    }

    func peer(_ name: String, _ handshake: Int64, state: String? = nil, relayed: Bool = false, v6: String? = nil) -> AgentStatus.Peer {
        AgentStatus.Peer(name: name.isEmpty ? "" : name + ".home.internal", ipv6: v6 ?? "fd00::\(name.count)\(handshake % 1000)", ipv4: "", handshake: handshake, relayed: relayed, state: state)
    }

    func testDecode() {
        let s = status()
        XCTAssertEqual(s.network, "home")
        XCTAssertEqual(s.freshLeft, 250)
        XCTAssertEqual(s.protocol, 0)
        XCTAssertEqual(s.peers.first?.state, "online")
        XCTAssertNil(AgentStatus.decode(Data("{\"network\":\"home\"}".utf8)))
        let old = Self.sample.replacingOccurrences(of: ",\"state\":\"online\"", with: "").replacingOccurrences(of: "\"protocol\":0,", with: "")
        let o = AgentStatus.decode(Data(old.utf8))
        XCTAssertNotNil(o, "an agent without state and protocol")
        XCTAssertNil(o?.protocol)
        XCTAssertNil(o?.peers.first?.state)
    }

    func testSummary() {
        let cases: [(String, Reading, Bool, Health, String, String)] = [
            ("fresh and up", .status(status()), true, .connected, "Connected", "Up to date · checked 38 s ago"),
            ("stale after a failed check", .status(status(fresh: false, up: false, roundOk: false)), true, .connecting, "Paused: out of date", "Last check failed 38 s ago · retrying"),
            ("stale with an error", .status(status(fresh: false, up: false, error: "anchor down", roundOk: false)), true, .connecting, "Paused: out of date", "Last check failed 38 s ago · retrying"),
            ("before the first check", .status(status(fresh: false, up: false, lastRound: 0)), true, .connecting, "Connecting", "First check of the network"),
            ("trust expired", .status(status(fresh: false, up: false, error: "any text", code: "expired", roundOk: false)), true, .error, "Trust expired", "Not connected · needs a new network package"),
            ("fresh, not enrolled", .status(status(up: false)), true, .connecting, "Not in the network", "Up to date, but this Mac has no place in the network"),
            ("loaded, no socket yet", .noSocket, true, .connecting, "Starting", "The agent is starting"),
            ("not loaded", .noSocket, false, .off, "Off", "The agent is not running"),
            ("no answer", .noAnswer("timed out"), true, .error, "No answer", "timed out"),
            ("busy", .busy, true, .connecting, "Busy", "The agent is answering other callers"),
        ]
        for (name, reading, loaded, health, title, detail) in cases {
            let s = Summary(reading, loaded: loaded, now: Self.now)
            XCTAssertEqual(s.health, health, name)
            XCTAssertEqual(s.title, title, name)
            XCTAssertEqual(s.detail, detail, name)
        }
    }

    func testRestartingAgent() {
        let now = Self.now
        let cases: [(String, Bool, Int64?, Health, String)] = [
            ("just gone", true, now - 5, .connecting, "Starting"),
            ("gone for 29 s", true, now - 29, .connecting, "Starting"),
            ("gone for 30 s", true, now - 30, .error, "Not starting"),
            ("not loaded", false, nil, .off, "Off"),
        ]
        for (name, loaded, since, health, title) in cases {
            let s = Summary(.noSocket, loaded: loaded, now: now, noSocketSince: since)
            XCTAssertEqual(s.health, health, name)
            XCTAssertEqual(s.title, title, name)
        }
    }

    func testFormat() {
        XCTAssertEqual(Format.age(-3), "0 s")
        XCTAssertEqual(Format.age(59), "59 s")
        XCTAssertEqual(Format.age(61), "1 min")
        XCTAssertEqual(Format.age(7200), "2 h")
        XCTAssertEqual(Format.age(200_000), "2 d")
        XCTAssertEqual(Format.ago(38), "38 s ago")
        XCTAssertEqual(Format.clock(250), "4:10")
        XCTAssertEqual(Format.clock(-1), "0:00")
        XCTAssertEqual(Format.clock(3600), "60:00")
    }

    func testPeerState() {
        let now = Self.now
        let cases: [(String, AgentStatus.Peer, PeerState)] = [
            ("the agent's word wins", peer("a", now - 3600, state: "online"), .online),
            ("never without a handshake", peer("a", 0), .never),
            ("online under three minutes", peer("a", now - 179), .online),
            ("offline at three minutes", peer("a", now - 180), .offline),
            ("an unknown word falls back", peer("a", now - 10, state: "asleep"), .online),
        ]
        for (name, p, want) in cases {
            XCTAssertEqual(PeerState.of(p, now: now), want, name)
        }
    }

    func testDeviceLines() {
        let now = Self.now
        let cases: [(AgentStatus.Peer, String, String)] = [
            (peer("zusago", now - 40, state: "online"), "zusago", "online · direct"),
            (peer("office", now - 60, state: "online", relayed: true), "office", "online · via relay"),
            (peer("phone", now - 7200, state: "offline"), "phone", "offline · last seen 2 h ago"),
            (peer("kiosk", 0, state: "never"), "kiosk", "never connected"),
            (AgentStatus.Peer(name: "", ipv6: "fd00::9", ipv4: "", handshake: 0, relayed: false, state: "never"), "fd00::9", "never connected"),
        ]
        for (p, name, line) in cases {
            let d = Device(peer: p, state: PeerState.of(p, now: now))
            XCTAssertEqual(d.name, name)
            XCTAssertEqual(d.line(now: now), line, name)
        }
    }

    func testShortList() {
        let now = Self.now
        let small = DeviceList([peer("b", now - 7200, state: "offline"), peer("a", now - 10, state: "online"), peer("c", 0, state: "never")], now: now)
        XCTAssertEqual(small.all.map(\.name), ["a", "b", "c"])
        XCTAssertEqual(small.menu.map(\.name), ["a", "b", "c"])
        XCTAssertEqual(small.heading, "1 of 3 online")
        XCTAssertEqual(small.moreOnline, 0)
        XCTAssertFalse(small.needsWindow)

        var many = (1...7).map { peer("on\($0)", now - Int64($0) * 10, state: "online") }
        many += (1...113).map { peer("off\($0)", now - 7200 - Int64($0), state: "offline") }
        let big = DeviceList(many.shuffled(), now: now)
        XCTAssertEqual(big.all.count, 120)
        XCTAssertEqual(big.heading, "7 of 120 online")
        XCTAssertEqual(big.menu.map(\.name), ["on1", "on2", "on3", "on4", "on5"])
        XCTAssertEqual(big.moreOnline, 2)
        XCTAssertTrue(big.needsWindow)

        let none = DeviceList((1...6).map { peer("off\($0)", now - 7200 - Int64($0), state: "offline") }, now: now)
        XCTAssertEqual(none.menu, [])
        XCTAssertEqual(none.moreOnline, 0)
        XCTAssertTrue(none.needsWindow)
    }

    func testWindowFilter() {
        let now = Self.now
        let list = DeviceList([
            peer("ci-runner-1", now - 5, state: "online"),
            peer("ci-runner-2", now - 9, state: "online", relayed: true),
            peer("office", now - 20, state: "online"),
            peer("ci-runner-3", now - 9000, state: "offline"),
            peer("kiosk", 0, state: "never"),
        ], now: now)
        let cases: [(DeviceFilter, String, [String: [String]], Int)] = [
            (.all, "", ["online": ["ci-runner-1", "ci-runner-2", "office"], "offline": ["ci-runner-3"], "never": ["kiosk"]], 5),
            (.online, "", ["online": ["ci-runner-1", "ci-runner-2", "office"]], 3),
            (.offline, "", ["offline": ["ci-runner-3"], "never": ["kiosk"]], 2),
            (.relayed, "", ["online": ["ci-runner-2"]], 1),
            (.all, "CI-", ["online": ["ci-runner-1", "ci-runner-2"], "offline": ["ci-runner-3"]], 5),
            (.offline, "ci", ["offline": ["ci-runner-3"]], 2),
            (.all, "fd00::", ["online": ["ci-runner-1", "ci-runner-2", "office"], "offline": ["ci-runner-3"], "never": ["kiosk"]], 5),
            (.all, "nothing", [:], 5),
        ]
        for (filter, query, want, count) in cases {
            let got = Dictionary(uniqueKeysWithValues: list.sections(filter: filter, query: query).map { ($0.state.rawValue, $0.devices.map(\.name)) })
            XCTAssertEqual(got, want, "\(filter) \(query)")
            XCTAssertEqual(filter.count(list), count, "\(filter)")
        }
    }

    func testAbout() {
        let bundle: [String: Any] = ["CFBundleShortVersionString": "1.0", "CFBundleVersion": "1", "WritRevision": "4ef6b9b01234"]
        let a = About(bundle: bundle, status: status())
        XCTAssertEqual(a.lines, ["WritBar 1.0 (1) · 4ef6b9b01234", "Agent abc", "Network home · protocol 0"])
        XCTAssertEqual(a.text, "WritBar 1.0 (1) · 4ef6b9b01234\nAgent abc\nNetwork home · protocol 0")
        XCTAssertEqual(About(bundle: [:], status: nil).lines, ["WritBar ? (?)", "Agent: no answer"])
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
