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

    func testDecodeStarting() {
        let json = """
        {"version":"abc","network":"","name":"","ipv6":"","ipv4":"","fresh":false,"fresh_left":0,"last_round":0,"round_ok":false,"up":false,"height":0,"protocol":0,"dns":"","error":"anchor down","code":"snapshot","peers":[],"anchors":[]}
        """
        let s = AgentStatus.decode(Data(json.utf8))
        XCTAssertEqual(s?.code, "snapshot")
        XCTAssertEqual(Summary(.status(s!), loaded: true, now: Self.now).title, "Waiting for a snapshot")
    }

    func testDecodeAnchors() {
        let json = Self.sample.replacingOccurrences(of: "\"peers\":", with: "\"anchors\":[{\"url\":\"https://192.0.2.1:26668\",\"last_try\":5,\"last_ok\":4,\"error\":\"http 503\",\"fails\":2}],\"peers\":")
        let s = AgentStatus.decode(Data(json.utf8))
        XCTAssertEqual(s?.anchors, [AgentStatus.Anchor(url: "https://192.0.2.1:26668", lastTry: 5, lastOk: 4, error: "http 503", fails: 2)])
        XCTAssertNil(status().anchors, "an agent without anchors")
    }

    func testSummary() {
        let cases: [(String, Reading, Bool, Health, String, String)] = [
            ("fresh and up", .status(status()), true, .connected, "Connected", "Up to date · checked 38 s ago"),
            ("stale after a failed check", .status(status(fresh: false, up: false, roundOk: false)), true, .connecting, "Paused: out of date", "Last check failed 38 s ago · retrying"),
            ("stale with an error", .status(status(fresh: false, up: false, error: "anchor down", roundOk: false)), true, .connecting, "Paused: out of date", "Last check failed 38 s ago · retrying"),
            ("before the first check", .status(status(fresh: false, up: false, lastRound: 0)), true, .connecting, "Connecting", "First check of the network"),
            ("trust expired", .status(status(fresh: false, up: false, error: "any text", code: "expired", roundOk: false)), true, .error, "Trust expired", "Not connected · needs a new network package"),
            ("rules update", .status(status(fresh: false, up: false, error: "any text", code: "update", roundOk: false)), true, .error, "Update writ", "Not connected · the network runs newer rules"),
            ("waiting for a snapshot", .status(status(fresh: false, up: false, error: "no anchor gave a snapshot", code: "snapshot", lastRound: 0)), true, .connecting, "Waiting for a snapshot", "no anchor gave a snapshot"),
            ("waiting for a snapshot, first round", .status(status(fresh: false, up: false, code: "snapshot", lastRound: 0)), true, .connecting, "Waiting for a snapshot", "Asking the anchors for the network's state"),
            ("opening the ledger", .status(status(fresh: false, up: false, code: "starting", lastRound: 0)), true, .connecting, "Starting", "Opening the ledger"),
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

    func anchor(_ host: String, lastTry: Int64 = 1_800_000_090, lastOk: Int64, error: String, fails: UInt32 = 2) -> AgentStatus.Anchor {
        AgentStatus.Anchor(url: "https://\(host):26668", lastTry: lastTry, lastOk: lastOk, error: error, fails: fails)
    }

    func with(_ anchors: [AgentStatus.Anchor], fresh: Bool = true, up: Bool = true) -> AgentStatus {
        let s = status(fresh: fresh, up: up)
        return AgentStatus(version: s.version, network: s.network, name: s.name, ipv6: s.ipv6, ipv4: s.ipv4, fresh: s.fresh, freshLeft: s.freshLeft,
                           lastRound: s.lastRound, roundOk: s.roundOk, up: s.up, height: s.height, protocol: s.protocol, dns: s.dns, error: s.error,
                           code: s.code, peers: s.peers, anchors: anchors)
    }

    func testAnchorWarnings() {
        let now = Self.now
        let ok = anchor("192.0.2.1", lastOk: now - 10, error: "", fails: 0)
        let cases: [(String, AgentStatus, Health, String, String)] = [
            ("all answer", with([ok]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("an old agent without anchors", status(), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("silent for 9 min", with([ok, anchor("192.0.2.2", lastOk: now - 540, error: "unreachable")]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("silent for 10 min", with([ok, anchor("192.0.2.2", lastOk: now - 600, error: "unreachable")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.2 is not answering · last answer 10 min ago"),
            ("clock not synchronized", with([ok, anchor("192.0.2.3", lastOk: now - 900, error: "http 503")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.3 is not ready: clock not synchronized, no pulse yet, or its pulse is stale · last answer 15 min ago"),
            ("fails verification", with([ok, anchor("192.0.2.4", lastOk: now - 700, error: "invalid")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.4: its answer fails verification · last answer 11 min ago"),
            ("lags behind", with([ok, anchor("192.0.2.5", lastOk: now - 700, error: "stale")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.5: its pulse is not counted: behind or too old · last answer 11 min ago"),
            ("other HTTP status", with([ok, anchor("192.0.2.6", lastOk: now - 700, error: "http 404")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.6 answers http 404 · last answer 11 min ago"),
            ("one failure, however long ago the last answer", with([ok, anchor("192.0.2.2", lastOk: now - 3000, error: "unreachable", fails: 1)]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("late after a sleep is no fault", with([ok, anchor("192.0.2.7", lastOk: now - 3000, error: "late")]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("a pulse below this Mac's reference is anchor trouble", with([ok, anchor("192.0.2.7", lastOk: now - 3000, error: "reference")]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.7: its pulse is not counted: older than this Mac's saved time reference allows · last answer 50 min ago"),
            ("ahead of this Mac is no fault", with([ok, anchor("192.0.2.7", lastOk: now - 3000, error: "ahead")]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("never answered, one failure", with([ok, anchor("192.0.2.8", lastOk: 0, error: "unreachable", fails: 1)]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("never answered, two failures", with([ok, anchor("192.0.2.8", lastOk: 0, error: "unreachable", fails: 2)]), .attention, "Connected · anchor trouble", "Anchor 192.0.2.8 is not answering"),
            ("not asked yet", with([ok, anchor("192.0.2.9", lastTry: 0, lastOk: 0, error: "", fails: 0)]), .connected, "Connected", "Up to date · checked 38 s ago"),
            ("two failing", with([ok, anchor("192.0.2.2", lastOk: now - 700, error: "unreachable"), anchor("192.0.2.3", lastOk: now - 700, error: "http 503")]),
             .attention, "Connected · anchor trouble", "2 anchors are failing"),
            ("not fresh: the summary says so instead", with([anchor("192.0.2.2", lastOk: now - 700, error: "unreachable")], fresh: false, up: false),
             .connecting, "Paused: out of date", "Up to date · checked 38 s ago"),
        ]
        for (name, s, health, title, detail) in cases {
            let sum = Summary(.status(s), loaded: true, now: now)
            XCTAssertEqual(sum.health, health, name)
            XCTAssertEqual(sum.title, title, name)
            if health != .connecting { XCTAssertEqual(sum.detail, detail, name) }
        }
        XCTAssertEqual(Summary(.status(with([ok, anchor("192.0.2.2", lastOk: now - 120, error: "unreachable")])), loaded: true, now: now, anchorWarning: 60).health, .attention)
        XCTAssertEqual(Summary.host("https://[2001:db8::1]:26668"), "2001:db8::1")
        XCTAssertEqual(Summary.host("https://192.0.2.1:26668"), "192.0.2.1")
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
            (peer("server", now - 40, state: "online"), "server", "online · direct"),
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

    func anchors(_ n: Int, failing: Int, notAsked: Int = 0) -> [AgentStatus.Anchor] {
        (0..<n).map { i in
            let host = "10.0.\(i / 256).\(i % 256)"
            if i >= n - notAsked { return anchor(host, lastTry: 0, lastOk: 0, error: "", fails: 0) }
            return i < failing
                ? anchor(host, lastOk: Self.now - 100 * Int64(i + 1), error: "unreachable", fails: UInt32(i + 1))
                : anchor(host, lastOk: Self.now - 10, error: "", fails: 0)
        }
    }

    func testAnchorList() {
        let cases: [(String, Int, Int, Int, String, [String], String?)] = [
            ("no anchors", 0, 0, 0, "Anchors: 0 of 0 answering", [], nil),
            ("one, answering", 1, 0, 0, "Anchors: 1 of 1 answering", [], nil),
            ("one, not answering", 1, 1, 0, "Anchors: 0 of 1 answering", ["10.0.0.0"], nil),
            ("four, all answering", 4, 0, 0, "Anchors: 4 of 4 answering", [], nil),
            ("four, two not answering", 4, 2, 0, "Anchors: 2 of 4 answering", ["10.0.0.1", "10.0.0.0"], nil),
            ("four, none answering", 4, 4, 0, "Anchors: 0 of 4 answering", ["10.0.0.3", "10.0.0.2", "10.0.0.1"], "+1 more not answering"),
            ("a hundred, all answering", 100, 0, 0, "Anchors: 100 of 100 answering", [], nil),
            ("a hundred, ten not answering", 100, 10, 0, "Anchors: 90 of 100 answering", ["10.0.0.9", "10.0.0.8", "10.0.0.7"], "+7 more not answering"),
            ("a hundred, none answering", 100, 100, 0, "Anchors: 0 of 100 answering", ["10.0.0.99", "10.0.0.98", "10.0.0.97"], "+97 more not answering"),
            ("four after a restart, one asked", 4, 0, 3, "Anchors: 1 of 1 answering · 3 not asked yet", [], nil),
            ("four, one asked and not answering", 4, 1, 3, "Anchors: 0 of 1 answering · 3 not asked yet", ["10.0.0.0"], nil),
            ("a hundred after a restart, two asked", 100, 0, 98, "Anchors: 2 of 2 answering · 98 not asked yet", [], nil),
            ("a hundred, none asked yet", 100, 0, 100, "Anchors: not asked yet", [], nil),
        ]
        for (name, n, failing, notAsked, heading, menu, more) in cases {
            let list = AnchorList(anchors(n, failing: failing, notAsked: notAsked).shuffled())
            XCTAssertEqual(list.heading, heading, name)
            XCTAssertEqual(list.menu.map { Summary.host($0.url) }, menu, name)
            XCTAssertEqual(list.moreLine, more, name)
            XCTAssertEqual(list.all.count, n, name)
            XCTAssertEqual(list.sections(query: "").first?.state, failing > 0 ? .failing : notAsked > 0 ? .notAsked : n > 0 ? .answering : nil, name)
        }
    }

    func testAnchorOrderAndSearch() {
        let now = Self.now
        let list = AnchorList([
            anchor("192.0.2.1", lastOk: now - 10, error: "", fails: 0),
            anchor("192.0.2.2", lastOk: now - 50, error: "http 503", fails: 2),
            anchor("192.0.2.3", lastTry: 0, lastOk: 0, error: "", fails: 0),
            anchor("192.0.2.4", lastOk: now - 900, error: "unreachable", fails: 2),
            anchor("192.0.2.5", lastOk: 0, error: "tls", fails: 1),
            anchor("192.0.2.6", lastOk: now - 3000, error: "ahead", fails: 0),
            anchor("192.0.2.7", lastOk: now - 900, error: "invalid", fails: 5),
        ])
        XCTAssertEqual(list.all.map { Summary.host($0.url) }, ["192.0.2.5", "192.0.2.7", "192.0.2.4", "192.0.2.2", "192.0.2.3", "192.0.2.1", "192.0.2.6"])
        XCTAssertEqual(list.heading, "Anchors: 2 of 6 answering · 1 not asked yet")
        XCTAssertEqual(list.moreLine, "+1 more not answering")
        let cases: [(String, [String: [String]])] = [
            ("", ["failing": ["192.0.2.5", "192.0.2.7", "192.0.2.4", "192.0.2.2"], "notAsked": ["192.0.2.3"], "answering": ["192.0.2.1", "192.0.2.6"]]),
            ("2.7", ["failing": ["192.0.2.7"]]),
            ("  HTTPS://192.0.2.1 ", ["answering": ["192.0.2.1"]]),
            ("198.51", [:]),
        ]
        for (query, want) in cases {
            let got = Dictionary(uniqueKeysWithValues: list.sections(query: query).map { ($0.state.rawValue, $0.anchors.map { Summary.host($0.url) }) })
            XCTAssertEqual(got, want, query)
        }
        XCTAssertEqual(Summary.anchorLine(anchor("192.0.2.5", lastOk: now - 120, error: "tls"), now: now), "Anchor 192.0.2.5 fails the TLS check · last answer 2 min ago")
        XCTAssertEqual(Summary.anchorLine(anchor("192.0.2.5", lastOk: now - 120, error: "reference"), now: now), "Anchor 192.0.2.5: its pulse is not counted: older than this Mac's saved time reference allows · last answer 2 min ago")
        XCTAssertEqual(AnchorState.of(anchor("192.0.2.5", lastOk: now - 120, error: "late")), .answering)
        XCTAssertEqual(AnchorState.of(anchor("192.0.2.5", lastOk: now - 120, error: "ahead")), .answering)
        XCTAssertEqual(AnchorState.of(anchor("192.0.2.5", lastOk: now - 120, error: "reference")), .failing)
        XCTAssertEqual(AnchorState.of(anchor("192.0.2.5", lastTry: 0, lastOk: 0, error: "")), .notAsked)
        let restart = "Restart the Mac: its saved time reference is ahead of the network, so no anchor's answer counts."
        let waits = "Traffic waits until this Mac confirms who is in the network."
        let ref = { (h: String) in self.anchor(h, lastOk: now - 900, error: "reference") }
        let down = { (h: String) in self.anchor(h, lastOk: now - 900, error: "unreachable") }
        let advice: [(String, [AgentStatus.Anchor], String)] = [
            ("one anchor, its pulse below the reference", [ref("192.0.2.1")], restart),
            ("four of four", [ref("192.0.2.1"), ref("192.0.2.2"), ref("192.0.2.3"), ref("192.0.2.4")], restart),
            ("two of four", [ref("192.0.2.1"), ref("192.0.2.2"), down("192.0.2.3"), down("192.0.2.4")], restart),
            ("one of four, three not asked yet", [ref("192.0.2.1"), self.anchor("192.0.2.2", lastTry: 0, lastOk: 0, error: "", fails: 0), self.anchor("192.0.2.3", lastTry: 0, lastOk: 0, error: "", fails: 0), self.anchor("192.0.2.4", lastTry: 0, lastOk: 0, error: "", fails: 0)], waits),
            ("one of four, a faulty anchor alone", [ref("192.0.2.1"), down("192.0.2.2"), down("192.0.2.3"), down("192.0.2.4")], waits),
            ("one of three", [ref("192.0.2.1"), down("192.0.2.2"), down("192.0.2.3")], waits),
            ("none", [down("192.0.2.1")], waits),
            ("no anchors listed", [], waits),
        ]
        for (name, anchors, want) in advice {
            XCTAssertEqual(Summary(.status(with(anchors, fresh: false, up: false)), loaded: true, now: now).explain, want, name)
        }
        XCTAssertEqual(Summary(.status(with([anchor("192.0.2.1", lastOk: now - 900, error: "unreachable")], fresh: false, up: false)), loaded: true, now: now).explain, "Traffic waits until this Mac confirms who is in the network.")
        XCTAssertEqual(Summary.anchorLine(anchor("192.0.2.5", lastOk: now - 120, error: "late"), now: now), "Anchor 192.0.2.5 answered after the time limit, as after this Mac slept · last answer 2 min ago")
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
        XCTAssertEqual(Set(Health.allCases.map(\.icon)).count, Health.allCases.count)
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
