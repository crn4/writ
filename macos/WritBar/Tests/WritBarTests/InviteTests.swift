import XCTest
@testable import WritBar

final class InviteTests: XCTestCase {
    func testPlatforms() {
        for (platform, device, phone) in [("ios", "iPhone", true), ("android", "Android phone", true), ("macos", "Mac", false), ("linux", "Linux device", false), ("", "device", false)] {
            let r = InviteRequest(name: "d", platform: platform, node: "n", personal: true, ipv4: "100.64.0.2", newIPv4: false, op: "")
            XCTAssertEqual(r.device, device, platform)
            XCTAssertEqual(r.phone, phone, platform)
            XCTAssertEqual(r.chooses, phone, platform)
        }
    }

    func event(_ json: String) -> InviteEvent { InviteEvent.decode(Data(json.utf8))! }

    func testEventsMoveTheSteps() {
        var m = InviteModel()
        m.step = .starting
        m.apply(event(#"{"event":"start","as":"me","era":"root:3","until":18446744073709551615}"#))
        XCTAssertEqual(m.key, "me", "an era without an end does not drop the event")
        XCTAssertEqual(m.era, "root:3")
        XCTAssertEqual(m.step, .starting)
        m.apply(event(#"{"event":"passphrase","as":"me"}"#))
        XCTAssertEqual(m.step, .passphrase("me"))
        m.step = .checking
        m.apply(event(#"{"event":"ticket","ticket":"writ1:abc","expires":1800000240}"#))
        XCTAssertEqual(m.step, .waiting)
        XCTAssertEqual(m.ticket, "writ1:abc")
        XCTAssertEqual(m.expires, 1_800_000_240)
        m.apply(event(#"{"event":"confirm","code":"111111"}"#))
        XCTAssertEqual(m.step, .waiting, "a confirmation before the request")
        m.apply(event(#"{"event":"request","name":"se2","platform":"ios","node":"abcd","personal":true,"ipv4":"100.64.0.12","new_ipv4":true,"op":"enroll se2"}"#))
        let r = InviteRequest(name: "se2", platform: "ios", node: "abcd", personal: true, ipv4: "100.64.0.12", newIPv4: true, op: "enroll se2")
        XCTAssertEqual(m.step, .code(r))
        XCTAssertEqual(r.device, "iPhone")
        m.apply(event(#"{"event":"code"}"#))
        XCTAssertEqual(m.step, .code(r))
        m.apply(event(#"{"event":"confirm","code":"654321"}"#))
        XCTAssertEqual(m.step, .confirm("654321", r))
        XCTAssertTrue(m.step.cancellable)
        XCTAssertFalse(m.signed)
        m.apply(event(#"{"event":"signed"}"#))
        XCTAssertEqual(m.step, .signing(r))
        XCTAssertTrue(m.signed)
        XCTAssertFalse(m.step.cancellable)
        XCTAssertTrue(m.step.running)
        m.apply(event(#"{"event":"added","name":"se2","ref":"me:12","node":"me:12.0","block":7}"#))
        XCTAssertEqual(m.step, .added(name: "se2", node: "me:12.0", block: 7))
        m.ended(status: 0, stderr: "", cancelled: false)
        XCTAssertEqual(m.step, .added(name: "se2", node: "me:12.0", block: 7))
        XCTAssertNil(InviteEvent.decode(Data("waiting for the device…".utf8)))
    }

    func testEnd() {
        var m = InviteModel()
        m.ended(status: 1, stderr: "note\nwrit: invite: the code does not match\n", cancelled: false)
        XCTAssertEqual(m.step, .failed("invite: the code does not match"))
        m.ended(status: 1, stderr: "writ: invite: no input for the device's code\nEOF\n", cancelled: false)
        XCTAssertEqual(m.step, .failed("invite: no input for the device's code\nEOF"))
        m.ended(status: 2, stderr: "", cancelled: false)
        XCTAssertEqual(m.step, .failed("writ stopped (status 2)"))
        m.ended(status: 1, stderr: "writ: invite: cancelled", cancelled: true)
        XCTAssertEqual(m.step, .cancelled)
        m.signed = true
        m.ended(status: 15, stderr: "", cancelled: true)
        guard case .failed(let why) = m.step else { return XCTFail("\(m.step)") }
        XCTAssertTrue(why.contains("The device signed") && why.contains("writ chain show"), why)
        XCTAssertFalse(InviteStep.cancelled.running)
        XCTAssertTrue(InviteStep.waiting.running)
    }

    func testCode() {
        XCTAssertEqual(InviteCode.digits("123456"), "123456")
        XCTAssertEqual(InviteCode.digits(" 123 456 "), "123456")
        XCTAssertNil(InviteCode.digits("12345"))
        XCTAssertNil(InviteCode.digits("1234567"))
        XCTAssertNil(InviteCode.digits("١٢٣٤٥٦"))
        XCTAssertNil(InviteCode.digits("123-456"))
        XCTAssertNil(InviteCode.digits(""))
    }

    func testOptions() {
        var o = InviteOptions()
        XCTAssertEqual(o.arguments, ["invite", "-json"])
        XCTAssertTrue(o.ready)
        o.area = "t1"
        XCTAssertEqual(o.arguments, ["invite", "-json"], "an area only for a server")
        o.server = true
        o.area = " "
        XCTAssertFalse(o.ready)
        o.area = " t1/web "
        o.tags = "t1/db"
        o.ipv4 = "100.64.0.9"
        XCTAssertTrue(o.ready)
        XCTAssertEqual(o.arguments, ["invite", "-json", "-area", "t1/web", "-tags", "t1/db", "-ipv4", "100.64.0.9"])
    }

    func testToolAndQR() throws {
        let dir = try temp()
        XCTAssertNil(WritTool.locate([dir.appendingPathComponent("none").path]))
        let tool = dir.appendingPathComponent("writ")
        try "#!/bin/sh\n".write(to: tool, atomically: true, encoding: .utf8)
        XCTAssertNil(WritTool.locate([tool.path]), "not executable")
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
        XCTAssertEqual(WritTool.locate(["/nonexistent/writ", tool.path])?.path, tool.path)
        XCTAssertEqual(WritTool.candidates(home: "/Users/x").last, "/Users/x/go/bin/writ")
        let image = QRImage.make("writ1:" + String(repeating: "A", count: 370), size: 260)
        XCTAssertNotNil(image)
        XCTAssertGreaterThanOrEqual(image!.size.width, 77)
    }

    func temp() throws -> URL {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("writbar-" + UUID().uuidString)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        addTeardownBlock { try? FileManager.default.removeItem(at: dir) }
        return dir
    }

    static let fake = """
    #!/bin/sh
    printf '{"event":"start","as":"me","era":"root:3","until":1}\\n'
    printf '{"event":"passphrase","as":"me"}\\n'
    printf 'passphrase for me: ' >&0
    sleep 0.2
    stty -echo <&0
    IFS= read -r p
    stty echo <&0
    printf '%s' "$p" > "$WRIT_FAKE_OUT"
    printf '{"event":"ticket","ticket":"writ1:abc","expires":%s}\\n' $(( $(date +%s) + 240 ))
    if [ -n "$WRIT_FAKE_WAIT" ]; then sleep 30; fi
    printf '{"event":"request","name":"se2","platform":"ios","node":"abcd","personal":true,"ipv4":"100.64.0.12","new_ipv4":true,"op":"enroll se2"}\\n'
    printf '{"event":"code"}\\n'
    IFS= read -r c
    printf ' %s' "$c" >> "$WRIT_FAKE_OUT"
    if [ "$c" = "123456" ]; then printf '{"event":"confirm","code":"654321"}\\n{"event":"signed"}\\n{"event":"added","name":"se2","ref":"me:12","node":"me:12.0","block":7}\\n'; sleep 1; exit 0; fi
    if [ -z "$c" ]; then echo "writ: invite: cancelled" >&2; exit 1; fi
    echo "writ: invite: the code does not match" >&2
    exit 1
    """

    @MainActor
    func run(_ s: InviteSession, until done: (InviteStep) -> Bool) {
        let deadline = Date().addingTimeInterval(10)
        while !done(s.model.step) && Date() < deadline {
            RunLoop.main.run(until: Date().addingTimeInterval(0.02))
        }
    }

    @MainActor
    func session(_ answer: String?, after: ((InviteSession) -> Void)? = nil) throws -> (InviteSession, String) {
        let dir = try temp()
        let tool = dir.appendingPathComponent("writ")
        try Self.fake.write(to: tool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
        let out = dir.appendingPathComponent("got").path
        let s = InviteSession()
        var shown = Data()
        s.terminalOutput = { shown.append($0) }
        addTeardownBlock { @MainActor in
            XCTAssertFalse(String(decoding: shown, as: UTF8.self).contains("pass word"), "the passphrase was echoed on the terminal")
        }
        s.start(tool: tool, arguments: ["invite", "-json"], environment: ["WRIT_FAKE_OUT": out, "PATH": "/usr/bin:/bin"])
        run(s) { if case .passphrase = $0 { return true }; return !$0.running }
        XCTAssertEqual(s.model.step, .passphrase("me"))
        XCTAssertEqual(s.model.key, "me")
        s.passphrase("pass word")
        run(s) { if case .code = $0 { return true }; return !$0.running }
        guard case .code = s.model.step else {
            XCTFail("no request: \(s.model.step)")
            return (s, "")
        }
        XCTAssertEqual(s.model.ticket, "writ1:abc")
        if let answer { s.code(answer) } else { s.cancel() }
        after?(s)
        run(s) { !$0.running }
        run(s) { _ in !s.busy }
        return (s, (try? String(contentsOfFile: out, encoding: .utf8)) ?? "")
    }

    @MainActor
    func testSessionThroughATerminal() throws {
        let (s, got) = try session("123 456") { s in
            self.run(s) { if case .added = $0 { return true }; return !$0.running }
            XCTAssertTrue(s.busy, "writ is still running after added")
            s.reset()
            XCTAssertEqual(s.model.step, .added(name: "se2", node: "me:12.0", block: 7), "a reset while writ runs")
            s.cancel()
            XCTAssertTrue(s.busy)
        }
        XCTAssertEqual(s.model.step, .added(name: "se2", node: "me:12.0", block: 7))
        XCTAssertFalse(s.busy)
        XCTAssertEqual(got, "pass word 123456")
        s.reset()
        XCTAssertEqual(s.model.step, .setup)
    }

    @MainActor
    func testSessionWrongCode() throws {
        let (s, got) = try session("111111")
        XCTAssertEqual(s.model.step, .failed("invite: the code does not match"))
        XCTAssertEqual(got, "pass word 111111")
    }

    @MainActor
    func testSessionCancelAtTheCode() throws {
        let (s, got) = try session(nil)
        XCTAssertEqual(s.model.step, .cancelled)
        XCTAssertEqual(got, "pass word ")
    }

    @MainActor
    func testSessionWithoutATool() {
        let s = InviteSession()
        s.start(tool: URL(fileURLWithPath: "/nonexistent/writ"), arguments: [])
        guard case .failed(let why) = s.model.step else { return XCTFail("\(s.model.step)") }
        XCTAssertTrue(why.contains("/nonexistent/writ"))
    }

    @MainActor
    func testSessionCancelWhileWaitingAndQuit() throws {
        let dir = try temp()
        let tool = dir.appendingPathComponent("writ")
        try Self.fake.write(to: tool, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o755], ofItemAtPath: tool.path)
        for quit in [false, true] {
            let s = InviteSession()
            s.start(tool: tool, arguments: [], environment: ["WRIT_FAKE_OUT": dir.appendingPathComponent("got").path, "WRIT_FAKE_WAIT": "1", "PATH": "/usr/bin:/bin"])
            run(s) { if case .passphrase = $0 { return true }; return !$0.running }
            s.passphrase("pw")
            run(s) { $0 == .waiting || !$0.running }
            XCTAssertEqual(s.model.step, .waiting)
            if quit {
                NotificationCenter.default.post(name: NSApplication.willTerminateNotification, object: nil)
            } else {
                s.cancel()
            }
            run(s) { _ in !s.busy }
            XCTAssertFalse(s.busy)
            if quit {
                guard case .failed = s.model.step else { return XCTFail("\(s.model.step)") }
            } else {
                XCTAssertEqual(s.model.step, .cancelled)
            }
        }
    }

    @MainActor
    func testSessionWrongCodeLength() throws {
        let (s, got) = try session("12345") { s in
            XCTAssertTrue(s.model.step.running, "a 5-digit code was sent")
            s.code("123456")
        }
        XCTAssertEqual(s.model.step, .added(name: "se2", node: "me:12.0", block: 7))
        XCTAssertEqual(got, "pw 123456".replacingOccurrences(of: "pw", with: "pass word"))
    }
}
