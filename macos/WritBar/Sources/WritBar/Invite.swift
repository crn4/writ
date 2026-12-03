import AppKit
import CoreImage.CIFilterBuiltins
import Darwin

struct InviteEvent: Decodable, Equatable {
    let event: String
    var `as`: String?
    var era: String?
    var ticket: String?
    var expires: Int64?
    var name: String?
    var platform: String?
    var node: String?
    var personal: Bool?
    var ipv4: String?
    var newIpv4: Bool?
    var op: String?
    var code: String?
    var ref: String?
    var block: Int64?

    static func decode(_ line: Data) -> InviteEvent? {
        let d = JSONDecoder()
        d.keyDecodingStrategy = .convertFromSnakeCase
        return try? d.decode(InviteEvent.self, from: line)
    }
}

struct InviteRequest: Equatable {
    let name: String
    let platform: String
    let node: String
    let personal: Bool
    let ipv4: String
    let newIPv4: Bool
    let op: String

    var device: String {
        switch platform {
        case "ios": return "iPhone"
        case "android": return "Android phone"
        case "macos": return "Mac"
        case "linux": return "Linux device"
        default: return "device"
        }
    }

    var phone: Bool { platform == "ios" || platform == "android" }

    var chooses: Bool { phone }
}

enum InviteStep: Equatable {
    case setup
    case starting
    case passphrase(String)
    case checking
    case waiting
    case code(InviteRequest)
    case confirm(String, InviteRequest)
    case signing(InviteRequest)
    case added(name: String, node: String, block: Int64)
    case failed(String)
    case cancelled

    var running: Bool {
        switch self {
        case .setup, .added, .failed, .cancelled: return false
        default: return true
        }
    }

    var cancellable: Bool {
        switch self {
        case .starting, .passphrase, .checking, .waiting, .code, .confirm: return true
        default: return false
        }
    }
}

struct InviteModel: Equatable {
    var step = InviteStep.setup
    var key = ""
    var era = ""
    var ticket = ""
    var expires: Int64 = 0
    var signed = false

    mutating func apply(_ e: InviteEvent) {
        switch e.event {
        case "start":
            (key, era) = (e.as ?? "", e.era ?? "")
        case "passphrase":
            step = .passphrase(e.as ?? key)
        case "ticket":
            (ticket, expires) = (e.ticket ?? "", e.expires ?? 0)
            step = .waiting
        case "request":
            step = .code(InviteRequest(name: e.name ?? "", platform: e.platform ?? "", node: e.node ?? "", personal: e.personal ?? false,
                                       ipv4: e.ipv4 ?? "", newIPv4: e.newIpv4 ?? false, op: e.op ?? ""))
        case "confirm":
            if case .code(let r) = step, let c = e.code { step = .confirm(c, r) }
        case "signed":
            signed = true
            if case .confirm(_, let r) = step { step = .signing(r) }
        case "added":
            step = .added(name: e.name ?? "", node: e.node ?? "", block: e.block ?? 0)
        default:
            break
        }
    }

    mutating func ended(status: Int32, stderr: String, cancelled: Bool) {
        if case .added = step { return }
        let why = Self.reason(stderr) ?? "writ stopped (status \(status))"
        if signed {
            step = .failed("The device signed, then writ stopped: \(why)\nThe device may still be added; check writ chain show.")
        } else if cancelled {
            step = .cancelled
        } else {
            step = .failed(why)
        }
    }

    static func reason(_ stderr: String) -> String? {
        let lines = stderr.components(separatedBy: "\n").map { $0.hasSuffix("\r") ? String($0.dropLast()) : $0 }
        guard let first = lines.lastIndex(where: { $0.hasPrefix("writ: ") }) else {
            return lines.last { !$0.isEmpty }
        }
        var text = lines[first...].joined(separator: "\n").trimmingCharacters(in: .newlines)
        text.removeFirst(6)
        return text
    }
}

struct InviteOptions: Equatable {
    var server = false
    var area = ""
    var tags = ""
    var ipv4 = ""

    var arguments: [String] {
        var a = ["invite", "-json"]
        let area = area.trimmingCharacters(in: .whitespaces)
        let tags = tags.trimmingCharacters(in: .whitespaces)
        let ipv4 = ipv4.trimmingCharacters(in: .whitespaces)
        if server, !area.isEmpty { a += ["-area", area] }
        if !tags.isEmpty { a += ["-tags", tags] }
        if !ipv4.isEmpty { a += ["-ipv4", ipv4] }
        return a
    }

    var ready: Bool { !server || !area.trimmingCharacters(in: .whitespaces).isEmpty }
}

enum InviteCode {
    static func digits(_ text: String) -> String? {
        let d = text.filter { $0.isASCII && $0.isNumber }
        let rest = text.filter { !($0.isASCII && $0.isNumber) && !$0.isWhitespace }
        return d.count == 6 && rest.isEmpty ? d : nil
    }
}

enum WritTool {
    static func candidates(home: String = NSHomeDirectory()) -> [String] {
        ["/usr/local/bin/writ", "/opt/homebrew/bin/writ", home + "/go/bin/writ"]
    }

    static func locate(_ paths: [String] = candidates()) -> URL? {
        paths.first { FileManager.default.isExecutableFile(atPath: $0) }.map { URL(fileURLWithPath: $0) }
    }
}

enum QRImage {
    static func make(_ text: String, size: CGFloat) -> NSImage? {
        let f = CIFilter.qrCodeGenerator()
        f.message = Data(text.utf8)
        f.correctionLevel = "M"
        guard let out = f.outputImage, out.extent.width > 0 else { return nil }
        let scale = max(1, (size / out.extent.width).rounded(.down))
        let image = out.transformed(by: CGAffineTransform(scaleX: scale, y: scale))
        let rep = NSCIImageRep(ciImage: image)
        let ns = NSImage(size: rep.size)
        ns.addRepresentation(rep)
        return ns
    }
}

@MainActor
final class InviteSession: ObservableObject {
    @Published private(set) var model = InviteModel()

    private var process: Process?
    private var master: Int32 = -1
    private var terminalHandle: FileHandle?
    private var run = 0
    private var pending = 0
    private var status: Int32 = 0
    private var out = Data()
    private var err = Data()
    private var cancelling = false
    private var failure: String?
    private var quit: NSObjectProtocol?
    var terminalOutput: ((Data) -> Void)?

    var busy: Bool { process != nil }

    init() {
        quit = NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.stopForQuit() }
        }
    }

    func start(tool: URL, arguments: [String], environment: [String: String]? = nil) {
        guard process == nil, !model.step.running else { return }
        run += 1
        let token = run
        model = InviteModel()
        model.step = .starting
        out = Data()
        err = Data()
        status = 0
        cancelling = false
        failure = nil
        var m: Int32 = -1
        var s: Int32 = -1
        guard openpty(&m, &s, nil, nil, nil) == 0 else {
            model.step = .failed("no pseudo-terminal for the passphrase")
            return
        }
        _ = fcntl(m, F_SETFD, FD_CLOEXEC)
        let p = Process()
        p.executableURL = tool
        p.arguments = arguments
        if let environment { p.environment = environment }
        let slave = FileHandle(fileDescriptor: s, closeOnDealloc: true)
        let stdout = Pipe()
        let stderr = Pipe()
        p.standardInput = slave
        p.standardOutput = stdout
        p.standardError = stderr
        stdout.fileHandleForReading.readabilityHandler = Self.reader { [weak self] d in self?.stdout(d, token) }
        stderr.fileHandleForReading.readabilityHandler = Self.reader { [weak self] d in self?.stderr(d, token) }
        let ttyHandle = FileHandle(fileDescriptor: m, closeOnDealloc: true)
        ttyHandle.readabilityHandler = Self.reader { [weak self] d in self?.terminal(d, token) }
        p.terminationHandler = { [weak self] p in
            let code = p.terminationStatus
            DispatchQueue.main.async { self?.exited(code, token) }
        }
        do {
            try p.run()
        } catch {
            stdout.fileHandleForReading.readabilityHandler = nil
            stderr.fileHandleForReading.readabilityHandler = nil
            ttyHandle.readabilityHandler = nil
            try? ttyHandle.close()
            model.step = .failed("cannot run \(tool.path): \(error.localizedDescription)")
            return
        }
        try? slave.close()
        process = p
        master = m
        terminalHandle = ttyHandle
        pending = 3
    }

    nonisolated private static func reader(_ deliver: @escaping @MainActor (Data) -> Void) -> @Sendable (FileHandle) -> Void {
        { h in
            var buf = [UInt8](repeating: 0, count: 65536)
            let n = buf.withUnsafeMutableBytes { Darwin.read(h.fileDescriptor, $0.baseAddress, $0.count) }
            if n > 0 {
                let d = Data(buf[0..<n])
                DispatchQueue.main.async { deliver(d) }
                return
            }
            if n < 0, errno == EINTR || errno == EAGAIN { return }
            h.readabilityHandler = nil
            DispatchQueue.main.async { deliver(Data()) }
        }
    }

    func passphrase(_ text: String) {
        guard case .passphrase = model.step, master >= 0 else { return }
        model.step = .checking
        let fd = master
        let token = run
        let line = text
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            let deadline = Date().addingTimeInterval(5)
            var t = termios()
            var off = false
            while !off && Date() < deadline {
                off = tcgetattr(fd, &t) == 0 && t.c_lflag & tcflag_t(ECHO) == 0
                if !off { usleep(10_000) }
            }
            let ready = off
            DispatchQueue.main.async {
                guard let self, self.run == token, self.master == fd, self.model.step == .checking, !self.cancelling else { return }
                if ready {
                    self.send(line)
                } else {
                    self.failure = "writ did not ask for the passphrase on its terminal"
                    self.process?.terminate()
                }
            }
        }
    }

    func code(_ text: String) {
        guard case .code = model.step, let digits = InviteCode.digits(text) else { return }
        send(digits)
    }

    func cancel() {
        guard model.step.cancellable, let p = process else { return }
        cancelling = true
        if case .code = model.step {
            send("")
        } else {
            p.terminate()
        }
    }

    func reset() {
        guard process == nil, !model.step.running else { return }
        model = InviteModel()
    }

    private func stopForQuit() {
        guard let p = process, !model.signed else { return }
        if case .code = model.step {
            send("")
        } else {
            p.terminate()
        }
    }

    private func terminal(_ d: Data, _ token: Int) {
        guard token == run, !d.isEmpty else { return }
        terminalOutput?(d)
    }

    private func send(_ line: String) {
        guard master >= 0 else { return }
        var bytes = Array((line + "\n").utf8)
        _ = bytes.withUnsafeBytes { write(master, $0.baseAddress, $0.count) }
        for i in bytes.indices { bytes[i] = 0 }
    }

    private func stdout(_ d: Data, _ token: Int) {
        guard token == run else { return }
        if d.isEmpty {
            done()
            return
        }
        out.append(d)
        while let nl = out.firstIndex(of: 0x0A) {
            let line = out[out.startIndex..<nl]
            out.removeSubrange(out.startIndex...nl)
            if let e = InviteEvent.decode(Data(line)) { model.apply(e) }
        }
    }

    private func stderr(_ d: Data, _ token: Int) {
        guard token == run else { return }
        if d.isEmpty {
            done()
            return
        }
        err.append(d)
        if err.count > 8192 { err = Data(err.suffix(8192)) }
    }

    private func exited(_ code: Int32, _ token: Int) {
        guard token == run else { return }
        status = code
        done()
    }

    private func done() {
        pending -= 1
        guard pending == 0 else { return }
        model.ended(status: status, stderr: failure.map { "writ: " + $0 } ?? String(decoding: err, as: UTF8.self), cancelled: cancelling && failure == nil)
        process = nil
        master = -1
        if let h = terminalHandle {
            h.readabilityHandler = nil
            try? h.close()
            terminalHandle = nil
        }
    }
}
