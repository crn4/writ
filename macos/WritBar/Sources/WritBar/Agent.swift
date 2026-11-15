import AppKit
import ServiceManagement

@MainActor
final class Agent: ObservableObject {
    nonisolated static let label = "org.writ.agent"
    static let plist = "/Library/LaunchDaemons/org.writ.agent.plist"
    static let closedInterval: TimeInterval = 10
    static let keepOnBusy: TimeInterval = 30

    @Published private(set) var reading: Reading = .noSocket
    @Published private(set) var loaded = false
    @Published private(set) var actionError = ""
    @Published private(set) var startsAtLogin = SMAppService.mainApp.status == .enabled

    private var timer: Timer?
    private var menuOpen = false
    private var polling = false
    private var answeredAt = Date.distantPast

    private var noSocketSince: Int64?

    var summary: Summary {
        let seconds = UserDefaults.standard.integer(forKey: Summary.anchorWarningKey)
        return Summary(reading, loaded: loaded, now: Int64(Date().timeIntervalSince1970), noSocketSince: noSocketSince,
                       anchorWarning: seconds > 0 ? Int64(seconds) : Summary.anchorWarning)
    }
    var about: About { About(bundle: Bundle.main.infoDictionary ?? [:], status: status) }

    var status: AgentStatus? {
        if case .status(let s) = reading { return s }
        return nil
    }

    init() {
        let center = NotificationCenter.default
        center.addObserver(forName: NSMenu.didBeginTrackingNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.menu(open: true) }
        }
        center.addObserver(forName: NSMenu.didEndTrackingNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.menu(open: false) }
        }
        schedule()
        poll()
    }

    private func menu(open: Bool) {
        menuOpen = open
        schedule()
        if open { poll() }
    }

    private func schedule() {
        timer?.invalidate()
        timer = nil
        guard !menuOpen else { return }
        let t = Timer(timeInterval: Self.closedInterval, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.poll() }
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    func poll() {
        guard !polling else { return }
        polling = true
        DispatchQueue.global(qos: .utility).async {
            let r = StatusReader.read()
            let l: Bool
            if case .noSocket = r { l = Self.isLoaded() } else { l = true }
            DispatchQueue.main.async {
                MainActor.assumeIsolated {
                    let now = Date()
                    if case .status = r { self.answeredAt = now }
                    if case .noSocket = r, l {
                        if self.noSocketSince == nil { self.noSocketSince = Int64(now.timeIntervalSince1970) }
                    } else {
                        self.noSocketSince = nil
                    }
                    if r != .busy || now.timeIntervalSince(self.answeredAt) > Self.keepOnBusy { self.reading = r }
                    self.loaded = l
                    self.polling = false
                }
            }
        }
    }

    nonisolated static func isLoaded() -> Bool {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/launchctl")
        p.arguments = ["print", "system/\(label)"]
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do { try p.run() } catch { return false }
        p.waitUntilExit()
        return p.terminationStatus == 0
    }

    func turnOn() { runAsAdmin("/bin/launchctl bootstrap system \(Self.plist)") }

    func turnOff() { runAsAdmin("/bin/launchctl bootout system/\(Self.label)") }

    private func runAsAdmin(_ command: String) {
        var error: NSDictionary?
        NSAppleScript(source: "do shell script \"\(command)\" with administrator privileges")?.executeAndReturnError(&error)
        actionError = (error?[NSAppleScript.errorMessage] as? String) ?? ""
        poll()
    }

    func setStartsAtLogin(_ on: Bool) {
        do {
            if on { try SMAppService.mainApp.register() } else { try SMAppService.mainApp.unregister() }
            actionError = ""
        } catch {
            actionError = error.localizedDescription
        }
        startsAtLogin = SMAppService.mainApp.status == .enabled
    }

    static func copy(_ text: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(text, forType: .string)
    }
}
