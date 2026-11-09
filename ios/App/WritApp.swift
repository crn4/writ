import AVFoundation
import NetworkExtension
import SwiftUI
import UIKit
import VisionKit

@main
struct WritApp: App {
    @StateObject private var control = TunnelControl()
    @Environment(\.scenePhase) private var phase

    var body: some Scene {
        WindowGroup {
            NavigationStack {
                HomeScreen()
                    .navigationDestination(for: Route.self) { $0.screen }
            }
            .environmentObject(control)
            .onChange(of: phase) { _, now in
                if now == .active { Task { await control.load() } }
            }
            .task {
                await control.load()
                while !Task.isCancelled {
                    await control.poll()
                    try? await Task.sleep(for: .seconds(2))
                }
            }
        }
    }
}

struct AdvancedScreen: View {
    @EnvironmentObject private var control: TunnelControl
    @State private var confirming = false
    @State private var error: String?

    var body: some View {
        List {
            Section {
                NavigationLink(value: Route.package) { Label("Network package", systemImage: "shippingbox") }
            } footer: {
                Text("Paste a newer package from the Mac when the app asks for one.")
            }
            if control.configured {
                Section {
                    Button("Leave this network", role: .destructive) { confirming = true }
                        .disabled(!control.off)
                } footer: {
                    if !control.off {
                        Text("Turn the VPN off first.").foregroundStyle(.red)
                    } else if let error {
                        Text(error).foregroundStyle(.red)
                    } else {
                        Text("Deletes this iPhone's keys, network package and history. To come back, ask the owner for a new invitation; the owner retires the old entry.")
                    }
                }
            }
        }
        .navigationTitle("Advanced")
        .confirmationDialog("Leave this network?", isPresented: $confirming, titleVisibility: .visible) {
            Button("Leave", role: .destructive) { Task { await leave() } }
        } message: {
            Text("This iPhone's keys are deleted for good.")
        }
    }

    private func leave() async {
        do {
            if try await tunnelBusy() { throw CoreError("turn the VPN off first") }
            try Store.leave()
            error = nil
            await control.load()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

func tunnelBusy() async throws -> Bool {
    try await NETunnelProviderManager.loadAllFromPreferences().contains { m in
        let s = m.connection.status
        return !(s == .disconnected || (s == .invalid && !m.isEnabled))
    }
}

struct Field: View {
    let title: String
    let value: String

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption).foregroundStyle(.secondary)
            Text(value).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
        }
    }
}

func pasteboardText() -> Data? {
    UIPasteboard.general.string.map { Data($0.trimmingCharacters(in: .whitespacesAndNewlines).utf8) }
}

struct PackageScreen: View {
    @State private var saved: PackageInfo?
    @State private var pasted: (raw: Data, info: PackageInfo)?
    @State private var error: String?

    var body: some View {
        Group {
            List {
                Section {
                    Button("Paste package (base64)", action: paste)
                }
                if let pasted {
                    Section("Pasted: compare with what `writ chain bundle` printed") {
                        PackageFields(info: pasted.info)
                        Button("Save") { save(pasted.raw) }
                    }
                }
                if let saved {
                    Section("Saved") { PackageFields(info: saved) }
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Network package")
            .onAppear(perform: load)
        }
    }

    private func load() {
        do {
            let keys = try Store.loadKeys() ?? Data()
            saved = try Store.loadPackage().map { try Core.inspect($0, keys: keys) }
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func paste() {
        error = nil
        pasted = nil
        guard let text = pasteboardText(), let raw = Data(base64Encoded: text, options: .ignoreUnknownCharacters) else {
            error = "the clipboard holds no base64 package"
            return
        }
        do {
            pasted = (raw, try Core.inspect(raw, keys: Store.loadKeys() ?? Data()))
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func save(_ raw: Data) {
        do {
            guard try Store.loadKeys() != nil else { throw CoreError("this iPhone has no keys: join a network with an invitation first") }
            try Store.savePackage(raw)
            pasted = nil
            load()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

struct PackageFields: View {
    let info: PackageInfo

    var body: some View {
        Field(title: "network", value: info.network)
        Field(title: "chain", value: info.chainId)
        Field(title: "anchor", value: info.anchor)
        Field(title: "trusted block", value: "\(info.trustHeight) \(info.trustHash)")
        Field(title: "server", value: "\(info.serverName) \(info.server)")
        Field(title: "server endpoint", value: info.endpoint)
        Field(title: "network prefix", value: info.prefix)
        if let address = info.address { Field(title: "this phone", value: address) }
        if let relay = info.relay { Field(title: "relay", value: relay) }
    }
}

enum JoinStep: Equatable {
    case name
    case contacting
    case code(String, String, [String])
    case signing
    case done(String, String)
}

func nameProblem(_ name: String) -> String? {
    let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-")
    if name.isEmpty { return "Enter a name." }
    if name.contains(" ") { return "Spaces are not allowed: use - instead." }
    if let bad = name.first(where: { !allowed.contains($0) }) { return "“\(bad)” is not allowed: use a–z, 0–9 and -." }
    if name.utf8.count > 63 { return "At most 63 characters." }
    return nil
}

struct JoinScreen: View {
    @EnvironmentObject private var control: TunnelControl
    @State private var name = "iphone"
    @State private var step = JoinStep.name
    @State private var scanning = false
    @State private var error: String?
    @State private var attempt = 0
    @State private var camera = AVCaptureDevice.authorizationStatus(for: .video)

    var body: some View {
        List {
            switch step {
            case .name:
                Section {
                    TextField("name", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .onChange(of: name) { _, now in
                            if now != now.lowercased() { name = now.lowercased() }
                        }
                } header: {
                    Text("This iPhone's name in the network")
                } footer: {
                    if let problem = nameProblem(name) {
                        Text(problem).foregroundStyle(.red)
                    } else {
                        Text("Lowercase letters, digits and dashes. The owner sees it before typing the code.")
                    }
                }
                Section {
                    Button("Scan the invitation", action: scan)
                        .disabled(nameProblem(name) != nil || !DataScannerViewController.isSupported)
                    #if targetEnvironment(simulator)
                    Button("Paste the invitation (simulator)") {
                        if let text = UIPasteboard.general.string { begin(text.trimmingCharacters(in: .whitespacesAndNewlines)) }
                    }
                    #endif
                } footer: {
                    if !DataScannerViewController.isSupported {
                        Text("This iPhone cannot scan codes.").foregroundStyle(.red)
                    } else if camera == .denied || camera == .restricted {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("writ may not use the camera. Allow it in Settings, then scan again.").foregroundStyle(.red)
                            Button("Open Settings") {
                                if let url = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(url) }
                            }
                        }
                    } else {
                        Text("On the Mac: writ invite. Each invitation works once.")
                    }
                }
            case .contacting:
                Section { ProgressView("Waiting for the owner's computer…") }
                Section { Button("Cancel", role: .cancel, action: cancel) }
            case .code(let device, let host, let choices):
                Section("1. Tell the owner this code") {
                    Text(device).font(.system(.largeTitle, design: .monospaced)).textSelection(.enabled)
                }
                Section {
                    ForEach(choices, id: \.self) { c in
                        Button { c == host ? confirm(host) : mismatch() } label: {
                            Text(c).font(.system(.title, design: .monospaced))
                        }
                    }
                    Button("None of these", role: .destructive, action: mismatch)
                } header: {
                    Text("2. Tap the code the owner's computer shows")
                } footer: {
                    Text("One try: a wrong choice ends this invitation. Nothing is signed before the right one.")
                }
            case .signing:
                Section { ProgressView("Signing; waiting for the network…") }
            case .done(let title, let body):
                Section(title) { Text(body) }
            }
            if let error { Text(error).foregroundStyle(.red) }
        }
        .navigationTitle("Join a network")
        .sheet(isPresented: $scanning) {
            Scanner { text in
                scanning = false
                begin(text)
            }
            .ignoresSafeArea()
        }
        .onDisappear {
            if step == .contacting || isCode { cancel() }
            UIApplication.shared.isIdleTimerDisabled = false
        }
    }

    private var isCode: Bool {
        if case .code = step { return true }
        return false
    }

    private func begin(_ ticket: String) {
        Core.joinCancel()
        attempt += 1
        let mine = attempt
        error = nil
        step = .contacting
        UIApplication.shared.isIdleTimerDisabled = true
        let label = name
        Task.detached {
            do {
                let dir = try Store.directory()
                let keys = try Store.newKeysForJoin()
                let codes = try Core.joinStart(dir: dir, ticket: ticket, keys: keys, name: label)
                await MainActor.run { if mine == attempt { step = .code(codes.device, codes.host, choices(codes.host)) } }
            } catch {
                await MainActor.run { if mine == attempt { fail(error) } }
            }
        }
    }

    private func choices(_ host: String) -> [String] {
        var all = [host]
        while all.count < 3 {
            let c = String(format: "%06d", Int.random(in: 0..<1_000_000))
            if !all.contains(c) { all.append(c) }
        }
        return all.shuffled()
    }

    private func mismatch() {
        guard case .code = step else { return }
        attempt += 1
        Core.joinCancel()
        UIApplication.shared.isIdleTimerDisabled = false
        error = nil
        step = .done("Not joined", "The codes did not match, so nothing was signed. Ask the owner for a new invitation.")
    }

    private func scan() {
        error = nil
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            camera = .authorized
            scanning = true
        case .notDetermined:
            Task {
                let granted = await AVCaptureDevice.requestAccess(for: .video)
                await MainActor.run {
                    camera = AVCaptureDevice.authorizationStatus(for: .video)
                    scanning = granted
                }
            }
        case let other:
            camera = other
        }
    }

    private func confirm(_ code: String) {
        guard case .code = step else { return }
        let mine = attempt
        step = .signing
        var task = UIBackgroundTaskIdentifier.invalid
        task = UIApplication.shared.beginBackgroundTask(withName: "join") {
            UIApplication.shared.endBackgroundTask(task)
            task = .invalid
        }
        Task.detached {
            do {
                let r = try Core.joinConfirm(code)
                await MainActor.run { if mine == attempt { finish(r) } }
            } catch {
                await MainActor.run { if mine == attempt { fail(error) } }
            }
            await MainActor.run {
                if task != .invalid { UIApplication.shared.endBackgroundTask(task) }
            }
        }
    }

    private func cancel() {
        attempt += 1
        Core.joinCancel()
        UIApplication.shared.isIdleTimerDisabled = false
        step = .name
    }

    private func fail(_ e: Error) {
        UIApplication.shared.isIdleTimerDisabled = false
        error = e.localizedDescription
        step = .done("Not joined", "Nothing was sent to the network. Ask the owner for a new invitation to try again.")
    }

    private func finish(_ r: JoinResult) {
        UIApplication.shared.isIdleTimerDisabled = false
        let by = r.notAfter.map { Date(timeIntervalSince1970: TimeInterval($0)).formatted(date: .omitted, time: .shortened) } ?? "soon"
        switch r.outcome {
        case "added":
            step = .done("Added", "This iPhone is in \(r.network ?? "the network") at block \(r.height ?? 0). Turn the VPN on.")
        case "cancelled":
            step = .done("Cancelled", "The owner's computer did not send the Enroll. Nothing is saved.")
        default:
            step = .done(r.outcome == "refused" ? "Refused for now" : "Outcome unknown",
                         "The network package is saved. Turn the VPN on: if this iPhone is not in the network by \(by), it was not added; then leave the network in Advanced and ask for a new invitation.")
        }
        Task { await control.load() }
    }
}

struct Scanner: UIViewControllerRepresentable {
    let found: (String) -> Void

    func makeUIViewController(context: Context) -> DataScannerViewController {
        let v = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], qualityLevel: .accurate,
                                          isHighFrameRateTrackingEnabled: false, isHighlightingEnabled: true)
        v.delegate = context.coordinator
        return v
    }

    func updateUIViewController(_ v: DataScannerViewController, context: Context) {
        if !v.isScanning && !context.coordinator.done { try? v.startScanning() }
    }

    func makeCoordinator() -> Coordinator { Coordinator(found) }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let found: (String) -> Void
        var done = false
        init(_ found: @escaping (String) -> Void) { self.found = found }

        func dataScanner(_ v: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            for item in items {
                guard !done, case .barcode(let b) = item, let text = b.payloadStringValue, text.hasPrefix("writ1:") else { continue }
                done = true
                v.stopScanning()
                found(text)
            }
        }
    }
}
