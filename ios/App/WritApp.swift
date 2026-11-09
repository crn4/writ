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
    var body: some View {
        List {
            Section {
                NavigationLink(value: Route.keys) { Label("Keys", systemImage: "key") }
                NavigationLink(value: Route.package) { Label("Network package", systemImage: "shippingbox") }
                NavigationLink(value: Route.sign) { Label("Sign a draft", systemImage: "signature") }
            } footer: {
                Text("Setting up by hand: create keys, enrol them on the Mac, paste the network package, then turn the VPN on.")
            }
        }
        .navigationTitle("Advanced")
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

struct KeysScreen: View {
    @State private var keys: PublicKeys?
    @State private var error: String?
    @State private var confirming = false

    var body: some View {
        Group {
            List {
                if let keys {
                    Section("This phone") {
                        Field(title: "node", value: keys.node)
                        Button("Copy node key") { UIPasteboard.general.string = keys.node }
                        Field(title: "wireguard", value: keys.wireguard)
                        Button("Copy WireGuard key") { UIPasteboard.general.string = keys.wireguard }
                    }
                    Section {
                        Button("New keys", role: .destructive) { confirming = true }
                    } footer: {
                        Text("To enrol this phone again: the old keys are deleted for good, the chosen networks are cleared and the phone is out of the network until the new keys are enrolled. Turn the tunnel off first.")
                    }
                } else if error == nil {
                    Button("Create keys", action: create)
                }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Keys")
            .onAppear(perform: load)
            .confirmationDialog("Delete this phone's keys and make new ones?", isPresented: $confirming, titleVisibility: .visible) {
                Button("Delete and make new keys", role: .destructive) { Task { await renew() } }
            }
        }
    }

    private func load() {
        do {
            keys = try Store.loadKeys().map(Core.publicKeys)
            error = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func create() {
        do {
            if try Store.loadKeys() == nil {
                try Store.saveKeys(Core.generateKeys())
            }
            load()
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func renew() async {
        do {
            let busy = try await NETunnelProviderManager.loadAllFromPreferences().contains { m in
                let s = m.connection.status
                return !(s == .disconnected || (s == .invalid && !m.isEnabled))
            }
            if busy { throw CoreError("turn the tunnel off first") }
            try Store.removeGateways()
            try Store.replaceKeys(Core.generateKeys())
            load()
        } catch {
            self.error = error.localizedDescription
        }
    }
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
                    Section {
                        Button("Remove network package", role: .destructive) { Task { await remove() } }
                    } footer: {
                        Text("For a join that was not added in time: removes only this phone's copy of the package; the keys stay, and an Enroll already in the network stays until the owner retires it. Turn the tunnel off first.")
                    }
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

    private func remove() async {
        do {
            let busy = try await NETunnelProviderManager.loadAllFromPreferences().contains { m in
                let s = m.connection.status
                return !(s == .disconnected || (s == .invalid && !m.isEnabled))
            }
            if busy { throw CoreError("turn the tunnel off first") }
            try Store.removePackage()
            saved = nil
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func save(_ raw: Data) {
        do {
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

struct SignScreen: View {
    @State private var draft: Data?
    @State private var description: String?
    @State private var signed = false
    @State private var error: String?

    var body: some View {
        Group {
            List {
                Button("Paste draft (base64)", action: paste)
                if let description {
                    Section("What will be signed") {
                        Text(description).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                        Button("Sign and copy", action: sign)
                    }
                }
                if signed { Text("Signed draft copied: paste it into the draft file on the Mac.") }
                if let error { Text(error).foregroundStyle(.red) }
            }
            .navigationTitle("Sign draft")
        }
    }

    private func paste() {
        error = nil
        signed = false
        description = nil
        draft = pasteboardText()
        guard let draft else {
            error = "the clipboard is empty"
            return
        }
        do {
            guard let package = try Store.loadPackage() else { throw CoreError("save a network package first") }
            description = try Core.describe(package, draft: draft)
        } catch {
            self.error = error.localizedDescription
        }
    }

    private func sign() {
        do {
            guard let draft, let package = try Store.loadPackage() else { return }
            UIPasteboard.general.string = try Store.withKeys { try Core.sign(package, keys: $0, draft: draft) }
            signed = true
            description = nil
            self.draft = nil
        } catch {
            self.error = error.localizedDescription
        }
    }
}

enum JoinStep: Equatable {
    case name
    case contacting
    case code(String)
    case signing
    case done(String, String)
}

func deviceLabel(_ text: String) -> String {
    let allowed = Set("abcdefghijklmnopqrstuvwxyz0123456789-")
    let label = String(text.lowercased().map { allowed.contains($0) ? $0 : "-" }.prefix(32))
    return label.trimmingCharacters(in: CharacterSet(charactersIn: "-"))
}

struct JoinScreen: View {
    @EnvironmentObject private var control: TunnelControl
    @State private var name = "iphone"
    @State private var step = JoinStep.name
    @State private var scanning = false
    @State private var owner = ""
    @State private var error: String?
    @State private var attempt = 0

    var body: some View {
        List {
            switch step {
            case .name:
                Section {
                    TextField("name", text: $name)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                } header: {
                    Text("This iPhone's name in the network")
                } footer: {
                    Text("Lowercase letters, digits and dashes. The owner sees it before typing the code.")
                }
                Section {
                    Button("Scan the invitation") { scanning = true }
                        .disabled(name.isEmpty || deviceLabel(name) != name || !DataScannerViewController.isSupported)
                    #if targetEnvironment(simulator)
                    Button("Paste the invitation (simulator)") {
                        if let text = UIPasteboard.general.string { begin(text.trimmingCharacters(in: .whitespacesAndNewlines)) }
                    }
                    #endif
                } footer: {
                    Text("On the Mac: writ invite. Each invitation works once.")
                }
            case .contacting:
                Section { ProgressView("Waiting for the owner's computer…") }
                Section { Button("Cancel", role: .cancel, action: cancel) }
            case .code(let code):
                Section("Tell the owner this code") {
                    Text(code).font(.system(.largeTitle, design: .monospaced)).textSelection(.enabled)
                }
                Section {
                    TextField("code", text: $owner).keyboardType(.numberPad)
                    Button("Confirm") { confirm(owner) }.disabled(owner.count != 6)
                } header: {
                    Text("The code the owner's computer shows")
                } footer: {
                    Text("One try: a wrong code ends this invitation.")
                }
                Section { Button("Cancel", role: .cancel, action: cancel) }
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
        owner = ""
        step = .contacting
        UIApplication.shared.isIdleTimerDisabled = true
        let label = name
        Task.detached {
            do {
                let dir = try Store.directory()
                let keys = try Store.keysForJoin()
                let code = try Core.joinStart(dir: dir, ticket: ticket, keys: keys, name: label)
                await MainActor.run { if mine == attempt { step = .code(code) } }
            } catch {
                await MainActor.run { if mine == attempt { fail(error) } }
            }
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
                         "The network package is saved. Turn the VPN on: if this iPhone is not in the network by \(by), it was not added; then remove the package in Advanced and ask for a new invitation.")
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
        try? v.startScanning()
        return v
    }

    func updateUIViewController(_ v: DataScannerViewController, context: Context) {}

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
