import NetworkExtension
import SwiftUI
import UIKit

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
