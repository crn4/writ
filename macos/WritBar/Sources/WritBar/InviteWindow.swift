import SwiftUI

struct InviteWindow: View {
    static let id = "invite"

    @StateObject private var session = InviteSession()
    @State private var options = InviteOptions()
    @State private var advanced = false
    @State private var secret = ""
    @State private var code = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            content
        }
        .padding(20)
        .frame(width: 440)
        .onDisappear {
            secret = ""
            session.cancel()
        }
    }

    @ViewBuilder private var content: some View {
        switch session.model.step {
        case .setup:
            setup
        case .starting:
            progress("Starting writ invite…")
        case .passphrase(let key):
            Text("Passphrase for \(key)").font(.headline)
            Text("Inviting as \(key)" + (session.model.era.isEmpty ? "" : " in era \(session.model.era)") + ". The passphrase opens the invitation and signs the new device into the network; it is asked again for every invitation.")
                .foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            SecureField("Passphrase", text: $secret)
                .onSubmit(sendSecret)
            HStack {
                Button("Cancel", role: .cancel) {
                    secret = ""
                    session.cancel()
                }
                Spacer()
                Button("Continue", action: sendSecret).keyboardShortcut(.defaultAction).disabled(secret.isEmpty)
            }
        case .checking:
            progress("Checking the network…")
        case .waiting:
            ticket
            HStack {
                ProgressView().controlSize(.small)
                Text("Waiting for the device…").foregroundStyle(.secondary)
                Spacer()
                Button("Cancel", role: .cancel) { session.cancel() }
            }
        case .code(let r):
            request(r)
            TextField("Code shown on the device", text: $code)
                .font(.system(.title2, design: .monospaced))
                .onSubmit { session.code(code) }
            Text("Leave it empty and press Cancel if the device is not the one you invited.")
                .font(.caption).foregroundStyle(.secondary)
            HStack {
                Button("Cancel", role: .cancel) { session.cancel() }
                Spacer()
                Button("Confirm") { session.code(code) }.keyboardShortcut(.defaultAction).disabled(InviteCode.digits(code) == nil)
            }
        case .confirm(let c, let r):
            Text(r.chooses ? "Choose this code on the \(r.device)" : "Type this code on the \(r.device)").font(.headline)
            Text(c.prefix(3) + " " + c.dropFirst(3)).font(.system(size: 40, weight: .semibold, design: .monospaced)).textSelection(.enabled)
            progress("Waiting for the \(r.device) to sign…")
        case .signing(let r):
            Text("The \(r.device) signed").font(.headline)
            progress("Signing and sending to the network…")
            Text("This cannot be cancelled any more; it takes a block.").font(.caption).foregroundStyle(.secondary)
        case .added(let name, let node, let block):
            Label("\(name) is in the network", systemImage: "checkmark.circle.fill").font(.headline).foregroundStyle(.green)
            Text("Node \(node), block \(String(block)).").foregroundStyle(.secondary)
            done
        case .failed(let why):
            Label("The invitation ended", systemImage: "exclamationmark.triangle.fill").font(.headline).foregroundStyle(.orange)
            Text(why).textSelection(.enabled).fixedSize(horizontal: false, vertical: true)
            done
        case .cancelled:
            Text("Cancelled. Nothing was sent to the network.").font(.headline)
            done
        }
    }

    private var setup: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Invite a device").font(.title2.weight(.semibold))
            Picker("The device is", selection: $options.server) {
                Text("A personal device of mine").tag(false)
                Text("A server in an area").tag(true)
            }
            .pickerStyle(.radioGroup)
            if options.server {
                TextField("Area, for example t1/web", text: $options.area)
            }
            DisclosureGroup("Advanced", isExpanded: $advanced) {
                VStack(alignment: .leading) {
                    TextField("Tags, for example t1/db,t1/backup", text: $options.tags)
                    TextField("IPv4 address (default: a new one)", text: $options.ipv4)
                }
                .padding(.top, 4)
            }
            if let tool = WritTool.locate() {
                HStack {
                    Text("Uses \(tool.path)").font(.caption).foregroundStyle(.secondary)
                    Spacer()
                    Button("Start") {
                        secret = ""
                        code = ""
                        session.start(tool: tool, arguments: options.arguments)
                    }
                    .keyboardShortcut(.defaultAction)
                    .disabled(!options.ready)
                }
            } else {
                Text("writ is not installed: none of \(WritTool.candidates().joined(separator: ", ")).")
                    .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
        }
    }

    private var ticket: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Scan with the writ app on the device").font(.headline)
            HStack {
                Spacer()
                if let image = QRImage.make(session.model.ticket, size: 260) {
                    Image(nsImage: image).interpolation(.none).resizable().frame(width: 260, height: 260)
                }
                Spacer()
            }
            TimelineView(.periodic(from: .now, by: 1)) { ctx in
                let left = session.model.expires - Int64(ctx.date.timeIntervalSince1970)
                Text(left > 0 ? "Valid for \(left / 60):\(String(format: "%02d", left % 60))" : "Expired")
                    .font(.system(.body, design: .monospaced)).foregroundStyle(left > 30 ? Color.secondary : Color.orange)
            }
            Text("A server: sudo writ-agent join, then paste the invitation.").font(.caption).foregroundStyle(.secondary)
            HStack {
                Text(session.model.ticket).font(.system(.caption2, design: .monospaced)).lineLimit(1).truncationMode(.middle).textSelection(.enabled)
                Button("Copy") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(session.model.ticket, forType: .string)
                }
            }
        }
    }

    private func request(_ r: InviteRequest) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("\(r.device) \u{201C}\(r.name)\u{201D} asks to join").font(.headline)
            Text((r.personal ? "A personal device of yours" : "A server") + " · IPv4 \(r.ipv4)" + (r.newIPv4 ? " (new)" : "") + " · node key \(r.node)")
                .foregroundStyle(.secondary)
            if r.personal && r.platform != "ios" {
                Text("It joins as a personal device. For a server, cancel and invite it as a server in an area.")
                    .font(.caption).foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
            }
            DisclosureGroup("What will be signed") {
                Text(r.op).font(.system(.caption, design: .monospaced)).textSelection(.enabled).frame(maxWidth: .infinity, alignment: .leading)
            }
        }
    }

    private var done: some View {
        HStack {
            Spacer()
            Button("Invite another") { session.reset() }.disabled(session.busy)
            Button("Close") { NSApp.keyWindow?.close() }.keyboardShortcut(.defaultAction)
        }
    }

    private func progress(_ text: String) -> some View {
        HStack {
            ProgressView().controlSize(.small)
            Text(text).foregroundStyle(.secondary)
            Spacer()
            if session.model.step.cancellable {
                Button("Cancel", role: .cancel) { session.cancel() }
            }
        }
    }

    private func sendSecret() {
        guard !secret.isEmpty else { return }
        session.passphrase(secret)
        secret = ""
    }
}
