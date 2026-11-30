import SwiftUI
import UniformTypeIdentifiers

struct WelcomeView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Screen {
            VStack(alignment: .leading, spacing: Space.s4) {
                Spacer()
                WelcomeConstellation().frame(maxWidth: .infinity)
                Spacer()
                Text("Your identity.\nWithout boundaries.").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text("Sign-in codes in one vault that stays on this iPhone. No account needed.")
                    .textStyle(.body)
                    .foregroundStyle(Palette.textSecondary)
                Spacer()
                Button("Create your vault") { model.beginCreating() }
                    .astraButton(.primary)
                    .accessibilityIdentifier("create-vault")
            }
            .padding(Space.s4)
        }
    }
}

struct WelcomeConstellation: View {
    var body: some View {
        ZStack {
            Path { path in
                path.move(to: CGPoint(x: 20, y: 10))
                path.addLine(to: CGPoint(x: 78, y: 92))
                path.addLine(to: CGPoint(x: 150, y: 46))
                path.move(to: CGPoint(x: 78, y: 92))
                path.addLine(to: CGPoint(x: 14, y: 160))
                path.move(to: CGPoint(x: 194, y: 52))
                path.addLine(to: CGPoint(x: 262, y: 84))
                path.addLine(to: CGPoint(x: 226, y: 154))
            }
            .stroke(Palette.borderControl, lineWidth: 1)
            ForEach([CGPoint(x: 20, y: 10), CGPoint(x: 78, y: 92), CGPoint(x: 14, y: 160), CGPoint(x: 262, y: 84), CGPoint(x: 226, y: 154)], id: \.x) { point in
                Circle().fill(Palette.borderControl).frame(width: 7, height: 7).position(point)
            }
            Mark(size: 64).position(x: 172, y: 44)
        }
        .frame(width: 280, height: 170)
        .accessibilityHidden(true)
    }
}

struct CreateVaultView: View {
    @EnvironmentObject private var model: AppModel
    @State private var step = 1
    @State private var method: UnlockMethod = .biometry
    @State private var password = ""
    @State private var again = ""
    @State private var recoveryKey: String?
    @State private var saved = false
    @State private var busy = false
    @State private var failure: String?
    @State private var confirmSkip = false
    @State private var exporting = false
    @State private var keptKey = true

    var body: some View {
        Screen {
            switch step {
            case 1: unlockStep
            case 2: passwordStep
            case 3: recoveryStep
            default: ReadyView(keptKey: keptKey)
            }
        }
        .animation(.default, value: step)
    }

    private var unlockStep: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            StepHeader(step: "Step 1 of 3", back: { model.cancelCreating() })
            Text("Unlock with \(model.biometryName)").textStyle(.display).foregroundStyle(Palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text("Astra locks itself when you leave it. \(model.biometryName) opens it again, and your iPhone passcode is the fallback.")
                .textStyle(.body).foregroundStyle(Palette.textSecondary)
            Spacer()
            Button {
                method = .biometry
                step = 2
            } label: { Label("Use \(model.biometryName)", systemImage: "faceid") }
                .astraButton(.primary)
                .accessibilityIdentifier("use-biometry")
            Button("Use my passcode only") {
                method = .passcode
                step = 2
            }
            .astraButton(.secondary)
        }
        .padding(Space.s4)
    }

    private var passwordStep: some View {
        let strength: PasswordStrength? = password.isEmpty ? nil : passwordStrength(password: Data(password.utf8))
        let mismatch = !again.isEmpty && again != password
        return VStack(alignment: .leading, spacing: 0) {
            StepHeader(step: "Step 2 of 3", back: busy ? nil : { step = 1 }, skip: busy ? nil : { Task { await create(password: nil) } })
                .padding(.horizontal, Space.s4)
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("Add a master password?").textStyle(.display).foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    Text("It's optional. It opens Astra if this iPhone loses its key.")
                        .textStyle(.body).foregroundStyle(Palette.textSecondary)
                    SecureInput(label: "Master password", text: $password, invalid: strength == .weak, newPassword: true)
                        .accessibilityIdentifier("master-password")
                    StrengthMeter(strength: strength)
                    if strength == .weak { InlineError(text: PasswordText.tooWeak) }
                    SecureInput(label: "Type it again", text: $again, invalid: mismatch, newPassword: true)
                    if mismatch { InlineError(text: PasswordText.mismatch) }
                    InfoBox(title: "Nobody can reset it", text: "Not Astra, not Scala Studios. It doesn't bring back a lost vault either.")
                    if let failure { InlineError(text: failure) }
                }
                .padding(Space.s4)
            }
            Button("Set master password") { Task { await create(password: password) } }
                .astraButton(.primary, busy: busy)
                .disabled(strength == nil || strength == .weak || again != password)
                .padding(Space.s4)
        }
    }

    private var recoveryStep: some View {
        VStack(alignment: .leading, spacing: 0) {
            StepHeader(step: "Step 3 of 3", skip: { confirmSkip = true }).padding(.horizontal, Space.s4)
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("Save your Recovery Key").textStyle(.display).foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    Text("It opens this vault if this iPhone loses its key. Astra never stores it, so it is shown only once.")
                        .textStyle(.body).foregroundStyle(Palette.textSecondary)
                    RecoveryKeyBox(groups: RecoveryKeyText.groups(recoveryKey ?? ""))
                    HStack(spacing: Space.s3) {
                        Button { model.copy(recoveryKey?.replacingOccurrences(of: "-", with: " ") ?? "") } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                        }
                        .astraButton(.secondary)
                        Button { exporting = true } label: { Label("Save as a file", systemImage: "doc") }
                            .astraButton(.secondary)
                    }
                    InfoBox(title: "It doesn't replace a lost iPhone", text: "This vault lives only on this iPhone. The key has nothing else to open.")
                    Toggle(isOn: $saved) {
                        Text("I've saved it somewhere safe").textStyle(.body).foregroundStyle(Palette.textPrimary)
                    }
                    .toggleStyle(CheckboxStyle())
                    .accessibilityIdentifier("saved-key")
                }
                .padding(Space.s4)
            }
            Button("Continue") {
                recoveryKey = nil
                step = 4
            }
            .astraButton(.primary)
            .disabled(!saved)
            .padding(Space.s4)
            .accessibilityIdentifier("continue")
        }
        .alert("Skip the Recovery Key?", isPresented: $confirmSkip) {
            Button("Skip anyway", role: .destructive) {
                recoveryKey = nil
                keptKey = false
                step = 4
            }
            Button("Save the key", role: .cancel) {}
        } message: {
            Text(model.methods.password ? Messages.noSecretWayBack : "If this iPhone loses its key and you have no Recovery Key, Astra can't open this vault. Scala Studios can't either.")
        }
        .fileExporter(isPresented: $exporting, document: RecoveryKeyFile(key: recoveryKey ?? ""), contentType: .plainText, defaultFilename: "Astra Recovery Key") { _ in }
    }

    private func create(password: String?) async {
        busy = true
        failure = nil
        defer { busy = false }
        do {
            recoveryKey = try await model.createVault(method: method, password: password.map { Data($0.utf8) })
            self.password = ""
            again = ""
            step = 3
        } catch {
            failure = "Astra couldn't create the vault."
        }
    }
}

struct RecoveryKeyBox: View {
    let groups: [String]

    var body: some View {
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: Space.s2), count: 4), alignment: .leading, spacing: Space.s2) {
            ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                Text(group).textStyle(.codeKey).foregroundStyle(Palette.textPrimary)
            }
        }
        .padding(Space.s4)
        .background(Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
        .overlay(RoundedRectangle(cornerRadius: Radius.md).strokeBorder(Palette.borderStrong, lineWidth: 1))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Recovery Key")
        .accessibilityValue(groups.map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", "))
        .accessibilityIdentifier("recovery-key")
    }
}

struct RecoveryKeyFile: FileDocument {
    static var readableContentTypes: [UTType] { [.plainText] }
    let key: String

    init(key: String) {
        self.key = key
    }

    init(configuration: ReadConfiguration) throws {
        key = ""
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        let date = Date().formatted(date: .long, time: .omitted)
        let text = "Astra Recovery Key\n\n\(key.replacingOccurrences(of: "-", with: " "))\n\nMade on \(date).\nIt opens your Astra vault if your iPhone loses its key. Keep it private.\n"
        return FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

struct CheckboxStyle: ToggleStyle {
    func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            HStack(spacing: Space.s3) {
                Image(systemName: configuration.isOn ? "checkmark.square.fill" : "square")
                    .font(.title3)
                    .foregroundStyle(configuration.isOn ? Palette.accent : Palette.borderControl)
                configuration.label
                Spacer(minLength: 0)
            }
            .frame(minHeight: Size.touch)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(configuration.isOn ? .isSelected : [])
    }
}

struct ReadyView: View {
    let keptKey: Bool
    @EnvironmentObject private var model: AppModel

    var body: some View {
        VStack(spacing: Space.s4) {
            Spacer()
            Mark(size: 48)
            Text("Your vault is ready").textStyle(.title2).foregroundStyle(Palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text("It lives only on this iPhone. No account was created.")
                .textStyle(.body).foregroundStyle(Palette.textSecondary).multilineTextAlignment(.center)
            Card {
                ListRow(systemImage: "shield", title: "Protection on this iPhone", detail: model.protectionLabel, chevron: false)
                RowDivider()
                ListRow(systemImage: "faceid", title: "Unlock", detail: model.unlockSummary, chevron: false)
                RowDivider()
                ListRow(systemImage: "key", title: "Recovery Key", detail: keptKey ? "Saved today" : "Not saved", chevron: false)
            }
            .accessibilityIdentifier("ready-facts")
            Spacer()
            Button { model.finishCreating() } label: { Text("Add your first account") }
                .astraButton(.primary)
                .accessibilityIdentifier("first-account")
        }
        .padding(Space.s4)
    }
}
