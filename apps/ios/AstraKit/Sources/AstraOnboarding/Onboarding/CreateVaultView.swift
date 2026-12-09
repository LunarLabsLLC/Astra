import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI
import UniformTypeIdentifiers

package struct WelcomeView: View {
    @EnvironmentObject private var model: AppModel

    package init() {}

    package var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(alignment: .leading, spacing: 0) {
                Spacer(minLength: Space.s3)
                WelcomeConstellation()
                    .frame(maxWidth: .infinity)
                    .padding(.bottom, Space.s6)
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("Your identity.\nWithout boundaries.").textStyle(.display).foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    Text("Sign-in codes in one vault that stays on this iPhone. No account needed.")
                        .textStyle(.body)
                        .foregroundStyle(Palette.textSecondary)
                }
                Spacer(minLength: Space.s3)
            }
        } bottom: {
            Button("Create your vault") { model.beginCreating() }
                .astraButton(.primary)
                .accessibilityIdentifier("create-vault")
        }
    }
}

struct WelcomeConstellation: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var revealed = false

    private var settled: Bool { reduceMotion || revealed }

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
            .trim(from: 0, to: settled ? 1 : 0)
            .stroke(Palette.borderControl, lineWidth: 1)
            .opacity(settled ? 1 : 0)
            .animation(reduceMotion ? nil : .timingCurve(0.2, 0, 0, 1, duration: Motion.slow).delay(0.06), value: settled)
            ForEach([CGPoint(x: 20, y: 10), CGPoint(x: 78, y: 92), CGPoint(x: 14, y: 160), CGPoint(x: 262, y: 84), CGPoint(x: 226, y: 154)], id: \.x) { point in
                Circle()
                    .fill(Palette.borderControl)
                    .frame(width: 7, height: 7)
                    .scaleEffect(settled ? 1 : 0.6)
                    .opacity(settled ? 1 : 0)
                    .position(point)
                    .animation(reduceMotion ? nil : .timingCurve(0.2, 0, 0, 1, duration: Motion.base), value: settled)
            }
            Mark(size: 64)
                .scaleEffect(settled ? 1 : 0.92)
                .opacity(settled ? 1 : 0)
                .position(x: 172, y: 44)
                .animation(reduceMotion ? nil : .timingCurve(0.2, 0, 0, 1, duration: Motion.slow).delay(Motion.fast), value: settled)
        }
        .frame(width: 280, height: 170)
        .accessibilityHidden(true)
        .onAppear {
            guard !reduceMotion, !revealed else { return }
            revealed = true
        }
    }
}

package struct CreateVaultView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var step = 1
    @State private var method: UnlockMethod = .biometry
    @State private var password = ""
    @State private var again = ""
    @State private var busy = false
    @State private var failure: String?
    @State private var keptKey = true

    package init() {}

    package var body: some View {
        Group {
            switch step {
            case 1: unlockStep
            case 2: passwordStep
            case 3:
                RecoveryKeyStep(step: "Step 3 of 3") { saved in
                    keptKey = saved
                    step = 4
                }
            default: ReadyView(keptKey: keptKey)
            }
        }
        .animation(reduceMotion ? Motion.reduced : .default, value: step)
        .onChange(of: model.scrub) {
            password = ""
            again = ""
        }
    }

    private var unlockStep: some View {
        Scaffold {
            StepHeader(step: "Step 1 of 3", back: { model.cancelCreating() })
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Unlock with \(model.biometryName)").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text("Astra locks itself when you leave it. \(model.biometryName) opens it again, and your iPhone passcode is the fallback.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
            }
        } bottom: {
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
    }

    private var passwordStep: some View {
        let strength: PasswordStrength? = password.isEmpty ? nil : passwordStrength(password: Data(password.utf8))
        let mismatch = !again.isEmpty && again != password
        return Scaffold {
            StepHeader(step: "Step 2 of 3", back: busy || model.vaultCreated ? nil : { step = 1 }, skip: busy ? nil : { Task { await create(password: nil) } })
        } content: {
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
        } bottom: {
            Button("Set master password") { Task { await create(password: password) } }
                .astraButton(.primary, busy: busy)
                .disabled(strength == nil || strength == .weak || again != password)
        }
    }

    private func create(password: String?) async {
        busy = true
        failure = nil
        defer { busy = false }
        do {
            try await model.createVault(method: method)
        } catch {
            failure = "Astra couldn't create the vault."
            return
        }
        if let password {
            do {
                try await model.setFirstPassword(Data(password.utf8))
            } catch {
                failure = "Astra couldn't set the master password. Try again, or skip it."
                return
            }
        }
        self.password = ""
        again = ""
        if model.phase == .creating { step = 3 }
    }
}

package struct RecoveryKeyStep: View {
    let step: String?
    let done: (Bool) -> Void
    @EnvironmentObject private var model: AppModel
    @State private var saved = false
    @State private var confirmSkip = false
    @State private var exporting = false
    @State private var recoveryKey = ""
    @State private var currentPassword = ""
    @State private var busy = false
    @State private var error: String?
    private let replacementKey: String?
    private let confirmReplacement: ((Data?) async -> String?)?
    private let cancelReplacement: (() -> Void)?

    init(step: String?, done: @escaping (Bool) -> Void) {
        self.step = step
        self.done = done
        replacementKey = nil
        confirmReplacement = nil
        cancelReplacement = nil
    }

    package init(replacementKey: String, confirm: @escaping (Data?) async -> String?,
                 cancel: @escaping () -> Void, done: @escaping (Bool) -> Void) {
        step = nil
        self.done = done
        self.replacementKey = replacementKey
        confirmReplacement = confirm
        cancelReplacement = cancel
    }

    private var replacement: Bool { model.syncStatus?.registered == true }

    package var body: some View {
        Scaffold {
            StepHeader(step: step ?? "", skip: replacement || confirmReplacement != nil ? nil : { confirmSkip = true })
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Save your Recovery Key").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text(replacement ? "Save this key to recover your vault. It replaces your previous Recovery Key." : Messages.recoveryKeyStep).textStyle(.body).foregroundStyle(Palette.textSecondary)
                CaptureHidden {
                    RecoveryKeyBox(groups: RecoveryKeyText.groups(recoveryKey))
                }
                HStack(spacing: Space.s3) {
                    Button { model.copy(recoveryKey.replacingOccurrences(of: "-", with: " ")) } label: {
                        Label("Copy", systemImage: "doc.on.doc")
                    }
                    .astraButton(.secondary)
                    Button { exporting = true } label: { Label("Save as a file", systemImage: "doc") }
                        .astraButton(.secondary)
                }
                if !replacement {
                    InfoBox(title: "It doesn't replace a lost iPhone", text: "This vault lives only on this iPhone. The key has nothing else to open.")
                }
                Toggle(isOn: $saved) {
                    Text("I've saved it somewhere safe").textStyle(.body).foregroundStyle(Palette.textPrimary)
                }
                .toggleStyle(CheckboxStyle())
                .accessibilityIdentifier("saved-key")
                if confirmReplacement != nil && model.methods.password {
                    SecureInput(label: "Master password", text: $currentPassword)
                }
                if let error { InlineError(text: error) }
            }
        } bottom: {
            Button("Continue") { finish(saved: true) }
                .astraButton(.primary, busy: busy)
                .disabled(!saved || (confirmReplacement != nil && model.methods.password && currentPassword.isEmpty))
                .accessibilityIdentifier("continue")
            if let cancelReplacement {
                Button("Cancel", action: cancelReplacement)
                    .astraButton(.text)
                    .disabled(busy)
            }
        }
        .alert("Skip the Recovery Key?", isPresented: $confirmSkip) {
            Button("Skip anyway", role: .destructive) { finish(saved: false) }
            Button("Save the key", role: .cancel) {}
        } message: {
            Text(model.methods.password ? Messages.noSecretWayBack : "If this iPhone loses its key and you have no Recovery Key, Astra can't open this vault. Scala Studios can't either.")
        }
        .fileExporter(
            isPresented: $exporting,
            document: RecoveryKeyFile(text: Messages.recoveryFile(recoveryKey, date: Date().formatted(date: .long, time: .omitted), hasPassword: model.methods.password, synced: replacement)),
            contentType: .plainText,
            defaultFilename: "Astra Recovery Key"
        ) { _ in }
        .onAppear { recoveryKey = replacementKey ?? model.pendingRecoveryKey() ?? "" }
        .onChange(of: model.scrub) { currentPassword = "" }
        .interactiveDismissDisabled(busy)
    }

    private func finish(saved: Bool) {
        if let confirmReplacement {
            guard !busy else { return }
            busy = true
            Task {
                let password = currentPassword.isEmpty ? nil : Data(currentPassword.utf8)
                currentPassword = ""
                error = await confirmReplacement(password)
                busy = false
                if error == nil {
                    recoveryKey = ""
                    done(saved)
                }
            }
            return
        }
        guard model.finishRecoveryKey(saved: saved) else { return }
        recoveryKey = ""
        done(saved)
    }
}

package struct RecoveryKeyResumeView: View {
    @EnvironmentObject private var model: AppModel

    package init() {}

    package var body: some View {
        RecoveryKeyStep(step: nil) { _ in model.enterVault() }
    }
}

struct RecoveryKeyBox: View {
    let groups: [String]
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: Space.s2), count: typeSize.isAccessibilitySize ? 2 : 4), alignment: .leading, spacing: Space.s2) {
            ForEach(Array(groups.enumerated()), id: \.offset) { _, group in
                Text(group).textStyle(.codeKey).foregroundStyle(Palette.textPrimary).fixedSize()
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
    let text: String

    init(text: String) {
        self.text = text
    }

    init(configuration: ReadConfiguration) throws {
        text = ""
    }

    func fileWrapper(configuration: WriteConfiguration) throws -> FileWrapper {
        FileWrapper(regularFileWithContents: Data(text.utf8))
    }
}

struct ReadyView: View {
    let keptKey: Bool
    @EnvironmentObject private var model: AppModel

    var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(spacing: Space.s4) {
                Spacer(minLength: Space.s8)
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
                    ListRow(systemImage: "key", title: "Recovery Key", detail: keptKey ? "Saved today" : "Skipped", chevron: false)
                }
                .accessibilityIdentifier("ready-facts")
                if model.enclaveFailed {
                    InfoBox(title: "The Secure Enclave couldn't make a key", text: "The Keychain protects this iPhone's key instead.")
                }
                Spacer(minLength: Space.s8)
            }
        } bottom: {
            Button { model.enterVault() } label: { Text("Add your first account") }
                .astraButton(.primary)
                .accessibilityIdentifier("first-account")
        }
    }
}
