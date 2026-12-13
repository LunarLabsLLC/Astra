import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI
import UniformTypeIdentifiers

package struct WelcomeView: View {
    @EnvironmentObject private var model: AppModel

    package init() {}

    package var body: some View {
        Scaffold(folds: true) {
            EmptyView()
        } content: {
            VStack(spacing: Space.s2) {
                Spacer(minLength: Space.s12)
                StarSlot(size: 116).padding(.bottom, Space.s1)
                Text("Astra").textStyle(.brand).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text("Your identity. Without boundaries.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
                Spacer(minLength: Space.s8)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
            .padding(.top, Space.s12)
        } bottom: {
            Button("Create your vault") { model.beginCreating() }
                .astraButton(.primary)
                .forwardAction()
                .accessibilityIdentifier("create-vault")
            Text("Sign-in codes in one vault that stays on this iPhone. No account needed.")
                .textStyle(.bodySmall)
                .foregroundStyle(Palette.textSecondary)
                .multilineTextAlignment(.center)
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
    @FocusState private var confirming: Bool

    package init() {}

    package var body: some View {
        Group {
            switch step {
            case 1: unlockStep
            case 2: passwordStep
            case 3:
                RecoveryKeyStep(step: 3) { saved in
                    keptKey = saved
                    step = 4
                }
            default: ReadyView(keptKey: keptKey)
            }
        }
        .animation(reduceMotion ? Motion.reduced : .easeOut(duration: 0.24), value: step)
        .onChange(of: model.scrub) {
            password = ""
            again = ""
        }
    }

    private var unlockStep: some View {
        Scaffold {
            StepHeader(step: 1, back: { model.cancelCreating() })
        } content: {
            VStack(spacing: Space.s4) {
                Spacer(minLength: Space.s4)
                StarSlot(size: 56)
                Text("Unlock with \(model.biometryName)").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .multilineTextAlignment(.center).frame(maxWidth: .infinity)
                    .accessibilityAddTraits(.isHeader)
                Text("Astra locks itself when you leave it. \(model.biometryName) opens it again, and your iPhone passcode is the fallback.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
                Spacer(minLength: Space.s4)
            }
            .multilineTextAlignment(.center)
            .frame(maxWidth: .infinity)
        } bottom: {
            Button {
                method = .biometry
                step = 2
            } label: { Label("Use \(model.biometryName)", systemImage: "faceid") }
                .astraButton(.primary).forwardAction()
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
        let valid = strength != nil && strength != .weak && again == password
        return Scaffold {
            StepHeader(step: 2, back: busy || model.vaultCreated ? nil : { step = 1 }, skip: busy ? nil : { Task { await create(password: nil) } })
            StarSlot(size: 48, lift: CGFloat(4 - (strength.map(PasswordText.bars) ?? 0)) * 3)
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Add a master password?").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .multilineTextAlignment(.center).frame(maxWidth: .infinity)
                    .accessibilityAddTraits(.isHeader)
                Text("It's optional. It opens Astra if this iPhone loses its key.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
                SecureInput(label: "Master password", text: $password, invalid: strength == .weak, newPassword: true)
                    .accessibilityIdentifier("master-password")
                    .submitLabel(.next)
                    .onSubmit { confirming = true }
                StrengthMeter(strength: strength)
                if strength == .weak { InlineError(text: PasswordText.tooWeak) }
                SecureInput(label: "Type it again", text: $again, invalid: mismatch, newPassword: true, focus: $confirming)
                    .submitLabel(.done)
                    .onSubmit { if valid { Task { await create(password: password) } } }
                if mismatch { InlineError(text: PasswordText.mismatch) }
                InfoBox(title: "Nobody can reset it", text: "Not Astra, not Scala Studios. It doesn't bring back a lost vault either.")
                if let failure { InlineError(text: failure) }
            }
        } bottom: {
            Button("Set master password") { Task { await create(password: password) } }
                .astraButton(.primary, busy: busy).forwardAction()
                .disabled(!valid)
        }
    }

    private func create(password: String?) async {
        guard !busy else { return }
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
    let step: Int?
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

    init(step: Int?, done: @escaping (Bool) -> Void) {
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
            StepHeader(step: step, skip: replacement || confirmReplacement != nil ? nil : { confirmSkip = true })
            if step != nil { StarSlot(size: 48) }
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Save your Recovery Key").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .multilineTextAlignment(.center).frame(maxWidth: .infinity)
                    .accessibilityAddTraits(.isHeader)
                Text(replacement ? "Save this key to recover your vault. It replaces your previous Recovery Key." : Messages.recoveryKeyStep).textStyle(.body).foregroundStyle(Palette.textSecondary)
                VStack(spacing: 0) {
                    CaptureHidden {
                        RecoveryKeyBox(groups: RecoveryKeyText.groups(recoveryKey))
                    }
                    Rectangle().stroke(Palette.borderStrong, style: StrokeStyle(lineWidth: 1, dash: [4, 4]))
                        .frame(height: 1)
                    HStack(spacing: Space.s2) {
                        Button { model.copy(recoveryKey.replacingOccurrences(of: "-", with: " ")) } label: {
                            Label("Copy", systemImage: "doc.on.doc")
                        }
                        .astraButton(.text, compact: true)
                        Spacer()
                        Button { exporting = true } label: { Label("Save as a file", systemImage: "doc") }
                            .astraButton(.text, compact: true)
                    }
                    .padding(.horizontal, Space.s2)
                }
                .background(Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
                .overlay(RoundedRectangle(cornerRadius: Radius.md).strokeBorder(Palette.borderStrong, lineWidth: 1))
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
                .astraButton(.primary, busy: busy).forwardAction()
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
                StarSlot(size: 64)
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
                .astraButton(.primary).forwardAction()
                .accessibilityIdentifier("first-account")
        }
    }
}
