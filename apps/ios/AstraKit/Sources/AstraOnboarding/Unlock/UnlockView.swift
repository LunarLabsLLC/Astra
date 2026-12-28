import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI

package struct UnlockView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @State private var password = ""
    @State private var error: String?
    @State private var busy = false
    @State private var recovery = false
    @State private var prompted = false

    package init() {}

    package var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(spacing: Space.s4) {
                Spacer(minLength: Space.s8)
                StarSlot(size: 88)
                Text("Vault locked").textStyle(.display).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                Text(model.methods.password ? "Enter your master password to see your codes." : "Unlock with \(model.biometryName) to see your codes.")
                    .textStyle(.body)
                    .foregroundStyle(Palette.textSecondary)
                    .multilineTextAlignment(.center)
                Spacer(minLength: Space.s8)
                if model.methods.password {
                    VStack(alignment: .leading, spacing: Space.s2) {
                        SecureInput(label: "Master password", text: $password, invalid: error == Messages.wrongPassword)
                            .accessibilityIdentifier("unlock-password")
                            .submitLabel(.go)
                            .onSubmit { Task { await unlockWithPassword() } }
                        if let error { InlineError(text: error) }
                    }
                } else if let error {
                    InlineError(text: error)
                }
            }
        } bottom: {
            if model.methods.password {
                Button("Unlock") { Task { await unlockWithPassword() } }
                    .astraButton(.primary, busy: busy).forwardAction()
                    .disabled(password.isEmpty)
                Button { Task { await unlockWithDevice() } } label: { Label("Use \(model.biometryName)", systemImage: "faceid") }
                    .astraButton(.secondary)
                Button("Forgot your master password?") { recovery = true }.astraButton(.text)
            } else {
                Button { Task { await unlockWithDevice() } } label: {
                    Label(model.unlockMethod == .biometry ? "Unlock with \(model.biometryName)" : "Unlock", systemImage: model.unlockMethod == .biometry ? "faceid" : "lock.open")
                }
                .astraButton(.primary, busy: busy).forwardAction()
                .accessibilityIdentifier("unlock-device")
                if model.unlockMethod == .biometry {
                    Button("Use iPhone passcode") { Task { await unlockWithDevice(method: .passcode) } }.astraButton(.text)
                }
                Button("Use your Recovery Key") { recovery = true }.astraButton(.text)
            }
        }
        .sheet(isPresented: $recovery) {
            if model.methods.password { ForgotPasswordSheet() } else { RecoveryKeySheet(intro: nil) }
        }
        .onChange(of: model.scrub) {
            password = ""
            recovery = false
        }
        .task(id: scenePhase) {
            guard scenePhase == .active, !prompted, model.keys.record != nil else { return }
            prompted = true
            await unlockWithDevice()
        }
    }

    private func unlockWithDevice(method: UnlockMethod? = nil) async {
        busy = true
        error = await model.unlockWithDevice(method: method)
        busy = false
    }

    private func unlockWithPassword() async {
        guard !password.isEmpty else { return }
        busy = true
        error = await model.unlock(password: Data(password.utf8))
        busy = false
        if error == nil { password = "" }
    }
}

package struct UnlockFailedView: View {
    @EnvironmentObject private var model: AppModel
    @State private var route: KeyMissingView.Route?

    package init() {}

    package var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Astra couldn't unlock the vault").textStyle(.title1).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                    .padding(.top, Space.s12)
                Text("It is still locked.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
                SectionLabel(text: "Open this vault")
                Card {
                    if model.methods.password {
                        Button { route = .password } label: { ListRow(systemImage: "lock", title: "Your master password") }
                        RowDivider()
                    }
                    Button { route = .recoveryKey } label: { ListRow(systemImage: "key", title: "Your Recovery Key") }
                }
                .buttonStyle(.plain)
            }
        } bottom: {
            Button("Try again") { model.retryUnlock() }
                .astraButton(.primary)
                .accessibilityIdentifier("try-again")
        }
        .sheet(item: $route) { route in
            switch route {
            case .password: PasswordSheet()
            case .recoveryKey: RecoveryKeySheet(intro: nil)
            }
        }
        .onChange(of: model.scrub) { route = nil }
    }
}

package struct KeyMissingView: View {
    @EnvironmentObject private var model: AppModel
    @State private var route: Route?

    package init() {}

    enum Route: String, Identifiable {
        case password, recoveryKey
        var id: String { rawValue }
    }

    package var body: some View {
        Screen {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("The key to this vault is missing").textStyle(.title1).foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                        .padding(.top, Space.s12)
                    Text("This iPhone no longer has the key that opens your vault. Your accounts are still here, locked.")
                        .textStyle(.body).foregroundStyle(Palette.textSecondary)
                    SectionLabel(text: "Open this vault")
                    Card {
                        if model.methods.password {
                            Button { route = .password } label: { ListRow(systemImage: "lock", title: "Your master password") }
                            RowDivider()
                        }
                        Button { route = .recoveryKey } label: { ListRow(systemImage: "key", title: "Your Recovery Key") }
                    }
                    .buttonStyle(.plain)
                    Text(model.methods.password ? Messages.noSecretWayBack : Messages.noRecoveryKeyWayBack)
                        .textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                }
                .padding(Space.s4)
            }
        }
        .sheet(item: $route) { route in
            switch route {
            case .password: PasswordSheet()
            case .recoveryKey: RecoveryKeySheet(intro: nil)
            }
        }
        .onChange(of: model.scrub) { route = nil }
    }
}

package struct UnsupportedVaultView: View {
    @EnvironmentObject private var model: AppModel
    @State private var confirmingErase = false

    package init() {}

    package var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("This vault uses an unsupported format").textStyle(.title1).foregroundStyle(Palette.textPrimary)
                    .accessibilityAddTraits(.isHeader)
                    .padding(.top, Space.s12)
                Text("This vault was created with a different version of Astra and can't be opened by this build. Your vault file hasn't been changed.")
                    .textStyle(.body).foregroundStyle(Palette.textSecondary)
                Text("If this vault holds accounts you need, install the version of Astra that created it first. If it only has test accounts, you can erase it and start fresh.")
                    .textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
            }
        } bottom: {
            Button("Erase vault and start over") { confirmingErase = true }
                .astraButton(.danger)
                .accessibilityIdentifier("erase-unsupported-vault")
        }
        .alert("Erase this vault?", isPresented: $confirmingErase) {
            Button("Cancel", role: .cancel) {}
            Button("Erase vault", role: .destructive) {
                _ = model.resetUnsupportedVault()
            }
        } message: {
            Text("This permanently deletes the vault and device key on this iPhone so you can create a new vault. This can't be undone.")
        }
    }
}

package struct PasswordSheet: View {
    var intro: (String, String)?
    var button = "Unlock"
    var alternative: (String, () -> Void)?
    var confirm = false
    var submit: ((Data) async -> String?)?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var again = ""
    @State private var error: String?
    @State private var busy = false

    package init(intro: (String, String)? = nil, button: String = "Unlock", error: String? = nil,
                 alternative: (String, () -> Void)? = nil, confirm: Bool = false, submit: ((Data) async -> String?)? = nil) {
        self.intro = intro
        self.button = button
        self.confirm = confirm
        self.alternative = alternative
        self.submit = submit
        _error = State(initialValue: error)
    }

    package var body: some View {
        let mismatch = confirm && !again.isEmpty && again != password
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    if let intro {
                        Text(intro.0).textStyle(.title2).foregroundStyle(Palette.textPrimary).accessibilityAddTraits(.isHeader)
                        Text(intro.1).textStyle(.body).foregroundStyle(Palette.textSecondary)
                    }
                    SecureInput(label: "Master password", text: $password, invalid: error != nil)
                    if let error { InlineError(text: error) }
                    if confirm {
                        SecureInput(label: "Type it again", text: $again, invalid: mismatch)
                        if mismatch { InlineError(text: PasswordText.mismatch) }
                    }
                }
                .padding(Space.s4)
            }
            .safeAreaInset(edge: .bottom) {
                VStack(spacing: Space.s4) {
                    if let alternative {
                        Button(alternative.0) {
                            password = ""
                            alternative.1()
                        }
                        .astraButton(.text)
                        .disabled(busy)
                    }
                    Button(button) {
                        guard !busy else { return }
                        busy = true
                        Task {
                            let typed = Data(password.utf8)
                            if let submit {
                                error = await submit(typed)
                                password = ""
                                again = ""
                                if error == nil { dismiss() }
                            } else {
                                error = await model.unlock(password: typed)
                            }
                            busy = false
                        }
                    }
                    .astraButton(.primary, busy: busy)
                    .disabled(busy || password.isEmpty || (confirm && again != password))
                }
                .padding(Space.s4)
                .background(Palette.canvas)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle(intro == nil ? "Master password" : "")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { CloseButton(disabled: busy) }
        }
        .interactiveDismissDisabled(busy)
        .onDisappear {
            password = ""
            again = ""
        }
        .onChange(of: model.scrub) {
            password = ""
            again = ""
        }
    }
}

struct ForgotPasswordSheet: View {
    var body: some View {
        RecoveryKeySheet(intro: (
            "Astra can't reset your master password",
            "Nobody can, Scala Studios included.\n\nYour Recovery Key opens the vault on this iPhone. Then you set a new master password."
        ))
    }
}

package struct RecoveryKeySheet: View {
    let intro: (String, String)?
    var button = "Use your Recovery Key"
    var dismissOnSuccess: Bool
    var submit: ((Data) async -> String?)?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var key = ""
    @State private var error: String?
    @State private var busy = false
    @FocusState private var focused: Bool

    package init(intro: (String, String)?, button: String = "Use your Recovery Key", error: String? = nil,
                 dismissOnSuccess: Bool = true, submit: ((Data) async -> String?)? = nil) {
        self.intro = intro
        self.button = button
        self.dismissOnSuccess = dismissOnSuccess
        self.submit = submit
        _error = State(initialValue: error)
    }

    package var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    if let intro {
                        Text(intro.0).textStyle(.title2).foregroundStyle(Palette.textPrimary).accessibilityAddTraits(.isHeader)
                        Text(intro.1).textStyle(.body).foregroundStyle(Palette.textSecondary)
                    }
                    FieldLabel(text: "Recovery Key")
                    TextEditor(text: $key)
                        .textStyle(.codeKey)
                        .foregroundStyle(Palette.textPrimary)
                        .textInputAutocapitalization(.characters)
                        .autocorrectionDisabled()
                        .scrollContentBackground(.hidden)
                        .focused($focused)
                        .frame(minHeight: 120)
                        .padding(Space.s3)
                        .background(Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
                        .overlay(RoundedRectangle(cornerRadius: Radius.md).strokeBorder(error != nil ? Palette.danger : focused ? Palette.accent : Palette.borderControl, lineWidth: error != nil || focused ? 2 : 1))
                        .accessibilityLabel("Recovery Key")
                    Text("Capitals, spaces and hyphens don't matter.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    if let error { InlineError(text: error) }
                    if submit == nil {
                        Text(intro == nil || !model.methods.password ? Messages.noRecoveryKeyWayBack : Messages.noSecretWayBack)
                            .textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    }
                }
                .padding(Space.s4)
            }
            .safeAreaInset(edge: .bottom) {
                Button(button) {
                    Task {
                        busy = true
                        if let submit {
                            error = await submit(Data(key.uppercased().utf8))
                            key = ""
                            if error != nil { focused = false }
                            if error == nil && dismissOnSuccess { dismiss() }
                        } else {
                            error = await model.unlock(recoveryKey: key.uppercased())
                        }
                        busy = false
                    }
                }
                .astraButton(.primary, busy: busy)
                .disabled(key.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                .padding(Space.s4)
                .background(Palette.canvas)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { CloseButton() }
        }
        .onChange(of: model.scrub) { key = "" }
    }
}

package struct NewPasswordSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var password = ""
    @State private var again = ""
    @State private var busy = false
    @State private var failed = false

    package init() {}

    package var body: some View {
        let strength: PasswordStrength? = password.isEmpty ? nil : passwordStrength(password: Data(password.utf8))
        let mismatch = !again.isEmpty && again != password
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("Set a new master password").textStyle(.title2).foregroundStyle(Palette.textPrimary).accessibilityAddTraits(.isHeader)
                    Text("You unlocked with your Recovery Key, so Astra doesn't ask for the old one.").textStyle(.body).foregroundStyle(Palette.textSecondary)
                    SecureInput(label: "New master password", text: $password, invalid: strength == .weak, newPassword: true)
                    StrengthMeter(strength: strength)
                    if strength == .weak { InlineError(text: PasswordText.tooWeak) }
                    SecureInput(label: "Type it again", text: $again, invalid: mismatch, newPassword: true)
                    if mismatch { InlineError(text: PasswordText.mismatch) }
                    Text(Messages.newPasswordWindow).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    if failed { InlineError(text: Messages.passwordNotChanged) }
                }
                .padding(Space.s4)
            }
            .safeAreaInset(edge: .bottom) {
                Button("Set master password") {
                    Task {
                        busy = true
                        failed = !(await model.setNewPassword(Data(password.utf8)))
                        busy = false
                        if !failed { dismiss() }
                    }
                }
                .astraButton(.primary, busy: busy)
                .disabled(strength == nil || strength == .weak || again != password)
                .padding(Space.s4)
                .background(Palette.canvas)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") {
                        model.endPasswordReplacement()
                        model.show(Messages.passwordNotChanged)
                        dismiss()
                    }
                }
            }
        }
        .onChange(of: model.scrub) {
            password = ""
            again = ""
        }
        .interactiveDismissDisabled()
    }
}
