import AstraCore
import AstraDesign
import AstraOnboarding
import SwiftUI

struct DeviceRow: View {
    let device: DeviceInfo

    var body: some View {
        if device.thisDevice {
            ListRow(systemImage: device.systemImage, title: device.name, detail: device.detail(), chevron: false, verticalPadding: Space.s3)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(device.spoken())
        } else {
            NavigationLink { DeviceDetailView(device: device) } label: {
                ListRow(systemImage: device.systemImage, title: device.name, detail: device.detail(), verticalPadding: Space.s3)
            }
            .buttonStyle(.plain)
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(device.spoken())
            .accessibilityAddTraits(.isButton)
            .accessibilityIdentifier("device-\(device.id)")
        }
    }
}

private enum CredentialStep: Identifiable {
    case password(String?)
    case recoveryKey(String?)

    var id: String {
        switch self {
        case .password(let error): "password" + (error ?? "")
        case .recoveryKey(let error): "recovery" + (error ?? "")
        }
    }
}

struct DeviceDetailView: View {
    let device: DeviceInfo
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var confirming = false
    @State private var step: CredentialStep?
    @State private var pending: RevokeCredential?
    @State private var failure: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                Card {
                    ListRow(systemImage: nil, title: "Name", detail: device.name, chevron: false, verticalPadding: Space.s3)
                    if let platform = device.platform {
                        RowDivider()
                        ListRow(systemImage: nil, title: "Platform", detail: platform, chevron: false, verticalPadding: Space.s3)
                    }
                    if let added = device.added() {
                        RowDivider()
                        ListRow(systemImage: nil, title: "Added", detail: added, chevron: false, verticalPadding: Space.s3)
                    }
                    if let seen = device.seen() {
                        RowDivider()
                        ListRow(systemImage: nil, title: "Last seen", detail: seen.prefix(1).uppercased() + seen.dropFirst(),
                                chevron: false, verticalPadding: Space.s3)
                    }
                }
                if model.devices.interrupted {
                    InfoBox(title: "Finish the key update first.")
                } else if case .unavailable(let reason) = revokeStep {
                    InfoBox(title: reason)
                } else {
                    Button("Revoke device") { confirming = true }
                        .astraButton(.textDanger)
                        .disabled(model.devices.progress != nil)
                        .accessibilityIdentifier("revoke-device")
                }
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle(device.name)
        .navigationBarTitleDisplayMode(.inline)
        .alert("Revoke \(device.name)?", isPresented: $confirming) {
            Button("Cancel", role: .cancel) {}
            Button("Revoke device", role: .destructive) { verify() }
        } message: {
            Text("\(device.name) will stop syncing, and Astra will replace the encryption keys for all your personal vaults. Codes already on \(device.name) stay there and keep working until it’s wiped. It won’t get any new changes. Your other devices that use a master password will ask for it once after the update.")
        }
        .alert("Couldn’t revoke \(device.name)", isPresented: Binding(get: { failure != nil }, set: { if !$0 { failure = nil } })) {
            Button("Cancel", role: .cancel) {}
            Button("Try again") { verify() }
        } message: {
            Text(failure ?? "")
        }
        .sheet(item: $step, onDismiss: {
            guard let credential = pending else { return }
            pending = nil
            run(credential)
        }) { step in
            switch step {
            case .password(let error):
                PasswordSheet(
                    intro: ("Enter your master password", "Revoking a device needs your master password on this iPhone."),
                    button: "Continue",
                    error: error,
                    alternative: model.methods.recoveryKey ? ("Use your Recovery Key instead", { self.step = .recoveryKey(nil) }) : nil
                ) { password in
                    pending = .password(password)
                    return nil
                }
            case .recoveryKey(let error):
                RecoveryKeySheet(
                    intro: ("Enter your Recovery Key", "Revoking a device needs your Recovery Key on this iPhone. Astra doesn’t save the key you type."),
                    button: "Continue",
                    error: error
                ) { key in
                    pending = .recoveryKey(key)
                    return nil
                }
            }
        }
        .onChange(of: model.scrub) { _, _ in
            pending = nil
            step = nil
        }
    }

    private var revokeStep: RevokeStep {
        revokeStep(hardware: model.hardwareProtected)
    }

    private func revokeStep(hardware: Bool) -> RevokeStep {
        DevicesModel.revokeStep(hardware: hardware, password: model.methods.password, recoveryKey: model.methods.recoveryKey)
    }

    private func verify(hardware: Bool? = nil) {
        switch revokeStep(hardware: hardware ?? model.hardwareProtected) {
        case .device: run(.device)
        case .password: step = .password(nil)
        case .recoveryKey: step = .recoveryKey(nil)
        case .unavailable(let reason): failure = reason
        }
    }

    private func run(_ credential: RevokeCredential) {
        Task {
            switch await model.devices.revoke(device, with: credential) {
            case .revoked, .interrupted:
                dismiss()
            case .cancelled:
                break
            case .useFallback:
                verify(hardware: false)
            case .wrongCredential(let text):
                if case .password = credential { step = .password(text) } else { step = .recoveryKey(text) }
            case .failed(let text):
                failure = text
            }
        }
    }
}

package struct RevokeProgressView: View {
    let title: String
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    package init(title: String) {
        self.title = title
    }

    package var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(spacing: Space.s4) {
                    if !reduceMotion {
                        ProgressView().accessibilityHidden(true)
                    }
                    Text(title)
                        .textStyle(.headline)
                        .foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    Text("Updating the encryption keys for your personal vaults. You can keep Astra open or close it; Astra finishes next time it opens.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(Palette.textSecondary)
                }
                .multilineTextAlignment(.center)
                .padding(Space.s6)
                .frame(maxWidth: .infinity, minHeight: geometry.size.height)
            }
        }
        .background(Palette.canvas.ignoresSafeArea())
        .interactiveDismissDisabled()
        .accessibilityIdentifier("revoke-progress")
    }
}

package struct KeyUpdateBanner: View {
    @EnvironmentObject private var model: AppModel

    @State private var enteringPassword = false

    package init() {}

    package var body: some View {
        let devices = model.devices
        VStack(alignment: .leading, spacing: Space.s2) {
            InfoBox(
                systemImage: "exclamationmark.triangle",
                title: "Key update not finished",
                text: "Astra started replacing your encryption keys but didn’t finish. Your codes still work. "
                    + (devices.revokingName.map { "Resume to finish revoking \($0)." } ?? "Resume to finish."),
                tone: Palette.warning
            )
            if devices.resumeFailed {
                InlineError(text: "Couldn’t finish the key update. Check your connection and try again.")
            }
            Button("Resume") {
                if devices.needsNewPassword || model.methods.password { enteringPassword = true }
                else { Task { await devices.resume() } }
            }
                .astraButton(.secondary, busy: devices.resuming)
                .disabled(devices.resuming || model.syncOffline)
                .accessibilityIdentifier("resume-key-update")
        }
        .sheet(isPresented: $enteringPassword) {
            PasswordSheet(
                intro: (devices.needsNewPassword ? "Enter your new master password" : "Enter your master password",
                        "Astra needs your password to finish the key update."),
                button: "Finish the key update",
                confirm: devices.needsNewPassword
            ) { password in
                if devices.needsNewPassword { return await model.resumePasswordReplacement(password) }
                await devices.resume(password: password)
                return devices.resumeFailed ? "Astra couldn’t finish the key update. Check your password and try again." : nil
            }
        }
    }
}

package struct RevokedDeviceBanner: View {
    var openSync: (() -> Void)?

    package init(openSync: (() -> Void)? = nil) {
        self.openSync = openSync
    }

    package var body: some View {
        VStack(alignment: .leading, spacing: Space.s2) {
            InfoBox(
                systemImage: "exclamationmark.triangle",
                title: "This device was removed from sync",
                text: "Codes already on this iPhone still work, but it won’t get new changes.",
                tone: Palette.warning
            )
            if let openSync {
                Button("Open Sync", action: openSync).astraButton(.secondary)
            }
        }
    }
}

package struct KeysReplacedNotice: View {
    @EnvironmentObject private var model: AppModel

    package init() {}

    package var body: some View {
        VStack(alignment: .leading, spacing: Space.s2) {
            InfoBox(title: "A device was removed from sync", text: "Your personal vaults have new encryption keys.")
            Button("Dismiss") { model.devices.keysReplaced = false }
                .astraButton(.text, compact: true)
        }
    }
}
