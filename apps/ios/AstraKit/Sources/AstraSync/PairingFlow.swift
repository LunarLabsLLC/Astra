import AstraAdd
import AstraCore
import AstraDesign
import AstraFFI
import AstraOnboarding
import SwiftUI
import UIKit

struct PairingFlow: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let server: String
    @State private var scan: PairingScan?
    @State private var code: String?
    @State private var scannedQr: Data?
    @State private var matches = false
    @State private var approving = false
    @State private var verifying = false
    @State private var useRecoveryKey = false
    @State private var approved = false
    @State private var incomplete = false
    @State private var needsRescan = false
    @State private var approvalFailed = false
    @State private var errorText: String?

    var body: some View {
        NavigationStack {
            if approved {
                Scaffold {
                } content: {
                    VStack(spacing: Space.s4) {
                        Image(systemName: "checkmark.circle").font(.system(size: 48)).foregroundStyle(Palette.success)
                            .accessibilityHidden(true)
                        Text("Device approved").textStyle(.title2).accessibilityAddTraits(.isHeader)
                        Text("Encrypted keys were sent for the new device.")
                            .foregroundStyle(Palette.textSecondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                } bottom: {
                    Button("Done") { dismiss() }.astraButton(.primary)
                }
                .navigationTitle("Pair a new device")
                .navigationBarTitleDisplayMode(.inline)
            } else if let scan, let code {
                confirmation(scan, code: code)
            } else if let scannedQr {
                VStack(spacing: Space.s4) {
                    if let message = errorText {
                        InlineError(text: message)
                        Button("Scan again") {
                            self.errorText = nil
                            self.scannedQr = nil
                        }
                    } else {
                        ProgressView("Checking pairing code…")
                    }
                    Button("Cancel") { dismiss() }
                }
                .task(id: scannedQr) { await verifyScan(scannedQr) }
            } else {
                ScannerView(pairing: scanned)
            }
        }
        .interactiveDismissDisabled(approving)
        .presentationDetents([.large])
        .onChange(of: model.syncStopped) { _, stopped in
            if stopped { dismiss() }
        }
    }

    private func confirmation(_ scan: PairingScan, code: String) -> some View {
        return Scaffold {
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Check this code on both devices").textStyle(.title2).accessibilityAddTraits(.isHeader)
                Card {
                    VStack(spacing: Space.s3) {
                        Text("Verification code").textStyle(.labelSmall).foregroundStyle(Palette.textSecondary)
                        ViewThatFits(in: .horizontal) {
                            Text(code).textStyle(.codeHero).monospacedDigit().fixedSize()
                            Text(code.replacingOccurrences(of: " ", with: "\n")).textStyle(.codeHero).monospacedDigit().fixedSize()
                        }
                        Text("Only approve if this exact code appears on the device you want to add.")
                            .textStyle(.bodySmall)
                            .foregroundStyle(Palette.textSecondary)
                    }
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: .infinity)
                    .padding(Space.s4)
                    .accessibilityElement(children: .ignore)
                    .accessibilityLabel("Verification code: \(code.filter(\.isNumber).map(String.init).joined(separator: ", ")). Only approve if this exact code appears on the device you want to add.")
                }
                SectionLabel(text: "What you are approving")
                Card {
                    ListRow(systemImage: nil, title: "Vaults shared", detail: "All personal vaults", chevron: false)
                    RowDivider()
                    ListRow(systemImage: nil, title: "Sync server", detail: server, chevron: false)
                }
                InfoBox(systemImage: "exclamationmark.triangle", title: "Approving lets the new device read and change all your personal vaults.",
                        text: "If you didn’t start pairing on another device, tap Cancel.", tone: Palette.warning)
                Toggle("The code matches the other device", isOn: $matches)
                    .toggleStyle(CheckboxStyle())
                    .disabled(approving || needsRescan || approvalFailed)
                if let errorText { InlineError(text: errorText) }
                if model.syncOffline { InlineError(text: "Connect to the internet to pair a new device.") }
            }
        } bottom: {
            RowDivider()
            if incomplete { InlineError(text: SyncMessages.failure(.PairingIncomplete, server: server)) }
            Button("Cancel") { dismiss() }.astraButton(.secondary).disabled(approving)
            if needsRescan {
                Button("Scan again") {
                    errorText = nil
                    matches = false
                    needsRescan = false
                    self.scan = nil
                    self.code = nil
                    self.scannedQr = nil
                }
                .astraButton(.primary)
            } else if !approvalFailed {
                Button(approving ? "Approving…" : incomplete ? "Try again" : "Approve pairing") {
                    Task { await approve(scan, code: code, credential: nil) }
                }
                .astraButton(.primary, busy: approving)
                .disabled(!matches || approving || model.syncBusy || model.syncOffline || model.syncStopped)
            }
        }
        .sheet(isPresented: $verifying) {
            let reason = "Astra can’t verify hardware protection for this iPhone’s key."
            if useRecoveryKey {
                RecoveryKeySheet(intro: ("Enter your Recovery Key", reason), button: "Approve pairing") { key in
                    await approve(scan, code: code, credential: .recoveryKey(recoveryKey: key))
                }
                .disabled(approving)
                .interactiveDismissDisabled(approving)
            } else {
                PasswordSheet(
                    intro: ("Enter your master password", reason),
                    button: "Approve pairing",
                    alternative: model.methods.recoveryKey ? ("Use your Recovery Key instead", { useRecoveryKey = true }) : nil
                ) { password in
                    await approve(scan, code: code, credential: .password(password: password))
                }
            }
        }
        .navigationTitle("Confirm pairing")
        .navigationBarTitleDisplayMode(.inline)
    }

    private func scanned(_ qr: Data) -> String? {
        guard !qr.isEmpty else { return "That isn’t an Astra pairing QR code." }
        scannedQr = qr
        return nil
    }

    private func verifyScan(_ qr: Data) async {
        do {
            let scan = try await model.scanPairing(qr, server: server)
            while !Task.isCancelled {
                if let code = try await model.pairingCode(scan, server: server) {
                    self.scan = scan
                    self.code = code
                    return
                }
                try await Task.sleep(for: .seconds(1))
            }
        } catch is CancellationError {
        } catch {
            errorText = (error as? AstraError).map { SyncMessages.failure($0, server: server) } ?? "Astra couldn’t verify this pairing code."
        }
    }

    @discardableResult
    private func approve(_ scan: PairingScan, code: String, credential: Credential?) async -> String? {
        guard matches, !approving else { return nil }
        if model.syncBusy { return Messages.syncBusy }
        if model.syncOffline { return "Connect to the internet to pair a new device." }
        approving = true
        incomplete = false
        errorText = nil
        defer { approving = false }
        do {
            try await model.approvePairing(scan: scan, code: code, server: server, credential: credential)
            approved = true
            UIAccessibility.post(notification: .announcement, argument: "Device approved")
        } catch AstraError.CredentialTooWeak {
            if model.methods.password || model.methods.recoveryKey {
                useRecoveryKey = !model.methods.password
                verifying = true
            } else {
                approvalFailed = true
                errorText = SyncMessages.pairingUnavailable
            }
        } catch DeviceKeyError.Cancelled {
            matches = false
        } catch is DeviceKeyError {
            matches = false
            errorText = "Astra couldn’t verify your identity on this iPhone."
        } catch AstraError.SyncHeadMoved {
            matches = false
            needsRescan = true
            errorText = "Sync data changed while Astra was checking it. Sync this iPhone, then scan a new QR code."
        } catch AstraError.PairingExpired, AstraError.PairingUsed, AstraError.SyncHttp(status: 404), AstraError.SyncHttp(status: 410) {
            needsRescan = true
            errorText = "This pairing code expired or was already used. Show a new QR code on the other device and scan it again."
        } catch AstraError.SyncHttp(status: 429) {
            needsRescan = true
            errorText = "Too many pairing attempts. Wait a few minutes before trying again."
        } catch AstraError.PairingIncomplete {
            incomplete = true
        } catch {
            if let failure = error as? AstraError, let message = SyncMessages.pairingCredentialFailure(failure, credential: credential) {
                return message
            }
            matches = false
            approvalFailed = true
            errorText = "Astra couldn’t approve pairing. The new device may already have been added."
        }
        return nil
    }
}
