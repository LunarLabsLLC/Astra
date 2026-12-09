import AstraCore
import AstraDesign
import AstraFFI
import AstraOnboarding
import SwiftUI

package struct SyncView: View {
    @EnvironmentObject private var model: AppModel
    @State private var address = SyncMessages.defaultServer
    @State private var customServer = false
    @State private var showPrivacyDetails = false
    @State private var showConnectionDetails = false
    @State private var showInvite = false
    @State private var inviteRequired = false
    @State private var invite = ""
    @State private var setupError: String?
    @State private var settingUp = false
    @State private var pairing = false
    @State private var connecting = false
    @State private var cloudError: String?
    @State private var confirmingDelete = false
    @State private var deleting = false
    @State private var deleteError: String?
    @State private var authorizeCredential = false
    @State private var replacingRecovery = false
    @State private var enterNewPassword = false
    @State private var reenterRecovery = false
    @State private var saveReplacement = false
    @State private var enteredRecovery: Data?
    @State private var replacementRecovery = ""

    package init() {}

    private var server: String { model.syncStatus?.serverUrl ?? address }
    private var registered: Bool { model.syncStatus?.registered == true }
    private var addressError: String? { SyncMessages.addressError(server) }
    private var scalaCloudAvailable: Bool { server == ScalaCloudConfig.production.syncURL }
    private var canConnect: Bool {
        !(connecting || settingUp || model.syncBusy || !model.syncReady || model.syncStopped || model.syncOffline || model.recoveryKeyMissing)
    }
    private var hasVerifiedVaults: Bool {
        model.syncStatus?.vaults.allSatisfy { $0.lastSyncedMs != nil } == true
    }

    package var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                if model.syncStopped {
                    SyncSecurityBanner()
                } else if registered && model.devices.thisDeviceRevoked {
                    RevokedDeviceBanner()
                } else if registered && model.devices.interrupted {
                    KeyUpdateBanner()
                }
                if model.syncUploadLimited && !model.syncStopped {
                    InfoBox(
                        title: "Sync reached a size limit",
                        text: "Your codes still work on this iPhone. Keep your original authenticator or its export in a safe place. Keep your saved Recovery Key for this vault. Check for an Astra update before trying sync again. If sync still stops here, ask your sync server’s operator to update it."
                    )
                    Button("Back to codes") { model.selectedTab = .codes }
                        .astraButton(.secondary)
                        .accessibilityIdentifier("sync-upload-limit-codes")
                }
                if registered {
                    status
                } else {
                    setup
                }
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Sync")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $pairing) { PairingFlow(server: server) }
        .sheet(isPresented: $authorizeCredential, onDismiss: {
            if !replacementRecovery.isEmpty { saveReplacement = true }
            else if enteredRecovery != nil { enterNewPassword = true }
        }) {
            RecoveryKeySheet(
                intro: ("Enter your Recovery Key", replacingRecovery
                    ? "Astra keeps your current key active until you confirm you saved the replacement."
                    : "Replacing a leaked password also updates the encryption keys for your synced vaults.")
            ) { key in
                if replacingRecovery {
                    do { replacementRecovery = try model.beginSyncedRecoveryReplacement(key) }
                    catch { return "Astra couldn’t verify that Recovery Key. Try again." }
                } else {
                    enteredRecovery = key
                }
                return nil
            }
        }
        .sheet(isPresented: $enterNewPassword, onDismiss: {
            enteredRecovery = nil
            if reenterRecovery {
                reenterRecovery = false
                authorizeCredential = true
            }
        }) {
            PasswordSheet(
                intro: ("Set a new master password", "Use a password you haven’t used before."),
                button: "Replace master password",
                alternative: ("Use a different Recovery Key", {
                    reenterRecovery = true
                    enterNewPassword = false
                }),
                confirm: true
            ) { password in
                guard let key = enteredRecovery else { return "Enter your Recovery Key again." }
                return await model.replaceLeakedPassword(password, recoveryKey: key)
            }
        }
        .sheet(isPresented: $saveReplacement, onDismiss: {
            model.cancelSyncedRecoveryReplacement()
            replacementRecovery = ""
        }) {
            RecoveryKeyStep(replacementKey: replacementRecovery, confirm: { password in
                if registered { return await model.confirmSyncedRecoveryReplacement(password) }
                return await model.confirmRecoveryKey(password)
            },
                            cancel: { saveReplacement = false }, done: { _ in saveReplacement = false })
        }
        .onDisappear { invite = "" }
        .onChange(of: model.scrub) { _, _ in
            invite = ""
            if !model.syncBusy && !enterNewPassword { enteredRecovery = nil }
        }
        .task(id: registered) { await model.refreshScalaCloudLink() }
        .task(id: registered) {
            guard registered, !model.syncStopped, !model.devices.thisDeviceRevoked else { return }
            model.devices.refreshRotation()
            await model.devices.load()
        }
        .onChange(of: address) { _, _ in
            inviteRequired = false
            setupError = nil
        }
        .alert("Delete sync account?", isPresented: $confirmingDelete) {
            Button("Cancel", role: .cancel) {}
            Button("Delete sync account", role: .destructive) { deleteAccount() }
        } message: {
            Text("This deletes your synced data from \(SyncMessages.host(server)) and stops syncing on all devices. Your vault stays on this iPhone. Your current Recovery Key stops working, and Astra creates a new one for you to save.")
        }
    }

    private var setup: some View {
        Group {
            Text("Sync your vaults")
                .textStyle(.title2)
                .foregroundStyle(Palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text("Keep your personal vaults in sync across your devices. Your account details, setup keys and folder names are encrypted on this iPhone before they leave it.")
                .textStyle(.body)
                .foregroundStyle(Palette.textSecondary)
            Card {
                SyncDisclosureHeader(
                    systemImage: "shield",
                    title: "Privacy and encryption details",
                    detail: "What stays private and what the server sees",
                    expanded: $showPrivacyDetails
                )
                .accessibilityIdentifier("sync-privacy-disclosure")
                if showPrivacyDetails {
                    RowDivider()
                    ListRow(
                        systemImage: "lock",
                        title: "End-to-end encrypted",
                        detail: "The sync server can’t read your account details, setup keys or folder names.",
                        chevron: false,
                        verticalPadding: Space.s3
                    )
                    RowDivider()
                    ListRow(
                        systemImage: "key",
                        title: "Master password and Recovery Key",
                        detail: "Astra Sync doesn’t send your master password or Recovery Key to the server.",
                        chevron: false,
                        verticalPadding: Space.s3
                    )
                    RowDivider()
                    ListRow(
                        systemImage: "server.rack",
                        title: "What the server sees",
                        detail: "Sync metadata, including account, device and vault IDs, public keys, vault and record counts, padded record sizes, when records change, sync timing and your IP address.",
                        chevron: false,
                        verticalPadding: Space.s3
                    )
                }
            }
            if !model.syncReady && !model.syncBusy {
                InfoBox(systemImage: "exclamationmark.triangle", title: "Sync isn’t available for this vault yet",
                        text: "This vault can’t start syncing in its current state.", tone: Palette.warning)
            }
            if model.recoveryKeyMissing {
                InfoBox(systemImage: "key", title: "Create a Recovery Key first",
                        text: "You skipped the Recovery Key for this vault. Sync needs one so a synced vault can always be recovered.",
                        tone: Palette.warning)
                Button("Create a Recovery Key") { createRecoveryKey() }
                    .astraButton(.primary)
                    .disabled(model.syncBusy)
                    .accessibilityIdentifier("sync-create-recovery-key")
            }
            Card {
                ListRow(systemImage: nil, title: "Sync server", detail: server, chevron: false, verticalPadding: Space.s3)
            }
            if model.syncStatus?.serverUrl == nil {
                if customServer {
                    TextInput(label: "Server address", text: $address, placeholder: "https://sync.example.com/astra", mono: true, invalid: addressError != nil)
                        .disabled(settingUp)
                    if let addressError { InlineError(text: addressError) }
                    if address != SyncMessages.defaultServer {
                        Button("Reset to default") { address = SyncMessages.defaultServer }
                            .astraButton(.secondary, compact: true)
                            .disabled(settingUp)
                    }
                } else {
                    Button("Use another server") { customServer = true }
                        .astraButton(.secondary, compact: true)
                        .disabled(settingUp)
                }
            }
            Text("Once Astra saves the server address for this account, it stays fixed in this version.")
                .textStyle(.bodySmall)
                .foregroundStyle(Palette.textSecondary)
            if showInvite {
                SecureInput(label: "Invite token", text: $invite, invalid: invite.utf8.count > 512, mono: true)
                    .disabled(settingUp)
                Text("Enter the invite token from your server operator if this server requires one.")
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
                if invite.utf8.count > 512 { InlineError(text: "That invite token is too long.") }
            } else {
                Button("Have an invite token?") { showInvite = true }
                    .astraButton(.text)
                    .disabled(settingUp)
            }
            if model.syncOffline { InlineError(text: "Connect to the internet to set up sync.") }
            if scalaCloudAvailable {
                VStack(alignment: .leading, spacing: Space.s2) {
                    Button(connecting ? "Connecting…" : "Continue with Scala Cloud") { connect() }
                        .astraButton(.primary, busy: connecting)
                        .disabled(!canConnect)
                        .accessibilityIdentifier("scala-cloud-connect")
                    Text("Sign in or create a Scala Cloud account. The codes already in this vault stay as they are and keep working.")
                        .textStyle(.bodySmall)
                        .foregroundStyle(Palette.textSecondary)
                    if let cloudError { InlineError(text: cloudError) }
                }
            }
            if let setupError { InlineError(text: setupError) }
            VStack(alignment: .leading, spacing: Space.s2) {
                if model.syncStatus?.serverUrl == nil, addressError == nil {
                    Text("On the first compatible connection to \(SyncMessages.host(server)), Astra saves the server’s receipt-signing key.")
                        .textStyle(.captionRegular)
                        .foregroundStyle(Palette.textSecondary)
                }
                Button(settingUp ? "Turning on sync…" : "Turn on sync") { enable() }
                    .astraButton(scalaCloudAvailable ? .secondary : .primary, busy: settingUp)
                    .disabled(connecting || model.syncBusy || !model.syncReady || model.syncStopped || model.syncOffline || model.recoveryKeyMissing ||
                              (inviteRequired && invite.isEmpty) || invite.utf8.count > 512 || addressError != nil)
            }
            .padding(.top, Space.s2)
        }
    }

    private var status: some View {
        let canPair = !(model.syncOffline || model.syncStopped || model.syncBusy || !model.syncReady || !model.methods.deviceKey || !hasVerifiedVaults)
        let revoked = model.devices.thisDeviceRevoked
        return Group {
            if !revoked {
                Card {
                    if !model.syncStopped {
                        ListRow(systemImage: model.syncOffline ? "icloud.slash" : "arrow.triangle.2.circlepath",
                                title: model.syncSummary, detail: (model.syncUploadLimited ? nil : model.syncError) ?? (model.syncOffline ? "Your codes still work offline." : nil),
                                chevron: false, verticalPadding: Space.s3)
                    }
                    if !model.syncReady && !model.syncBusy && !model.syncStopped {
                        InlineError(text: "Sync is unavailable for this vault in its current state.")
                            .padding(.horizontal, Space.s4)
                            .padding(.bottom, Space.s3)
                    }
                    if !model.syncStopped {
                        RowDivider()
                    }
                    Button(model.syncError == nil ? "Sync now" : "Try again") {
                        Task { try? await model.syncNow(server: server) }
                    }
                    .astraButton(.secondary, busy: model.syncBusy)
                    .disabled(model.syncBusy || model.syncOffline || model.syncStopped || !model.syncReady)
                    .padding(Space.s4)
                }
            }
            if !revoked && !model.syncStopped && !model.devices.interrupted && model.methods.recoveryKey {
                if model.methods.password {
                    Button("Replace leaked password") {
                        replacingRecovery = false
                        authorizeCredential = true
                    }
                    .astraButton(.secondary)
                    .disabled(model.syncBusy)
                }
                Button("Replace Recovery Key") {
                    replacingRecovery = true
                    authorizeCredential = true
                }
                .astraButton(.secondary)
                .disabled(model.syncBusy)
            }
            SectionLabel(text: "Vaults")
            Card {
                ForEach(model.syncStatus?.vaults ?? [], id: \.vaultId) { vault in
                    if vault.vaultId != model.syncStatus?.vaults.first?.vaultId { RowDivider() }
                    let name = (try? model.store.vaults())?.first { $0.id == vault.vaultId }?.name ?? "Personal vault"
                    ListRow(systemImage: "person", title: name, detail: SyncMessages.receipt(vault.lastSyncedMs),
                            chevron: false, verticalPadding: Space.s3)
                }
            }
            Text("Each vault’s “Last synced” time comes from a signed receipt from \(SyncMessages.host(server)). This time can stay the same when there are no changes.")
                .textStyle(.captionRegular)
                .foregroundStyle(Palette.textSecondary)
            if scalaCloudAvailable, let linked = model.scalaCloudLinked {
                SectionLabel(text: "Scala Cloud")
                Card {
                    if linked {
                        ListRow(systemImage: "checkmark.circle", title: "Linked to Scala Cloud",
                                detail: "This sync account belongs to your Scala Cloud account.",
                                chevron: false, verticalPadding: Space.s3)
                    } else {
                        Button { connect() } label: {
                            ListRow(
                                systemImage: "link",
                                title: connecting ? "Linking…" : "Link to Scala Cloud",
                                detail: "Your vaults and codes stay as they are. Only the account link is added.",
                                tint: canConnect ? Palette.textPrimary : Palette.textDisabled,
                                chevron: canConnect,
                                verticalPadding: Space.s3
                            )
                        }
                        .buttonStyle(.plain)
                        .disabled(!canConnect)
                        .accessibilityIdentifier("scala-cloud-link")
                    }
                }
                if let cloudError { InlineError(text: cloudError) }
            }
            if !revoked && !model.syncStopped {
                SectionLabel(text: "Devices")
                Card {
                    deviceRows
                    Button { pairing = true } label: {
                        ListRow(
                            systemImage: "qrcode.viewfinder",
                            title: "Pair a new device",
                            detail: pairingHelp,
                            tint: canPair ? Palette.textPrimary : Palette.textDisabled,
                            chevron: canPair,
                            verticalPadding: Space.s3
                        )
                    }
                    .buttonStyle(.plain)
                    .disabled(!canPair)
                    .accessibilityIdentifier("pair-device")
                }
                if let footnote = devicesFootnote {
                    Text(footnote)
                        .textStyle(.captionRegular)
                        .foregroundStyle(Palette.textSecondary)
                }
            }
            Card {
                SyncDisclosureHeader(
                    systemImage: nil,
                    title: "Connection details",
                    detail: SyncMessages.host(server),
                    expanded: $showConnectionDetails
                )
                .accessibilityIdentifier("sync-connection-disclosure")
                if showConnectionDetails {
                    RowDivider()
                    ListRow(systemImage: nil, title: "Server", detail: server, chevron: false, verticalPadding: Space.s3)
                    RowDivider()
                    ListRow(systemImage: nil, title: "How sync runs",
                            detail: "When Astra opens, when you make a change, or when you choose Sync now.",
                            chevron: false, verticalPadding: Space.s3)
                }
            }
            if let accountId = model.syncStatus?.accountId {
                SectionLabel(text: "Account")
                Card {
                    HStack(spacing: Space.s3) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Account ID").textStyle(.body).foregroundStyle(Palette.textPrimary)
                            Text(accountId)
                                .textStyle(.codeKey)
                                .foregroundStyle(Palette.textSecondary)
                                .textSelection(.enabled)
                        }
                        Spacer(minLength: Space.s2)
                        Button("Copy") { model.copy(accountId, message: "Account ID copied.") }
                            .astraButton(.text, compact: true)
                            .accessibilityIdentifier("copy-sync-account-id")
                    }
                    .padding(.horizontal, Space.s4)
                    .padding(.vertical, Space.s3)
                    .frame(minHeight: Size.setting)
                }
            }
            if !revoked {
                if let deleteError { InlineError(text: deleteError) }
                Button(deleting ? "Deleting sync account…" : "Delete sync account") { confirmingDelete = true }
                    .astraButton(.textDanger, busy: deleting)
                    .disabled(deleting || model.syncBusy || model.syncOffline)
                    .accessibilityIdentifier("delete-sync-account")
            }
        }
    }

    @ViewBuilder
    private var deviceRows: some View {
        switch model.devices.list {
        case .loading:
            HStack(spacing: Space.s3) {
                ProgressView().frame(width: Size.iconLg)
                Text("Loading devices…").textStyle(.body).foregroundStyle(Palette.textSecondary)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, Space.s4)
            .frame(minHeight: Size.setting)
            .accessibilityElement(children: .combine)
            RowDivider()
        case .failed:
            VStack(alignment: .leading, spacing: Space.s2) {
                InlineError(text: "Astra couldn’t load your devices. Check your connection and try again.")
                Button("Try again") { Task { await model.devices.load() } }
                    .astraButton(.text, compact: true)
                    .accessibilityIdentifier("devices-retry")
            }
            .padding(Space.s4)
            RowDivider()
        case .loaded(let devices):
            ForEach(devices) { device in
                DeviceRow(device: device)
                RowDivider()
            }
        }
    }

    private var devicesFootnote: String? {
        guard case .loaded(let devices) = model.devices.list else { return nil }
        if devices.allSatisfy(\.thisDevice) {
            return "Only this iPhone uses this account. Pair another device to sync your codes to it."
        }
        return "Last seen times come from \(SyncMessages.host(server)) and are approximate."
    }

    private var pairingHelp: String {
        if model.syncStopped { return "Review the sync security alert before pairing a new device." }
        if model.syncOffline { return "Connect to the internet to pair a new device." }
        if !model.methods.deviceKey { return "Set up this iPhone to unlock Astra before pairing." }
        if !hasVerifiedVaults { return "Sync your vaults before pairing a new device." }
        return "Scan the pairing QR code shown in Astra on a new device."
    }

    private func createRecoveryKey() {
        setupError = nil
        Task {
            do {
                replacementRecovery = try await model.beginRecoveryKey()
                saveReplacement = true
            } catch {
                if case .CredentialTooWeak? = error as? AstraError {
                    setupError = "Creating a Recovery Key needs this iPhone’s Secure Enclave key."
                } else if !DevicesModel.cancelled(error) {
                    setupError = "Astra couldn’t create a Recovery Key. Try again."
                }
            }
        }
    }

    private func connect() {
        guard canConnect else { return }
        let server = server
        let linking = registered
        cloudError = nil
        setupError = nil
        connecting = true
        Task {
            defer { connecting = false }
            do {
                try await model.connectScalaCloud()
                model.show(linking ? "Linked to Scala Cloud." : "Sync is on.")
            } catch let error as AstraError where SyncMessages.isUploadLimit(error) {
                return
            } catch {
                cloudError = SyncMessages.scalaCloudFailure(error, server: server)
            }
        }
    }

    private func deleteAccount() {
        guard !deleting else { return }
        let server = server
        deleteError = nil
        deleting = true
        Task {
            defer { deleting = false }
            do {
                try await model.deleteSyncAccount(server: server)
            } catch let error as AstraError {
                deleteError = SyncMessages.deleteFailure(error, server: server)
            } catch {
                deleteError = "Astra couldn’t delete the sync account."
            }
        }
    }

    private func enable() {
        guard !settingUp else { return }
        let server = server
        let token = invite.isEmpty ? nil : Data(invite.utf8)
        invite = ""
        setupError = nil
        settingUp = true
        Task {
            defer { settingUp = false }
            do {
                try await model.enableSync(server: server, invite: token)
                model.show("Sync is on.")
            } catch AstraError.SyncHttp(status: 403) {
                showInvite = true
                inviteRequired = true
                setupError = token == nil
                    ? "This server requires an invite token from its operator."
                    : "The server refused registration. Check your invite token or ask the server operator for a new one."
            } catch let error as AstraError where SyncMessages.isUploadLimit(error) {
                return
            } catch {
                let detail = (error as? AstraError).map { SyncMessages.failure($0, server: server) }
                setupError = ["Astra couldn’t finish setting up sync.", detail].compactMap { $0 }.joined(separator: " ")
            }
        }
    }
}

private struct SyncDisclosureHeader: View {
    let systemImage: String?
    let title: String
    let detail: String?
    @Binding var expanded: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Button {
            if reduceMotion {
                expanded.toggle()
            } else {
                withAnimation(Motion.standard) {
                    expanded.toggle()
                }
            }
        } label: {
            HStack(spacing: Space.s3) {
                if let systemImage {
                    Image(systemName: systemImage)
                        .foregroundStyle(Palette.textSecondary)
                        .frame(width: Size.iconLg)
                        .accessibilityHidden(true)
                }
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).textStyle(.body).foregroundStyle(Palette.textPrimary)
                    if let detail {
                        Text(detail).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    }
                }
                .multilineTextAlignment(.leading)
                Spacer(minLength: Space.s2)
                Image(systemName: "chevron.down")
                    .foregroundStyle(Palette.textTertiary)
                    .rotationEffect(.degrees(expanded ? 180 : 0))
                    .animation(reduceMotion ? nil : Motion.standard, value: expanded)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, Space.s4)
            .padding(.vertical, Space.s3)
            .frame(minHeight: Size.setting)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityValue(expanded ? "Expanded" : "Collapsed")
    }
}

package struct SyncSecurityBanner: View {
    @EnvironmentObject private var model: AppModel
    @State private var reviewing = false

    package init() {}

    package var body: some View {
        VStack(alignment: .leading, spacing: Space.s2) {
            InfoBox(systemImage: "exclamationmark.triangle", title: "Sync stopped",
                    text: "Astra couldn’t verify the sync data. You can still use the codes stored on this device while offline.",
                    tone: Palette.danger)
            Button("Review details") { reviewing = true }.astraButton(.secondary)
        }
        .sheet(isPresented: $reviewing) {
            NavigationStack {
                ScrollView {
                    VStack(alignment: .leading, spacing: Space.s4) {
                        Text("Astra couldn’t verify the sync data from \(SyncMessages.host(model.syncStatus?.serverUrl ?? SyncMessages.defaultServer)).")
                            .textStyle(.title2)
                        Text("Astra rejected the unverified changes. You can still use the codes stored on this device while offline.")
                            .foregroundStyle(Palette.textSecondary)
                    }
                    .padding(Space.s4)
                }
                .background(Palette.canvas.ignoresSafeArea())
                .navigationTitle("Sync security alert")
                .navigationBarTitleDisplayMode(.inline)
                .toolbar { CloseButton() }
            }
            .presentationDetents([.large])
        }
    }
}
