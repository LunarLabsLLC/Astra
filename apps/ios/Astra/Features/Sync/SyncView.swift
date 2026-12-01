import SwiftUI

struct SyncView: View {
    @EnvironmentObject private var model: AppModel
    @State private var address = SyncMessages.defaultServer
    @State private var customServer = false
    @State private var showInvite = false
    @State private var inviteRequired = false
    @State private var invite = ""
    @State private var setupError: String?
    @State private var settingUp = false
    @State private var pairing = false

    private var server: String { model.syncStatus?.serverUrl ?? address }
    private var registered: Bool { model.syncStatus?.registered == true }
    private var addressError: String? { SyncMessages.addressError(server) }
    private var hasVerifiedVaults: Bool {
        model.syncStatus?.vaults.allSatisfy { $0.lastSyncedMs != nil } == true
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                if model.syncStopped {
                    SyncSecurityBanner()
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
        .safeAreaInset(edge: .bottom) {
            if !registered {
                VStack(spacing: Space.s2) {
                    Button(settingUp ? "Turning on sync…" : "Turn on sync") { enable() }
                        .astraButton(.primary, busy: settingUp)
                        .disabled(model.syncBusy || !model.syncReady || model.syncStopped || model.syncOffline ||
                                  (inviteRequired && invite.isEmpty) || invite.utf8.count > 512 || addressError != nil)
                    if model.syncStatus?.serverUrl == nil, addressError == nil {
                        Text("On the first compatible connection to \(SyncMessages.host(server)), Astra saves the server’s receipt-signing key.")
                            .textStyle(.captionRegular)
                            .foregroundStyle(Palette.textSecondary)
                    }
                }
                .padding(Space.s4)
                .background(Palette.canvas)
            }
        }
        .sheet(isPresented: $pairing) { PairingFlow(server: server) }
        .onDisappear { invite = "" }
        .onChange(of: model.scrub) { _, _ in invite = "" }
        .onChange(of: address) { _, _ in
            inviteRequired = false
            setupError = nil
        }
    }

    private var setup: some View {
        Group {
            Text("Sync your vaults").textStyle(.title2)
            Text("Keep your personal vaults in sync across your devices. Your account details, setup keys and folder names are encrypted on this iPhone before they leave it.")
                .foregroundStyle(Palette.textSecondary)
            Card {
                ListRow(systemImage: "lock", title: "End-to-end encrypted", detail: "The sync server can’t read your account details, setup keys or folder names.", chevron: false)
                RowDivider()
                ListRow(systemImage: "key", title: "Master password and Recovery Key", detail: "Astra Sync doesn’t send your master password or Recovery Key to the server.", chevron: false)
                RowDivider()
                ListRow(systemImage: "server.rack", title: "What the server sees", detail: "Sync metadata, including account, device and vault IDs, public keys, vault and record counts, padded record sizes, when records change, sync timing and your IP address.", chevron: false)
            }
            if !model.syncReady && !model.syncBusy {
                InfoBox(systemImage: "exclamationmark.triangle", title: "Sync isn’t available for this vault yet",
                        text: "This vault can’t start syncing in its current state.", tone: Palette.warning)
            }
            Card {
                ListRow(systemImage: nil, title: "Sync server", detail: server, chevron: false)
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
            if let setupError { InlineError(text: setupError) }
        }
    }

    private var status: some View {
        Group {
            Card {
                if !model.syncStopped {
                    ListRow(systemImage: model.syncOffline ? "icloud.slash" : "arrow.triangle.2.circlepath",
                            title: model.syncSummary, detail: model.syncError ?? (model.syncOffline ? "Your codes still work offline." : nil), chevron: false)
                }
                if !model.syncReady && !model.syncBusy && !model.syncStopped {
                    InlineError(text: "Sync is unavailable for this vault in its current state.").padding(Space.s4)
                }
                Button(model.syncError == nil ? "Sync now" : "Try again") {
                    Task { try? await model.syncNow(server: server) }
                }
                .astraButton(.secondary, busy: model.syncBusy)
                .disabled(model.syncBusy || model.syncOffline || model.syncStopped || !model.syncReady)
                .padding(Space.s4)
            }
            SectionLabel(text: "Vaults")
            Card {
                ForEach(model.syncStatus?.vaults ?? [], id: \.vaultId) { vault in
                    if vault.vaultId != model.syncStatus?.vaults.first?.vaultId { RowDivider() }
                    let name = (try? model.store.vaults())?.first { $0.id == vault.vaultId }?.name ?? "Personal vault"
                    ListRow(systemImage: "person", title: name, detail: SyncMessages.receipt(vault.lastSyncedMs), chevron: false)
                }
            }
            Text("Each vault’s “Last synced” time comes from a signed receipt from \(SyncMessages.host(server)). This time can stay the same when there are no changes.")
                .textStyle(.captionRegular)
                .foregroundStyle(Palette.textSecondary)
            SectionLabel(text: "Other devices")
            Button("Pair a new device") { pairing = true }
                .astraButton(.secondary)
                .disabled(model.syncOffline || model.syncStopped || model.syncBusy || !model.syncReady || !model.methods.deviceKey || !hasVerifiedVaults)
            Text(pairingHelp).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
            SectionLabel(text: "Connection")
            Card {
                ListRow(systemImage: nil, title: "Server", detail: server, chevron: false)
                RowDivider()
                ListRow(systemImage: nil, title: "How sync runs", detail: "When Astra opens, when you make a change, or when you choose Sync now.", chevron: false)
            }
        }
    }

    private var pairingHelp: String {
        if model.syncStopped { return "Review the sync security alert before pairing a new device." }
        if model.syncOffline { return "Connect to the internet to pair a new device." }
        if !model.methods.deviceKey { return "Set up this iPhone to unlock Astra before pairing." }
        if !hasVerifiedVaults { return "Sync your vaults before pairing a new device." }
        return "Scan the pairing QR code shown in Astra on a new device."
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
            } catch {
                let detail = (error as? AstraError).map { SyncMessages.failure($0, server: server) }
                setupError = ["Astra couldn’t finish setting up sync.", detail].compactMap { $0 }.joined(separator: " ")
            }
        }
    }
}

struct SyncSecurityBanner: View {
    @EnvironmentObject private var model: AppModel
    @State private var reviewing = false

    var body: some View {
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
