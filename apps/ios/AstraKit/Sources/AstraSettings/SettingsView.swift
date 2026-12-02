import AstraAdd
import AstraCore
import AstraDesign
import AstraSync
import SwiftUI

private enum SettingsRoute: Hashable {
    case importAccounts
}

package struct SettingsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var path = NavigationPath()
    @State private var scanningFromImport = false

    package init() {}

    package var body: some View {
        let data = VaultData.load(model.store)
        NavigationStack(path: $path) {
            ScrollView {
                VStack(spacing: Space.s4) {
                    Card {
                        NavigationLink { VaultsView() } label: {
                            ListRow(systemImage: "square.stack.3d.up", title: "Vaults and folders", detail: data.vaults.count == 1 ? "1 vault" : "\(data.vaults.count) vaults")
                        }
                        RowDivider()
                        NavigationLink { TrashView() } label: {
                            ListRow(systemImage: "trash", title: "Trash", detail: data.trash.isEmpty ? nil : "\(data.trash.count)")
                        }
                        .accessibilityIdentifier("settings-trash")
                    }
                    Card {
                        NavigationLink(value: SettingsRoute.importAccounts) {
                            ListRow(systemImage: "square.and.arrow.down", title: "Import accounts", detail: "From Proton, Bitwarden or Authy")
                        }
                        .accessibilityIdentifier("settings-import")
                    }
                    Card {
                        NavigationLink { SecurityView() } label: {
                            ListRow(systemImage: "lock", title: "Security", detail: "\(model.unlockMethod == .biometry ? model.biometryName : "Passcode") · locks after \(LockDelay.label(model.lockDelay).lowercased())")
                        }
                    }
                    Card {
                        NavigationLink { SyncView() } label: {
                            ListRow(systemImage: model.syncStopped ? "exclamationmark.triangle" : "arrow.triangle.2.circlepath",
                                    title: "Sync", detail: model.syncSummary, tint: model.syncStopped ? Palette.danger : Palette.textPrimary)
                        }
                        .accessibilityIdentifier("settings-sync")
                    }
                    Card {
                        NavigationLink { AppSettingsView() } label: {
                            ListRow(systemImage: "slider.horizontal.3", title: "App settings", detail: "Appearance, language, about")
                        }
                    }
                }
                .buttonStyle(.plain)
                .padding(Space.s4)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Settings")
            .navigationDestination(for: SettingsRoute.self) { route in
                switch route {
                case .importAccounts:
                    ImportSourceView(
                        vaultId: nil,
                        inSheet: false,
                        onScanQR: { scanningFromImport = true },
                        onClose: { path = NavigationPath() },
                        onFinishToCodes: {
                            path = NavigationPath()
                            model.selectedTab = .codes
                        }
                    )
                }
            }
        }
        .sheet(isPresented: $scanningFromImport) {
            AddFlow(route: .scan, vaultId: nil)
        }
    }
}

struct SecurityView: View {
    @EnvironmentObject private var model: AppModel
    @State private var choosing = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s2) {
                SectionLabel(text: "Unlock")
                Card {
                    ListRow(systemImage: "faceid", title: model.unlockMethod == .biometry ? model.biometryName : "iPhone passcode", chevron: false)
                    RowDivider()
                    ListRow(systemImage: "key", title: "Master password", detail: model.methods.password ? "Set" : "Not set", chevron: false)
                    RowDivider()
                    Button { choosing = true } label: {
                        ListRow(systemImage: "timer", title: "Lock after", detail: LockDelay.label(model.lockDelay))
                    }
                    .buttonStyle(.plain)
                    .accessibilityIdentifier("lock-after")
                    RowDivider()
                    ListRow(systemImage: "arrow.uturn.left", title: "Lock when I leave Astra", detail: "Always", chevron: false)
                }
                SectionLabel(text: "Codes").padding(.top, Space.s2)
                Card {
                    ListRow(systemImage: "doc.on.clipboard", title: "Clear clipboard after", detail: "\(Messages.clipboardSeconds) seconds", chevron: false)
                }
                SectionLabel(text: "Device").padding(.top, Space.s2)
                Card {
                    ListRow(systemImage: "shield", title: "Protection on this iPhone", detail: model.protectionLabel, chevron: false)
                }
                .accessibilityIdentifier("protection")
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Security")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $choosing) { LockAfterSheet() }
    }
}

struct LockAfterSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
            VStack(spacing: 0) {
                ForEach(LockDelay.choices, id: \.self) { seconds in
                    Button {
                        guard seconds != model.lockDelay else { return }
                        Task {
                            if await model.confirmOwner(reason: "Change when Astra locks") {
                                model.lockDelay = seconds
                            }
                        }
                    } label: {
                        HStack {
                            Text(LockDelay.label(seconds)).textStyle(.body).foregroundStyle(Palette.textPrimary)
                            Spacer()
                            if model.lockDelay == seconds {
                                Image(systemName: "checkmark").foregroundStyle(Palette.accent)
                            }
                        }
                        .padding(.horizontal, Space.s4)
                        .frame(minHeight: Size.setting)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityAddTraits(model.lockDelay == seconds ? .isSelected : [])
                    RowDivider()
                }
            }
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Lock after")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } } }
        }
        .presentationDetents([.medium, .large])
    }
}

struct AppSettingsView: View {
    @EnvironmentObject private var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s2) {
                SectionLabel(text: "Appearance")
                Card {
                    ForEach(AppModel.Appearance.allCases, id: \.self) { option in
                        Button { model.appearance = option } label: {
                            HStack {
                                Text(option.label).textStyle(.body).foregroundStyle(Palette.textPrimary)
                                Spacer()
                                if model.appearance == option { Image(systemName: "checkmark").foregroundStyle(Palette.accent) }
                            }
                            .padding(.horizontal, Space.s4)
                            .frame(minHeight: Size.setting)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityAddTraits(model.appearance == option ? .isSelected : [])
                        if option != .dark { RowDivider() }
                    }
                }
                SectionLabel(text: "Language").padding(.top, Space.s2)
                Card { ListRow(systemImage: nil, title: "Language", detail: "English", chevron: false) }
                SectionLabel(text: "About").padding(.top, Space.s2)
                Card {
                    ListRow(systemImage: nil, title: "Version", detail: Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String, chevron: false)
                    RowDivider()
                    NavigationLink { LicencesView() } label: { ListRow(systemImage: nil, title: "Open-source licences") }
                        .buttonStyle(.plain)
                    RowDivider()
                    Link(destination: URL(string: "mailto:security@scala.gg")!) {
                        ListRow(systemImage: nil, title: "Report a security problem", detail: "security@scala.gg", chevron: false)
                    }
                    .buttonStyle(.plain)
                }
                Text("Astra by Scala Studios").textStyle(.caption).foregroundStyle(Palette.textTertiary)
                    .frame(maxWidth: .infinity).padding(.top, Space.s4)
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("App settings")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct LicencesView: View {
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s6) {
                if let url = Bundle.main.url(forResource: "Licences", withExtension: "txt"), let text = try? String(contentsOf: url, encoding: .utf8) {
                    SectionLabel(text: "Rust crates in the Astra core")
                    Text(text).textStyle(.captionRegular).foregroundStyle(Palette.textSecondary)
                }
                if let url = Bundle.main.url(forResource: "ServiceIconsNotice", withExtension: "txt"), let text = try? String(contentsOf: url, encoding: .utf8) {
                    SectionLabel(text: "Service icons")
                    Text(text).textStyle(.captionRegular).foregroundStyle(Palette.textSecondary)
                }
                SectionLabel(text: "Fonts")
                ForEach(["Outfit", "DMSans", "DMMono"], id: \.self) { font in
                    if let url = Bundle.main.url(forResource: "OFL-\(font)", withExtension: "txt"), let text = try? String(contentsOf: url, encoding: .utf8) {
                        Text(text).textStyle(.captionRegular).foregroundStyle(Palette.textSecondary)
                    }
                }
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Open-source licences")
        .navigationBarTitleDisplayMode(.inline)
    }
}
