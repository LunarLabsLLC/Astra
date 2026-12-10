import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI
import UIKit

package enum AddRoute: Identifiable {
    case menu, scan, manual, review(String), importFlow

    package var id: String {
        switch self {
        case .menu: "menu"
        case .scan: "scan"
        case .manual: "manual"
        case .review: "review"
        case .importFlow: "import"
        }
    }
}

struct SetupLink {
    let uri: String
    let issuer: String?
    let label: String
    let counter: Bool
    let digits: Int
    let period: Int

    init?(_ text: String) {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed), components.scheme?.lowercased() == "otpauth",
              let host = components.host?.lowercased(), host == "totp" || host == "hotp" else { return nil }
        let items = Dictionary((components.queryItems ?? []).map { ($0.name.lowercased(), $0.value ?? "") }, uniquingKeysWith: { first, _ in first })
        let path = components.path.hasPrefix("/") ? String(components.path.dropFirst()) : components.path
        let parts = path.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        uri = trimmed
        issuer = items["issuer"].flatMap { $0.isEmpty ? nil : $0 } ?? (parts.count == 2 ? parts[0] : nil)
        label = parts.last ?? ""
        counter = host == "hotp"
        digits = items["digits"].flatMap(Int.init) ?? 6
        period = items["period"].flatMap(Int.init) ?? 30
    }

    var details: String {
        counter ? "Counter-based code\n\(digits) digits, new when you ask for one" : "Time-based code\n\(digits) digits, new every \(period) seconds"
    }
}

enum AddOutcome: Identifiable {
    case duplicate(String, String)
    case inTrash(String, EntryView?)
    case seedSwap(String, String, trashed: EntryView?, retry: () -> Void)

    var id: String {
        switch self {
        case .duplicate(let name, _): "duplicate-\(name)"
        case .inTrash(let name, _): "trash-\(name)"
        case .seedSwap(let name, _, _, _): "swap-\(name)"
        }
    }
}

package struct AddFlow: View {
    @State var route: AddRoute
    let vaultId: String?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    package init(route: AddRoute, vaultId: String?) {
        _route = State(initialValue: route)
        self.vaultId = vaultId
    }

    package var body: some View {
        NavigationStack {
            Group {
                switch route {
                case .menu: AddMenu(route: $route)
                case .scan: ScannerView(route: $route)
                case .manual: ManualEntryView(vaultId: vaultId)
                case .review(let uri): ReviewView(link: SetupLink(uri), vaultId: vaultId)
                case .importFlow:
                    ImportSourceView(
                        vaultId: vaultId,
                        inSheet: true,
                        onScanQR: { route = .scan },
                        onClose: { dismiss() },
                        onFinishToCodes: { dismiss() }
                    )
                }
            }
            .background(Palette.canvas.ignoresSafeArea())
        }
        .presentationDetents(route.id == "menu" ? [.medium, .large] : [.large])
    }
}

struct AddMenu: View {
    @Binding var route: AddRoute
    @State private var error: String?

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                Text("Add an account").textStyle(.title2).foregroundStyle(Palette.textPrimary).padding(.vertical, Space.s3)
                Button { route = .scan } label: { ListRow(systemImage: "qrcode.viewfinder", title: "Scan a QR code", chevron: false) }
                RowDivider()
                Button { route = .manual } label: { ListRow(systemImage: "key", title: "Enter a setup key", chevron: false) }
                    .accessibilityIdentifier("enter-setup-key")
                RowDivider()
                HStack {
                    ListRow(systemImage: "doc.on.clipboard", title: "Use a copied setup link", chevron: false)
                    PasteButton(payloadType: String.self) { strings in
                        let text = strings.first ?? ""
                        Task { @MainActor in
                            if SetupLink(text) != nil {
                                let change = UIPasteboard.general.changeCount
                                route = .review(text)
                                if UIPasteboard.general.changeCount == change {
                                    UIPasteboard.general.items = []
                                }
                            } else {
                                error = Messages.notSetupLink
                            }
                        }
                    }
                    .labelStyle(.titleOnly)
                    .buttonBorderShape(.capsule)
                    .tint(Color(uiColor: UIColor(rgb: 0x08695F)))
                    .foregroundStyle(.white)
                    .padding(.trailing, Space.s4)
                }
                if let error {
                    InlineError(text: error).padding(.horizontal, Space.s4).padding(.top, Space.s2)
                }
                RowDivider()
                Button { route = .importFlow } label: {
                    ListRow(systemImage: "square.and.arrow.down", title: "Import from another app", chevron: false)
                }
                .accessibilityIdentifier("import-from-app")
                Spacer()
            }
            .buttonStyle(.plain)
            .padding(.horizontal, Space.s4)
        }
        .toolbar(.hidden, for: .navigationBar)
    }
}

struct ManualEntryView: View {
    let vaultId: String?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var service = ""
    @State private var account = ""
    @State private var secret = ""
    @State private var counter = false
    @State private var digits: UInt8 = 6
    @State private var period: UInt32 = 30
    @State private var algorithm: OtpAlgorithm = .sha1
    @State private var vault: VaultView?
    @State private var folder: FolderView?
    @State private var keyError: String?
    @State private var accountError: String?
    @State private var choosingPlace = false
    @State private var advanced = false
    @State private var outcome: AddOutcome?

    var body: some View {
        let data = VaultData.load(model.store)
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                TextInput(label: "Service", text: $service, placeholder: "GitHub", invalid: accountError == Messages.badAccountText).accessibilityIdentifier("service")
                TextInput(label: "Account", text: $account, placeholder: "you@example.com", invalid: accountError != nil && accountError != Messages.keyUpdateHeld, content: .username)
                    .accessibilityIdentifier("account")
                if let accountError { InlineError(text: accountError) }
                VStack(alignment: .leading, spacing: Space.s1) {
                    TextInput(label: "Setup key", text: $secret, placeholder: "JBSW Y3DP EHPK 3PXP", mono: true, invalid: keyError != nil)
                        .accessibilityIdentifier("setup-key")
                    if let keyError {
                        InlineError(text: keyError)
                    } else {
                        Text("The site shows this near its QR code, often behind \"Can't scan?\".").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    }
                }
                placeRow(data)
                SectionLabel(text: "Advanced")
                Card {
                    Button { advanced = true } label: {
                        ListRow(systemImage: nil, title: counter ? "Counter-based code" : "Time-based code", detail: advancedSummary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(Space.s4)
        }
        .safeAreaInset(edge: .bottom) {
            Button("Add account") { add(data, allowSeedSwap: false) }
                .astraButton(.primary)
                .disabled(secret.isEmpty)
                .padding(Space.s4)
                .background(Palette.canvas)
                .accessibilityIdentifier("add")
        }
        .navigationTitle("Enter a setup key")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { CloseButton() }
        .sheet(isPresented: $choosingPlace) { PlaceSheet(data: data, vault: $vault, folder: $folder) }
        .sheet(isPresented: $advanced) { AdvancedSheet(counter: $counter, digits: $digits, period: $period, algorithm: $algorithm) }
        .addOutcome($outcome)
        .onAppear { if vault == nil { vault = vaultId.flatMap(data.vault) ?? data.personal } }
    }

    private var advancedSummary: String {
        let name: String
        switch algorithm {
        case .sha1: name = "SHA-1"
        case .sha256: name = "SHA-256"
        case .sha512: name = "SHA-512"
        }
        return counter ? "\(digits) digits, \(name)" : "\(digits) digits, \(period) seconds, \(name)"
    }

    private func placeRow(_ data: VaultData) -> some View {
        VStack(alignment: .leading, spacing: Space.s1) {
            SectionLabel(text: "Save to")
            Card {
                Button { choosingPlace = true } label: {
                    ListRow(systemImage: "person", title: vault?.name ?? "", detail: folder?.name)
                }
                .buttonStyle(.plain)
            }
        }
    }

    private func add(_ data: VaultData, allowSeedSwap: Bool) {
        keyError = nil
        accountError = nil
        guard let vault else { return }
        switch AccountAddition.manual(
            store: model.store,
            vaultId: vault.id,
            service: service,
            account: account,
            secret: secret,
            counter: counter,
            digits: digits,
            period: period,
            algorithm: algorithm,
            allowSeedSwap: allowSeedSwap
        ) {
        case .completed(let result, let name):
            outcome = model.handle(result, name: name, vault: vault, folder: folder, data: data) {
                add(data, allowSeedSwap: true)
            }
            if case .added = result { dismiss() }
        case .accountError(let message):
            accountError = message
        case .keyError(let message):
            keyError = message
        }
    }
}

struct ReviewView: View {
    let link: SetupLink?
    let vaultId: String?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var service = ""
    @State private var account = ""
    @State private var vault: VaultView?
    @State private var folder: FolderView?
    @State private var choosingPlace = false
    @State private var error: String?
    @State private var outcome: AddOutcome?

    var body: some View {
        let data = VaultData.load(model.store)
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                if let link {
                    HStack(spacing: Space.s3) {
                        Monogram(title: service.isEmpty ? account : service, size: Size.monogramDetail)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(service.isEmpty ? account : service).textStyle(.headline).foregroundStyle(Palette.textPrimary)
                            if !service.isEmpty { Text(account).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary) }
                        }
                    }
                    .accessibilityElement(children: .combine)
                    TextInput(label: "Name", text: $service, invalid: error == Messages.badAccountText)
                    TextInput(label: "Account", text: $account, invalid: error == Messages.noAccount || error == Messages.badAccountText)
                    if let error { InlineError(text: error) }
                    SectionLabel(text: "Save to")
                    Card {
                        Button { choosingPlace = true } label: { ListRow(systemImage: "person", title: vault?.name ?? "", detail: folder?.name) }
                            .buttonStyle(.plain)
                    }
                    SectionLabel(text: "Details")
                    Card {
                        let lines = link.details.split(separator: "\n").map(String.init)
                        ListRow(systemImage: nil, title: lines[0], detail: lines[1], chevron: false)
                    }
                } else {
                    InlineError(text: Messages.notSetupCode)
                }
            }
            .padding(Space.s4)
        }
        .safeAreaInset(edge: .bottom) {
            if link != nil {
                Button("Add account") { add(data, allowSeedSwap: false) }
                    .astraButton(.primary)
                    .padding(Space.s4)
                    .background(Palette.canvas)
            }
        }
        .navigationTitle("Add this account?")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar { CloseButton() }
        .sheet(isPresented: $choosingPlace) { PlaceSheet(data: data, vault: $vault, folder: $folder) }
        .addOutcome($outcome)
        .onAppear {
            service = link?.issuer ?? ""
            account = link?.label ?? ""
            if vault == nil { vault = vaultId.flatMap(data.vault) ?? data.personal }
        }
    }

    private func add(_ data: VaultData, allowSeedSwap: Bool) {
        error = nil
        guard let link, let vault else { return }
        switch AccountAddition.review(
            store: model.store,
            vaultId: vault.id,
            link: link,
            service: service,
            account: account,
            allowSeedSwap: allowSeedSwap
        ) {
        case .completed(let result, let name):
            outcome = model.handle(result, name: name, vault: vault, folder: folder, data: data) {
                add(data, allowSeedSwap: true)
            }
            if case .added = result { dismiss() }
        case .error(let message):
            error = message
        }
    }
}

enum ManualAddAttempt {
    case completed(AddResult, name: String)
    case accountError(String)
    case keyError(String)
}

enum ReviewAddAttempt {
    case completed(AddResult, name: String)
    case error(String)
}

enum AccountAddition {
    static func manual(
        store: AstraStore,
        vaultId: String,
        service: String,
        account: String,
        secret: String,
        counter: Bool,
        digits: UInt8,
        period: UInt32,
        algorithm: OtpAlgorithm,
        allowSeedSwap: Bool
    ) -> ManualAddAttempt {
        let label = account.trimmingCharacters(in: .whitespaces)
        guard !label.isEmpty else {
            return .accountError(Messages.noAccount)
        }
        let issuer = service.trimmingCharacters(in: .whitespaces)
        let entry = ManualEntry(
            issuer: issuer.isEmpty ? nil : issuer,
            label: label,
            kind: counter ? .hotp(counter: 0) : .totp(periodSeconds: period),
            algorithm: algorithm,
            digits: digits
        )
        do {
            let result = try store.addManual(
                vaultId: vaultId,
                entry: entry,
                secretBase32: Data(secret.uppercased().utf8),
                allowSeedSwap: allowSeedSwap
            )
            let name = [entry.issuer, entry.label].compactMap { $0 }.joined(separator: " · ")
            return .completed(result, name: name)
        } catch AstraError.InvalidInput {
            return .accountError(Messages.badAccountText)
        } catch AstraError.RotationRequired {
            return .accountError(Messages.keyUpdateHeld)
        } catch AstraError.Busy {
            return .accountError(Messages.syncBusy)
        } catch {
            return .keyError(Messages.invalidKey)
        }
    }

    static func review(
        store: AstraStore,
        vaultId: String,
        link: SetupLink,
        service: String,
        account: String,
        allowSeedSwap: Bool
    ) -> ReviewAddAttempt {
        let label = account.trimmingCharacters(in: .whitespaces)
        guard !label.isEmpty else {
            return .error(Messages.noAccount)
        }
        let issuer = service.trimmingCharacters(in: .whitespaces)
        do {
            let result = try store.addFromUriWithNames(
                vaultId: vaultId,
                uri: Data(link.uri.utf8),
                issuer: issuer.isEmpty ? nil : issuer,
                label: label,
                allowSeedSwap: allowSeedSwap
            )
            let name = [issuer.isEmpty ? nil : issuer, label].compactMap { $0 }.joined(separator: " · ")
            return .completed(result, name: name)
        } catch AstraError.InvalidInput {
            return .error(Messages.badAccountText)
        } catch {
            return .error(Messages.failure(error, otherwise: Messages.notSetupCode))
        }
    }
}

extension AppModel {
    func handle(_ result: AddResult, name: String, vault: VaultView, folder: FolderView?, data: VaultData, retry: @escaping () -> Void) -> AddOutcome? {
        switch result {
        case .added(let id):
            let placedFolder: String?
            if let folder {
                do {
                    try store.moveEntryToFolder(vaultId: vault.id, entryId: id, folderId: folder.id)
                    placedFolder = folder.name
                } catch {
                    placedFolder = nil
                }
            } else {
                placedFolder = nil
            }
            wrote()
            show(Messages.added(name.components(separatedBy: " · ").first ?? name, to: AccountText.place(vault: vault.name, folder: placedFolder)))
            return nil
        case .duplicate(let existing):
            let found = (data.entries[vault.id] ?? []).first { $0.id == existing.entryId } ?? data.trash.first { $0.id == existing.entryId }
            if existing.inTrash {
                return .inTrash(name, found)
            }
            return .duplicate(name, found.map(data.place(of:)) ?? vault.name)
        case .possibleSeedSwap(let existing):
            if let match = existing.first(where: \.inTrash) {
                return .seedSwap(name, "", trashed: data.trash.first { $0.id == match.entryId }, retry: retry)
            }
            let found = existing.first.flatMap { match in (data.entries[vault.id] ?? []).first { $0.id == match.entryId } }
            return .seedSwap(name, found.map(data.place(of:)) ?? vault.name, trashed: nil, retry: retry)
        }
    }
}

private struct AddOutcomeAlert: ViewModifier {
    @Binding var outcome: AddOutcome?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss

    func body(content: Content) -> some View {
        content.alert(title, isPresented: Binding(get: { outcome != nil }, set: { if !$0 { outcome = nil } }), presenting: outcome) { outcome in
            switch outcome {
            case .duplicate:
                Button("OK", role: .cancel) {}
            case .inTrash(_, let entry):
                if let entry {
                    Button("Restore it") {
                        let data = VaultData.load(model.store)
                        model.restore(entry, place: data.place(of: entry))
                        dismiss()
                    }
                }
                Button("Cancel", role: .cancel) {}
            case .seedSwap(_, _, let trashed, let retry):
                if let trashed {
                    Button("Restore the one in Trash") {
                        model.restore(trashed, place: VaultData.load(model.store).place(of: trashed))
                        dismiss()
                    }
                }
                Button("Add as a second account", action: retry)
                Button("Don't add it", role: .cancel) {}
            }
        } message: { outcome in
            switch outcome {
            case .duplicate(let name, let place):
                Text(Messages.duplicate(name, place: place))
            case .inTrash(let name, let entry):
                Text(Messages.duplicateInTrash(name) + (entry.map { "\n\nRestore it to \(VaultData.load(model.store).place(of: $0)) to use it again." } ?? ""))
            case .seedSwap(let name, let place, let trashed, _):
                Text("\(trashed == nil ? "\(name) is already in \(place)" : "\(name) is in Trash"), with a different setup key.\n\nIf you just set up two-step sign-in on \(name.components(separatedBy: " · ").first ?? name) again, add this one and delete the old one. If you didn't, don't add it.")
            }
        }
    }

    private var title: String {
        switch outcome {
        case .some(.inTrash): "This account is in Trash"
        case .some(.seedSwap): "Same account, different key"
        default: "Already in Astra"
        }
    }
}

extension View {
    func addOutcome(_ outcome: Binding<AddOutcome?>) -> some View {
        modifier(AddOutcomeAlert(outcome: outcome))
    }
}

struct PlaceSheet: View {
    let data: VaultData
    @Binding var vault: VaultView?
    @Binding var folder: FolderView?
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            ScrollView {
                PlacePicker(data: data, current: nil, vault: $vault, folder: $folder).padding(Space.s4)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Save to")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } } }
        }
    }
}

struct AdvancedSheet: View {
    @Binding var counter: Bool
    @Binding var digits: UInt8
    @Binding var period: UInt32
    @Binding var algorithm: OtpAlgorithm
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            Form {
                Picker("Code type", selection: $counter) {
                    Text("Time-based").tag(false)
                    Text("Counter-based").tag(true)
                }
                Picker("Digits", selection: $digits) {
                    ForEach([UInt8(6), 7, 8], id: \.self) { Text("\($0)").tag($0) }
                }
                if !counter {
                    Picker("New code every", selection: $period) {
                        Text("30 seconds").tag(UInt32(30))
                        Text("60 seconds").tag(UInt32(60))
                    }
                }
                Picker("Algorithm", selection: $algorithm) {
                    Text("SHA-1").tag(OtpAlgorithm.sha1)
                    Text("SHA-256").tag(OtpAlgorithm.sha256)
                    Text("SHA-512").tag(OtpAlgorithm.sha512)
                }
            }
            .scrollContentBackground(.hidden)
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Advanced")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Done") { dismiss() } } }
        }
        .tint(Palette.accent)
    }
}

package struct PlacePicker: View {
    let data: VaultData
    let current: (vault: String, folder: String?)?
    @Binding var vault: VaultView?
    @Binding var folder: FolderView?

    package init(data: VaultData, current: (vault: String, folder: String?)?, vault: Binding<VaultView?>, folder: Binding<FolderView?>) {
        self.data = data
        self.current = current
        _vault = vault
        _folder = folder
    }

    package var body: some View {
        VStack(alignment: .leading, spacing: 0) {
            SectionLabel(text: "Your vaults").padding(.bottom, Space.s1)
            ForEach(data.vaults, id: \.id) { item in
                HStack(spacing: Space.s2) {
                    Image(systemName: "person").accessibilityHidden(true)
                    Text(item.name).textStyle(.label)
                }
                .foregroundStyle(Palette.textPrimary)
                .frame(minHeight: Size.folderHeader)
                .accessibilityAddTraits(.isHeader)
                option(item, nil, depth: 0)
                ForEach(data.topFolders(in: item.id), id: \.id) { top in
                    option(item, top, depth: 0)
                    ForEach(data.children(of: top), id: \.id) { child in
                        option(item, child, depth: 1)
                    }
                }
            }
        }
    }

    private func option(_ item: VaultView, _ choice: FolderView?, depth: Int) -> some View {
        let chosen = vault?.id == item.id && folder?.id == choice?.id
        let isCurrent = current?.vault == item.id && current?.folder == choice?.id
        return Button {
            vault = item
            folder = choice
        } label: {
            HStack(spacing: Space.s2) {
                Text(choice?.name ?? "No folder").textStyle(.body).foregroundStyle(Palette.textPrimary)
                if isCurrent {
                    Text("Current").textStyle(.caption).foregroundStyle(Palette.textSecondary)
                }
                Spacer()
                if chosen {
                    Image(systemName: "checkmark").foregroundStyle(Palette.accent)
                }
            }
            .padding(.leading, Space.s6 + CGFloat(depth) * Space.s6)
            .padding(.trailing, Space.s3)
            .frame(minHeight: Size.control)
            .background(chosen ? Palette.selected : .clear, in: RoundedRectangle(cornerRadius: Radius.md))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("\(item.name), \(choice?.name ?? "No folder")\(isCurrent ? ", current" : "")")
        .accessibilityAddTraits(chosen ? .isSelected : [])
    }
}
