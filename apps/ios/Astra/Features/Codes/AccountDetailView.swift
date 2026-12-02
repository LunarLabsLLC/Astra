import SwiftUI

struct AccountDetailView: View {
    let entryId: String
    let vaultId: String
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var clock: CodeClock
    @Environment(\.dismiss) private var dismiss
    @State private var editing: EntryView?
    @State private var moving: EntryView?
    @State private var trashing: EntryView?
    @State private var editingWebsite: WebsiteSelection?

    var body: some View {
        let data = VaultData.load(model.store)
        Group {
            if let entry = data.entries[vaultId]?.first(where: { $0.id == entryId }) {
                content(entry, data: data)
            } else {
                Color.clear.onAppear { dismiss() }
            }
        }
        .background(Palette.canvas.ignoresSafeArea())
        .sheet(item: $editing) { EditAccountView(entry: $0) }
        .sheet(item: $moving) { MoveSheet(entry: $0) }
        .confirmTrash($trashing)
    }

    private func content(_ entry: EntryView, data: VaultData) -> some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                HStack(spacing: Space.s3) {
                    ServiceIcon(entry: entry, size: Size.monogramDetail)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(AccountText.title(entry)).textStyle(.title2).foregroundStyle(Palette.textPrimary)
                        if let subtitle = AccountText.subtitle(entry) {
                            Text(subtitle).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                        }
                    }
                }
                .accessibilityElement(children: .combine)
                hero(entry)
                Button { model.copy(entry) } label: { Label("Copy code", systemImage: "doc.on.doc") }
                    .astraButton(.primary)
                    .accessibilityIdentifier("copy-code")
                VStack(spacing: 0) {
                    fact("Vault", entry.vaultName)
                    if let folder = data.folder(entry.folderId, in: entry.vaultId) {
                        fact("Folder", folder.name)
                    }
                    fact("New code", AccountText.newCode(entry.kind))
                }
                Card {
                    Button { moving = entry } label: { ListRow(systemImage: "folder", title: "Move to a folder or vault") }
                    RowDivider()
                    Button { editing = entry } label: { ListRow(systemImage: "pencil", title: "Edit name and account") }
                    RowDivider()
                    Button { trashing = entry } label: { ListRow(systemImage: "trash", title: "Move to Trash", tint: Palette.danger, chevron: false) }
                }
                .buttonStyle(.plain)
                SectionLabel(text: "Websites")
                Card {
                    if entry.domains.isEmpty {
                        ListRow(systemImage: "globe", title: "No websites added", chevron: false)
                        RowDivider()
                    } else {
                        ForEach(entry.domains.indices, id: \.self) { index in
                            let hostname = entry.domains[index]
                            Button {
                                editingWebsite = WebsiteSelection(hostname: hostname)
                            } label: {
                                ListRow(systemImage: "globe", title: hostname, verticalPadding: Space.s2)
                            }
                            .accessibilityHint("Edits this website")
                            RowDivider()
                        }
                    }
                    Button {
                        editingWebsite = WebsiteSelection(hostname: nil)
                    } label: {
                        ListRow(systemImage: "plus", title: "Add website")
                    }
                }
                .buttonStyle(.plain)
            }
            .padding(Space.s4)
        }
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button { model.setFavourite(entry, !entry.favourite) } label: {
                    Image(systemName: entry.favourite ? "bookmark.fill" : "bookmark")
                }
                .accessibilityLabel(entry.favourite ? "Remove from Favourites" : "Add to Favourites")
                Menu {
                    Button { moving = entry } label: { Label("Move to a folder or vault", systemImage: "folder") }
                    Button { model.move(entry, by: -1, in: data, favourites: false) } label: { Label("Move up", systemImage: "arrow.up") }
                    Button { model.move(entry, by: 1, in: data, favourites: false) } label: { Label("Move down", systemImage: "arrow.down") }
                    Button { editing = entry } label: { Label("Edit", systemImage: "pencil") }
                    Button(role: .destructive) { trashing = entry } label: { Label("Move to Trash", systemImage: "trash") }
                } label: {
                    Image(systemName: "ellipsis")
                }
                .accessibilityLabel("More actions")
            }
        }
        .navigationBarTitleDisplayMode(.inline)
        .sheet(item: $editingWebsite) {
            EditWebsiteView(entry: entry, previous: $0.hostname)
        }
    }

    @ViewBuilder
    private func hero(_ entry: EntryView) -> some View {
        let code = model.code(for: entry)
        VStack(alignment: .leading, spacing: Space.s2) {
            switch entry.kind {
            case .totp(let period):
                let seconds = Countdown.seconds(at: clock.now, period: period)
                Grid(alignment: .leading, verticalSpacing: Space.s2) {
                    GridRow {
                        CodeDigits(code: code?.code, expiring: seconds <= CodeText.expiringSeconds, style: .codeHero)
                            .accessibilityLabel(code.map { "Code \(CodeText.spoken($0.code)). \(seconds) seconds left" } ?? "")
                    }
                    GridRow {
                        Countdown(period: period, now: clock.now).gridCellUnsizedAxes(.horizontal)
                    }
                }
            case .hotp:
                if let code {
                    Text(CodeText.grouped(code.code)).textStyle(.codeHero).foregroundStyle(Palette.textPrimary)
                        .accessibilityLabel("Code \(CodeText.spoken(code.code))")
                } else {
                    HiddenCode().accessibilityLabel("Code hidden")
                }
                Button("Next code") { model.nextCode(for: entry) }.astraButton(.text, compact: true)
            }
        }
    }

    private func fact(_ label: String, _ value: String) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: Space.s4) {
            Text(label).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary).frame(width: 88, alignment: .leading)
            Text(value).textStyle(.body).foregroundStyle(Palette.textPrimary)
            Spacer(minLength: 0)
        }
        .padding(.vertical, Space.s2)
        .overlay(alignment: .bottom) { Rectangle().fill(Palette.borderSubtle).frame(height: 1) }
        .accessibilityElement(children: .combine)
    }
}

private struct WebsiteSelection: Identifiable {
    let hostname: String?
    var id: String? { hostname }
}

private struct EditWebsiteView: View {
    let entry: EntryView
    let previous: String?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var hostname = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    TextInput(label: "Hostname", text: $hostname, placeholder: "login.example.com", invalid: error != nil)
                        .keyboardType(.URL)
                        .onChange(of: hostname) { error = nil }
                    if let error { InlineError(text: error) }
                    Button("Save") { save(hostname) }.astraButton(.primary)
                    if previous != nil {
                        Button("Remove website", role: .destructive) { save(nil) }.astraButton(.danger)
                    }
                }
                .padding(Space.s4)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle(previous == nil ? "Add website" : "Edit website")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Cancel") { dismiss() }
                }
            }
        }
        .onAppear { hostname = previous ?? "" }
    }

    private func save(_ hostname: String?) {
        do {
            try model.store.editEntry(
                vaultId: entry.vaultId,
                entryId: entry.id,
                change: .website(previous: previous, hostname: hostname)
            )
            model.wrote()
            dismiss()
        } catch AstraError.InvalidWebsite {
            error = "Enter a hostname like login.example.com."
        } catch AstraError.DuplicateWebsite {
            error = "This website is already saved."
        } catch AstraError.TooManyWebsites {
            error = "This account has reached its website limit."
        } catch {
            self.error = "Couldn’t save the website change. Try again."
        }
    }
}

struct EditAccountView: View {
    let entry: EntryView
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var service = ""
    @State private var account = ""
    @State private var custom = ""
    @State private var error: String?
    @State private var choosingFolder = false
    @State private var folder: FolderView?

    var body: some View {
        let data = VaultData.load(model.store)
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    TextInput(label: "Service", text: $service)
                    TextInput(label: "Account", text: $account, invalid: error != nil)
                    TextInput(label: "Custom name, optional", text: $custom, placeholder: "Shown in place of the service")
                    if let error { InlineError(text: error) }
                    if !(data.folders[entry.vaultId] ?? []).isEmpty {
                        SectionLabel(text: "Folder")
                        Card {
                            Button { choosingFolder = true } label: {
                                ListRow(systemImage: "folder", title: folder?.name ?? "No folder", detail: "In \(entry.vaultName)")
                            }
                            .buttonStyle(.plain)
                        }
                    }
                    SectionLabel(text: "Can't be edited")
                    Card {
                        ListRow(systemImage: "lock", title: "Setup key and code settings", detail: AccountText.codeSettings(entry), chevron: false)
                    }
                    Text("To use a new setup key, add the account again.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    Button("Save") { save(data) }.astraButton(.primary).padding(.top, Space.s4)
                }
                .padding(Space.s4)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Edit account")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { dismiss() } label: { Image(systemName: "xmark") }.accessibilityLabel("Close")
                }
            }
            .confirmationDialog("Folder", isPresented: $choosingFolder) {
                Button("No folder") { folder = nil }
                ForEach(data.folders[entry.vaultId] ?? [], id: \.id) { item in
                    Button(item.name) { folder = item }
                }
            }
        }
        .onAppear {
            service = entry.issuer ?? ""
            account = entry.label
            custom = entry.customName ?? ""
            folder = data.folder(entry.folderId, in: entry.vaultId)
        }
    }

    private func save(_ data: VaultData) {
        let trimmed = account.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else {
            error = Messages.noAccount
            return
        }
        let issuer = service.trimmingCharacters(in: .whitespaces)
        let name = custom.trimmingCharacters(in: .whitespaces)
        do {
            if (entry.issuer ?? "") != issuer {
                try model.store.editEntry(vaultId: entry.vaultId, entryId: entry.id, change: .issuer(issuer: issuer.isEmpty ? nil : issuer))
            }
            if entry.label != trimmed {
                try model.store.editEntry(vaultId: entry.vaultId, entryId: entry.id, change: .label(label: trimmed))
            }
            if (entry.customName ?? "") != name {
                try model.store.editEntry(vaultId: entry.vaultId, entryId: entry.id, change: .customName(name: name.isEmpty ? nil : name))
            }
            if entry.folderId != folder?.id {
                try model.store.moveEntryToFolder(vaultId: entry.vaultId, entryId: entry.id, folderId: folder?.id)
            }
            model.wrote()
            dismiss()
        } catch {
            model.wrote()
            self.error = Messages.badAccountText
        }
    }
}

struct PlacePicker: View {
    let data: VaultData
    let current: (vault: String, folder: String?)?
    @Binding var vault: VaultView?
    @Binding var folder: FolderView?

    var body: some View {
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

struct MoveSheet: View {
    let entry: EntryView
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var vault: VaultView?
    @State private var folder: FolderView?

    var body: some View {
        let data = VaultData.load(model.store)
        let unchanged = vault?.id == entry.vaultId && folder?.id == entry.folderId
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    Text("\(entry.label) · now in \(data.place(of: entry))").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    PlacePicker(data: data, current: (entry.vaultId, entry.folderId), vault: $vault, folder: $folder)
                }
                .padding(Space.s4)
            }
            .safeAreaInset(edge: .bottom) {
                Button(vault.map { "Move to \(folder?.name ?? $0.name)" } ?? "Move") {
                    if let vault {
                        model.move(entry, toVault: vault, folder: folder)
                        dismiss()
                    }
                }
                .astraButton(.primary)
                .disabled(vault == nil || unchanged)
                .padding(Space.s4)
                .background(Palette.canvas)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Move \(AccountText.title(entry))")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) { Button("Cancel") { dismiss() } }
            }
        }
        .onAppear {
            vault = data.vault(entry.vaultId)
            folder = data.folder(entry.folderId, in: entry.vaultId)
        }
    }
}
