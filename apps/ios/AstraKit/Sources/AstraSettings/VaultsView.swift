import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI

struct VaultsView: View {
    @EnvironmentObject private var model: AppModel
    @State private var creating = false

    var body: some View {
        let data = VaultData.load(model.store)
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s3) {
                SectionLabel(text: "Your vaults")
                Card {
                    ForEach(Array(data.vaults.enumerated()), id: \.element.id) { index, vault in
                        if index > 0 { RowDivider() }
                        NavigationLink { VaultDetailView(vaultId: vault.id) } label: {
                            ListRow(systemImage: "person", title: vault.name, detail: "\(Messages.accounts((data.entries[vault.id] ?? []).count)) · only you\(vault.personal ? " · Default" : "")")
                        }
                        .buttonStyle(.plain)
                    }
                }
                if model.syncStatus?.registered == true {
                    InfoBox(title: Messages.vaultsWhileSynced)
                } else {
                    Text("A vault you create is private whatever it is called.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    Button { creating = true } label: { Label("New vault", systemImage: "plus") }.astraButton(.secondary)
                }
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Vaults")
        .navigationBarTitleDisplayMode(.inline)
        .sheet(isPresented: $creating) { NewVaultSheet() }
    }
}

struct NewVaultSheet: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: Space.s4) {
                TextInput(label: "Name", text: $name, invalid: error != nil)
                if let error { InlineError(text: error) }
                InfoBox(systemImage: "person", title: "Only you can open this vault", text: "Naming it after a company doesn't share it with them.")
                Spacer()
                Button("Create vault") {
                    let trimmed = name.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty else { return }
                    do {
                        _ = try model.store.createVault(name: trimmed)
                        model.wrote()
                        model.show(Messages.vaultCreated(trimmed))
                        dismiss()
                    } catch AstraError.NotAllowed where model.syncStatus?.registered == true {
                        self.error = Messages.vaultsWhileSynced
                    } catch {
                        self.error = Messages.failure(error, otherwise: Messages.badName)
                    }
                }
                .astraButton(.primary)
                .disabled(name.trimmingCharacters(in: .whitespaces).isEmpty)
            }
            .padding(Space.s4)
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("New vault")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { CloseButton() }
        }
    }
}

struct VaultDetailView: View {
    let vaultId: String
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var newFolder: FolderTarget?
    @State private var renaming: FolderView?
    @State private var deletingFolder: FolderView?
    @State private var deletingVault = false

    var body: some View {
        let data = VaultData.load(model.store)
        Group {
            if let vault = data.vault(vaultId) {
                ScrollView {
                    VStack(alignment: .leading, spacing: Space.s3) {
                        InfoBox(systemImage: "person", title: "Your vault · \(Messages.accounts((data.entries[vault.id] ?? []).count))", text: "Only you can open it. Naming it after a company doesn't share it with them.")
                        SectionLabel(text: "Folders").padding(.top, Space.s2)
                        if !data.topFolders(in: vault.id).isEmpty {
                            Card {
                                ForEach(Array(data.topFolders(in: vault.id).enumerated()), id: \.element.id) { index, folder in
                                    if index > 0 { RowDivider() }
                                    folderRow(folder, data: data, depth: 0)
                                    ForEach(data.children(of: folder), id: \.id) { child in
                                        RowDivider()
                                        folderRow(child, data: data, depth: 1)
                                    }
                                }
                            }
                        }
                        Button { newFolder = FolderTarget(parent: nil) } label: { Label("New folder", systemImage: "folder.badge.plus") }.astraButton(.secondary)
                        if !vault.personal {
                            if model.syncStatus?.registered == true {
                                InfoBox(title: Messages.vaultsWhileSynced)
                            } else {
                                Button("Delete vault") { deletingVault = true }.astraButton(.textDanger)
                            }
                        }
                    }
                    .padding(Space.s4)
                }
                .navigationTitle(vault.name)
                .sheet(item: $newFolder) { target in
                    NewFolderSheet(vault: vault, parent: target.parent)
                }
                .sheet(item: $renaming) { RenameFolderSheet(folder: $0) }
                .alert(deletingFolder.map { "Delete \($0.name)?" } ?? "", isPresented: Binding(get: { deletingFolder != nil }, set: { if !$0 { deletingFolder = nil } }), presenting: deletingFolder) { folder in
                    Button("Cancel", role: .cancel) {}
                    Button("Delete folder", role: .destructive) { delete(folder, data: data) }
                } message: { folder in
                    Text(deleteFolderText(folder, data: data))
                }
                .sheet(isPresented: $deletingVault) { DeleteVaultSheet(vault: vault, count: (data.entries[vault.id] ?? []).count) { dismiss() } }
            }
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationBarTitleDisplayMode(.inline)
    }

    private func folderRow(_ folder: FolderView, data: VaultData, depth: Int) -> some View {
        HStack {
            ListRow(systemImage: "folder", title: folder.name, detail: Messages.accounts(data.count(in: folder)), chevron: false)
                .padding(.leading, CGFloat(depth) * Space.s6)
            Menu {
                if folder.parentId == nil {
                    Button { newFolder = FolderTarget(parent: folder) } label: { Label("New folder inside", systemImage: "folder.badge.plus") }
                }
                Button { renaming = folder } label: { Label("Rename", systemImage: "pencil") }
                Button(role: .destructive) { deletingFolder = folder } label: { Label("Delete folder", systemImage: "trash") }
            } label: {
                Image(systemName: "ellipsis").frame(width: Size.touch, height: Size.touch).foregroundStyle(Palette.textSecondary)
            }
            .accessibilityLabel("More actions for \(folder.name)")
        }
    }

    private func deleteFolderText(_ folder: FolderView, data: VaultData) -> String {
        let accounts = data.entries(in: folder.vaultId, folder: folder.id).count
        let vault = data.vault(folder.vaultId)?.name ?? ""
        var parts = [accounts == 0 ? "It has no accounts." : "Its \(Messages.accounts(accounts)) stay in \(vault) with no folder."]
        let children = data.children(of: folder).map(\.name)
        if children.count == 1 {
            parts.append("The folder inside it, \(children[0]), moves to the top level.")
        } else if children.count > 1 {
            parts.append("The folders inside it move to the top level.")
        }
        parts.append("Nothing goes to Trash.")
        return parts.joined(separator: " ")
    }

    private func delete(_ folder: FolderView, data: VaultData) {
        let accounts = data.entries(in: folder.vaultId, folder: folder.id).count
        do {
            try model.store.deleteFolder(vaultId: folder.vaultId, folderId: folder.id)
            model.wrote()
            model.show(Messages.folderDeleted(folder.name, accounts: accounts, vault: data.vault(folder.vaultId)?.name ?? ""))
        } catch {
            model.show(Messages.failure(error, otherwise: Messages.folderFailed), failure: true)
        }
    }
}

private struct FolderTarget: Identifiable {
    let parent: FolderView?
    var id: String { parent?.id ?? "top" }
}

struct NewFolderSheet: View {
    let vault: VaultView
    @State var parent: FolderView?
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        let tops = VaultData.load(model.store).topFolders(in: vault.id)
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: Space.s4) {
                    TextInput(label: "Name", text: $name, invalid: error != nil)
                    if let error { InlineError(text: error) }
                    if !tops.isEmpty {
                        SectionLabel(text: "Where in \(vault.name)")
                        VStack(spacing: 0) {
                            radio("Top level", selected: parent == nil) { parent = nil }
                            ForEach(tops, id: \.id) { folder in
                                radio("Inside \(folder.name)", selected: parent?.id == folder.id) { parent = folder }
                            }
                        }
                        Text("A folder can sit inside one other folder, no deeper.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    }
                    Button("Create folder") { create() }.astraButton(.primary)
                }
                .padding(Space.s4)
            }
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("New folder")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Cancel") { dismiss() } } }
        }
    }

    private func radio(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: Space.s3) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle").foregroundStyle(selected ? Palette.accent : Palette.borderControl)
                Text(title).textStyle(.body).foregroundStyle(Palette.textPrimary)
                Spacer()
            }
            .frame(minHeight: Size.touch)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    private func create() {
        let trimmed = name.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else {
            error = Messages.noFolderName
            return
        }
        do {
            _ = try model.store.createFolder(vaultId: vault.id, name: trimmed, parentId: parent?.id)
            model.wrote()
            model.show(Messages.folderAdded(trimmed, place: AccountText.place(vault: vault.name, folder: parent?.name)))
            dismiss()
        } catch AstraError.InvalidInput {
            error = Messages.badName
        } catch {
            self.error = Messages.failure(error, otherwise: Messages.folderFailed)
        }
    }
}

struct RenameFolderSheet: View {
    let folder: FolderView
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var name = ""
    @State private var error: String?

    var body: some View {
        NavigationStack {
            VStack(alignment: .leading, spacing: Space.s4) {
                TextInput(label: "Name", text: $name, invalid: error != nil)
                if let error { InlineError(text: error) }
                Spacer()
                Button("Save") {
                    let trimmed = name.trimmingCharacters(in: .whitespaces)
                    guard !trimmed.isEmpty else {
                        error = Messages.noFolderName
                        return
                    }
                    do {
                        try model.store.renameFolder(vaultId: folder.vaultId, folderId: folder.id, name: trimmed)
                        model.wrote()
                        model.show(Messages.folderRenamed(folder.name, to: trimmed))
                        dismiss()
                    } catch {
                        self.error = Messages.failure(error, otherwise: Messages.badName)
                    }
                }
                .astraButton(.primary)
            }
            .padding(Space.s4)
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Rename folder")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .topBarTrailing) { Button("Cancel") { dismiss() } } }
        }
        .onAppear { name = folder.name }
        .presentationDetents([.medium, .large])
    }
}

struct DeleteVaultSheet: View {
    let vault: VaultView
    let count: Int
    let deleted: () -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var toTrash = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text("Delete \(vault.name)?").textStyle(.title2).foregroundStyle(Palette.textPrimary).accessibilityAddTraits(.isHeader)
                if count == 0 {
                    Text("It has no accounts.").textStyle(.body).foregroundStyle(Palette.textSecondary)
                } else {
                    Text("Choose what happens to its \(Messages.accounts(count)).").textStyle(.body).foregroundStyle(Palette.textSecondary)
                    VStack(spacing: 0) {
                        option("Move them to Personal", selected: !toTrash) { toTrash = false }
                        option("Move them to Trash", selected: toTrash) { toTrash = true }
                    }
                    Text("From Trash they restore to Personal, because \(vault.name) will be gone.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                }
                HStack(spacing: Space.s3) {
                    Button("Cancel") { dismiss() }.astraButton(.secondary)
                    Button("Delete vault") { delete() }.astraButton(.danger)
                }
            }
            .padding(Space.s6)
        }
        .presentationDetents([.medium, .large])
        .background(Palette.raised.ignoresSafeArea())
    }

    private func delete() {
        do {
            try model.store.deleteVault(vaultId: vault.id, entriesToTrash: toTrash)
            model.wrote()
            model.show(Messages.vaultDeleted(vault.name, accounts: count, toTrash: toTrash))
            dismiss()
            deleted()
        } catch AstraError.NotAllowed where model.syncStatus?.registered == true {
            model.show(Messages.vaultsWhileSynced, failure: true)
            dismiss()
        } catch {
            model.show(Messages.failure(error, otherwise: Messages.vaultDeleteFailed(vault.name)), failure: true)
            dismiss()
        }
    }

    private func option(_ title: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: Space.s3) {
                Image(systemName: selected ? "largecircle.fill.circle" : "circle").foregroundStyle(selected ? Palette.accent : Palette.borderControl)
                Text(title).textStyle(.body).foregroundStyle(Palette.textPrimary)
                Spacer()
            }
            .frame(minHeight: Size.control)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }
}

struct TrashView: View {
    @EnvironmentObject private var model: AppModel
    @State private var deleting: EntryView?

    var body: some View {
        let data = VaultData.load(model.store)
        ScrollView {
            VStack(alignment: .leading, spacing: 0) {
                if data.trash.isEmpty {
                    VStack(alignment: .leading, spacing: Space.s1) {
                        Text("Trash is empty.").textStyle(.headline).foregroundStyle(Palette.textPrimary)
                        Text("Accounts you move to Trash stay here until you restore them. Astra never empties Trash by itself.")
                            .textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                    }
                } else {
                    InfoBox(title: "Accounts in Trash make no codes", text: "Restore one to use it again. Astra never empties Trash by itself.")
                        .padding(.bottom, Space.s3)
                    ForEach(data.trash, id: \.id) { entry in
                        let place = data.place(of: entry)
                        HStack(spacing: Space.s3) {
                            Monogram(title: AccountText.title(entry))
                            VStack(alignment: .leading, spacing: 2) {
                                Text(AccountText.title(entry)).textStyle(.headline).foregroundStyle(Palette.textPrimary)
                                if let subtitle = AccountText.subtitle(entry) {
                                    Text(subtitle).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                                }
                                Label(place, systemImage: "person").textStyle(.caption).foregroundStyle(Palette.textSecondary)
                            }
                            Spacer()
                            Button("Restore") { model.restore(entry, place: place) }
                                .astraButton(.text, compact: true)
                                .accessibilityLabel("Restore \(AccountText.title(entry))")
                        }
                        .frame(minHeight: Size.rowWithLocation)
                        .contentShape(Rectangle())
                        .contextMenu {
                            Button { model.restore(entry, place: place) } label: { Label("Restore", systemImage: "arrow.uturn.backward") }
                            Button(role: .destructive) { deleting = entry } label: { Label("Delete forever", systemImage: "trash") }
                        }
                        .accessibilityElement(children: .combine)
                        .accessibilityActions {
                            Button("Restore") { model.restore(entry, place: place) }
                            Button("Delete forever") { deleting = entry }
                        }
                        RowDivider()
                    }
                }
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Trash")
        .navigationBarTitleDisplayMode(.inline)
        .alert(deleting.map { "Delete \(AccountText.title($0)) forever?" } ?? "", isPresented: Binding(get: { deleting != nil }, set: { if !$0 { deleting = nil } }), presenting: deleting) { entry in
            Button("Cancel", role: .cancel) {}
            Button("Delete forever", role: .destructive) { model.deleteForever(entry) }
        } message: { _ in
            Text(model.syncStatus?.registered == true
                 ? "Astra deletes the setup key from this vault and syncs the deletion when your devices connect. If the account was edited on another device before it received the deletion, it can reappear."
                 : "This can't be undone. Astra deletes the setup key from this vault.")
        }
    }
}
