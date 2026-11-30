import Foundation

struct VaultData {
    var vaults: [VaultView] = []
    var folders: [String: [FolderView]] = [:]
    var entries: [String: [EntryView]] = [:]
    var favourites: [EntryView] = []
    var trash: [EntryView] = []

    var count: Int {
        entries.values.reduce(0) { $0 + $1.count }
    }

    var personal: VaultView? {
        vaults.first(where: \.personal)
    }

    func vault(_ id: String) -> VaultView? {
        vaults.first { $0.id == id }
    }

    func folder(_ id: String?, in vault: String) -> FolderView? {
        guard let id else { return nil }
        return folders[vault]?.first { $0.id == id }
    }

    func place(of entry: EntryView) -> String {
        AccountText.place(vault: entry.vaultName, folder: folder(entry.folderId, in: entry.vaultId)?.name)
    }

    func topFolders(in vault: String) -> [FolderView] {
        (folders[vault] ?? []).filter { $0.parentId == nil }
    }

    func children(of folder: FolderView) -> [FolderView] {
        (folders[folder.vaultId] ?? []).filter { $0.parentId == folder.id }
    }

    func entries(in vault: String, folder: String?) -> [EntryView] {
        (entries[vault] ?? []).filter { $0.folderId == folder }
    }

    func count(in folder: FolderView) -> Int {
        entries(in: folder.vaultId, folder: folder.id).count + children(of: folder).reduce(0) { $0 + count(in: $1) }
    }

    func sameAccountPairs(in vault: String) -> Set<String> {
        let list = entries[vault] ?? []
        var groups: [String: [String]] = [:]
        for entry in list {
            let key = "\(entry.issuer?.trimmingCharacters(in: .whitespaces).lowercased() ?? "")\u{0}\(entry.label.trimmingCharacters(in: .whitespaces).lowercased())"
            groups[key, default: []].append(entry.id)
        }
        return Set(groups.values.filter { $0.count > 1 }.flatMap { $0 })
    }

    static func load(_ store: AstraStore) -> VaultData {
        var data = VaultData()
        data.vaults = (try? store.vaults()) ?? []
        for vault in data.vaults {
            data.folders[vault.id] = (try? store.folders(vaultId: vault.id)) ?? []
            data.entries[vault.id] = (try? store.entries(vaultId: vault.id)) ?? []
        }
        data.favourites = (try? store.favourites()) ?? []
        data.trash = (try? store.trash()) ?? []
        let trashed = Set(data.trash.map(\.id))
        for vault in data.vaults {
            let folders = Set((data.folders[vault.id] ?? []).map(\.id))
            data.entries[vault.id] = data.entries[vault.id]?.filter { !trashed.contains($0.id) }.map { entry in
                var entry = entry
                if let folder = entry.folderId, !folders.contains(folder) { entry.folderId = nil }
                return entry
            }
        }
        return data
    }
}

extension EntryView: Identifiable {}
extension VaultView: Identifiable {}
extension FolderView: Identifiable {}
