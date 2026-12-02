import AstraFFI
import Foundation

package struct VaultData {
    package var vaults: [VaultView] = []
    package var folders: [String: [FolderView]] = [:]
    package var entries: [String: [EntryView]] = [:]
    package var favourites: [EntryView] = []
    package var trash: [EntryView] = []

    package var count: Int {
        entries.values.reduce(0) { $0 + $1.count }
    }

    package var personal: VaultView? {
        vaults.first(where: \.personal)
    }

    package func vault(_ id: String) -> VaultView? {
        vaults.first { $0.id == id }
    }

    package func folder(_ id: String?, in vault: String) -> FolderView? {
        guard let id else { return nil }
        return folders[vault]?.first { $0.id == id }
    }

    package func place(of entry: EntryView) -> String {
        AccountText.place(vault: entry.vaultName, folder: folder(entry.folderId, in: entry.vaultId)?.name)
    }

    package func topFolders(in vault: String) -> [FolderView] {
        (folders[vault] ?? []).filter { $0.parentId == nil }
    }

    package func children(of folder: FolderView) -> [FolderView] {
        (folders[folder.vaultId] ?? []).filter { $0.parentId == folder.id }
    }

    package func entries(in vault: String, folder: String?) -> [EntryView] {
        (entries[vault] ?? []).filter { $0.folderId == folder }
    }

    package func count(in folder: FolderView) -> Int {
        entries(in: folder.vaultId, folder: folder.id).count + children(of: folder).reduce(0) { $0 + count(in: $1) }
    }

    package func sameAccountPairs(in vault: String) -> Set<String> {
        let list = entries[vault] ?? []
        var groups: [String: [String]] = [:]
        for entry in list {
            let key = "\(entry.issuer?.trimmingCharacters(in: .whitespaces).lowercased() ?? "")\u{0}\(entry.label.trimmingCharacters(in: .whitespaces).lowercased())"
            groups[key, default: []].append(entry.id)
        }
        return Set(groups.values.filter { $0.count > 1 }.flatMap { $0 })
    }

    func normalised(_ list: [EntryView]) -> [EntryView] {
        list.map { entry in
            guard let folder = entry.folderId, !(folders[entry.vaultId] ?? []).contains(where: { $0.id == folder }) else { return entry }
            var entry = entry
            entry.folderId = nil
            return entry
        }
    }

    package func search(_ store: AstraStore, query: String, vault: String?) -> [EntryView] {
        let trashed = Set(trash.map(\.id))
        return normalised(((try? store.search(query: query)) ?? []).filter { !trashed.contains($0.id) && (vault == nil || $0.vaultId == vault) })
    }

    package static func load(_ store: AstraStore) -> VaultData {
        var data = VaultData()
        data.vaults = (try? store.vaults()) ?? []
        for vault in data.vaults {
            data.folders[vault.id] = (try? store.folders(vaultId: vault.id)) ?? []
            data.entries[vault.id] = (try? store.entries(vaultId: vault.id)) ?? []
        }
        data.favourites = data.normalised((try? store.favourites()) ?? [])
        data.trash = data.normalised((try? store.trash()) ?? [])
        let trashed = Set(data.trash.map(\.id))
        for vault in data.vaults {
            data.entries[vault.id] = data.normalised((data.entries[vault.id] ?? []).filter { !trashed.contains($0.id) })
        }
        return data
    }
}

extension EntryView: Identifiable {}
extension VaultView: Identifiable {}
extension FolderView: Identifiable {}
