import AstraFFI
import Foundation

package struct RowAction: Identifiable {
    package let id: String
    package let systemImage: String
    package var destructive = false
    package let perform: () -> Void

    package init(_ title: String, _ systemImage: String, destructive: Bool = false, perform: @escaping () -> Void) {
        id = title
        self.systemImage = systemImage
        self.destructive = destructive
        self.perform = perform
    }
}

extension AppModel {
    package func setFavourite(_ entry: EntryView, _ favourite: Bool) {
        do {
            try store.setFavourite(vaultId: entry.vaultId, entryId: entry.id, favourite: favourite)
        } catch AstraError.RotationRequired {
            show(Messages.keyUpdateHeld, failure: true)
        } catch AstraError.Busy {
            show(Messages.syncBusy, failure: true)
        } catch {}
        wrote()
    }

    package func move(_ entry: EntryView, by offset: Int, in data: VaultData, favourites: Bool) {
        let siblings = favourites ? data.favourites : data.entries(in: entry.vaultId, folder: entry.folderId)
        guard let index = siblings.firstIndex(where: { $0.id == entry.id }) else { return }
        let target = index + offset
        guard siblings.indices.contains(target) else { return }
        do {
            if favourites {
                try store.reorderFavourite(vaultId: entry.vaultId, entryId: entry.id, index: UInt32(target))
            } else {
                let all = data.entries[entry.vaultId] ?? []
                guard let position = all.firstIndex(where: { $0.id == siblings[target].id }) else { return }
                try store.reorderEntry(vaultId: entry.vaultId, entryId: entry.id, index: UInt32(position))
            }
            let place = favourites ? "Favourites" : (data.folder(entry.folderId, in: entry.vaultId)?.name ?? entry.vaultName)
            wrote()
            show(Messages.position(target + 1, of: siblings.count, in: place))
        } catch AstraError.RotationRequired {
            show(Messages.keyUpdateHeld, failure: true)
        } catch AstraError.Busy {
            show(Messages.syncBusy, failure: true)
        } catch {
            wrote()
        }
    }

    package func trash(_ entry: EntryView) {
        do {
            try store.trashEntry(vaultId: entry.vaultId, entryId: entry.id)
            wrote()
            show("\(AccountText.title(entry)) moved to Trash.")
        } catch {
            show(Messages.failure(error, otherwise: "Astra couldn't move \(AccountText.title(entry)) to Trash. Nothing was moved."), failure: true)
        }
    }

    package func restore(_ entry: EntryView, place: String) {
        do {
            try store.restoreEntry(vaultId: entry.vaultId, entryId: entry.id)
            wrote()
            show("\(AccountText.title(entry)) restored to \(place).")
        } catch {
            show(Messages.failure(error, otherwise: "Astra couldn't restore \(AccountText.title(entry)). Nothing was restored."), failure: true)
        }
    }

    package func deleteForever(_ entry: EntryView) {
        do {
            try store.deleteForever(vaultId: entry.vaultId, entryId: entry.id)
            wrote()
            show(Messages.deletedForever(AccountText.title(entry)))
        } catch {
            show(Messages.failure(error, otherwise: "Astra couldn't delete \(AccountText.title(entry)). Nothing was deleted."), failure: true)
        }
    }

    package func move(_ entry: EntryView, toVault vault: VaultView, folder: FolderView?) {
        do {
            if vault.id == entry.vaultId {
                try store.moveEntryToFolder(vaultId: entry.vaultId, entryId: entry.id, folderId: folder?.id)
            } else {
                _ = try store.moveEntryToVault(vaultId: entry.vaultId, entryId: entry.id, targetVaultId: vault.id, targetFolderId: folder?.id)
            }
            wrote()
            show(Messages.moved(AccountText.title(entry), vault: vault.name, folder: folder?.name))
        } catch {
            show(Messages.failure(error, otherwise: Messages.moveFailed(AccountText.title(entry))), failure: true)
        }
    }
}
