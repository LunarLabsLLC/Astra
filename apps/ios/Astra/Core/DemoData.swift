#if DEBUG
import Foundation

extension AppModel {
    func seedForScreenshots() {
        guard ProcessInfo.processInfo.arguments.contains("-astra-seed"),
              let personal = try? store.vaults().first(where: \.personal) else { return }
        let devTools = try? store.createFolder(vaultId: personal.id, name: "Dev tools", parentId: nil)
        _ = try? store.createFolder(vaultId: personal.id, name: "Money", parentId: nil)
        let calder = try? store.createVault(name: "Calder Works")
        let links: [(String, String?, String?, Bool)] = [
            ("otpauth://totp/GitHub:mira-okafor?secret=JBSWY3DPEHPK3PXP&issuer=GitHub", personal.id, devTools, true),
            ("otpauth://totp/GitLab:mira.okafor?secret=GEZDGNBVGY3TQOJQ&issuer=GitLab", personal.id, devTools, false),
            ("otpauth://totp/Hetzner:ops@scala.gg?secret=MFRGGZDFMZTWQ2LK&issuer=Hetzner&period=60", personal.id, devTools, false),
            ("otpauth://hotp/Nordwind%20VPN:mira?secret=ONSWG4TFORXXEZLU&issuer=Nordwind%20VPN&counter=0", personal.id, devTools, false),
            ("otpauth://totp/npm:calder-ci?secret=NBSWY3DPO5XXE3DE&issuer=npm", calder, nil, false),
            ("otpauth://totp/Namecheap:mira@scala.gg?secret=KRUGKIDROVUWG2ZA&issuer=Namecheap", personal.id, nil, false),
        ]
        var trashed: (String, String)?
        for (uri, vault, folder, favourite) in links {
            guard let vault, case .added(let id)? = try? store.addFromUri(vaultId: vault, uri: Data(uri.utf8), allowSeedSwap: false) else { continue }
            if let folder { try? store.moveEntryToFolder(vaultId: vault, entryId: id, folderId: folder) }
            if favourite { try? store.setFavourite(vaultId: vault, entryId: id, favourite: true) }
            if uri.contains("Namecheap") { trashed = (vault, id) }
        }
        if let trashed { try? store.trashEntry(vaultId: trashed.0, entryId: trashed.1) }
        changed()
    }
}
#endif
