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

package enum DemoImport {
    package static var enabled: Bool {
        ProcessInfo.processInfo.arguments.contains("-astra-import-demo")
    }

    static let services = [
        "GitHub", "Discord", "Cloudflare", "Dropbox", "Reddit", "Twitch", "PayPal", "Coinbase",
        "Bitwarden", "Proton", "Google", "Twitter", "Epic Games", "Namecheap", "Hetzner", "npm",
        "GitLab", "Docker", "DigitalOcean", "Figma", "Notion", "Nordwind VPN", "Calder Works", "Steam",
    ]

    package static func file() throws -> URL {
        let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")
        let entries = services.enumerated().map { index, service -> [String: Any] in
            let secret = String((0..<16).map { alphabet[(index * 7 + $0 * 3) % 32] })
            let issuer = service.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? service
            return [
                "id": "demo-\(index)",
                "content": [
                    "uri": "otpauth://totp/\(issuer):mira-okafor?secret=\(secret)&issuer=\(issuer)",
                    "entry_type": "Totp",
                    "name": "mira-okafor",
                ],
            ]
        }
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("proton-authenticator-demo.json")
        try JSONSerialization.data(withJSONObject: ["version": 1, "entries": entries]).write(to: url)
        return url
    }
}
#endif
