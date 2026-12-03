#if DEBUG
import AstraFFI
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

@MainActor
package final class DemoDevices {
    package static let active: DemoDevices? = {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: "-astra-devices-demo") else { return nil }
        return DemoDevices(scenario: arguments.indices.contains(index + 1) ? arguments[index + 1] : "list")
    }()

    private static let thisId = "5c1e0a7d93b24f6e8a10c2d4e6f80a1b"
    private static let laptopId = "9b3f4c2a71d84e05b6a9c3e1f2d40b7c"

    let scenario: String
    private(set) var rotation: RotationStatus
    private(set) var reentry: Bool
    private var devices: [SyncedDevice]

    private init(scenario: String) {
        self.scenario = scenario
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        let day: UInt64 = 86_400_000
        let this = SyncedDevice(deviceId: Self.thisId, thisDevice: true, enrolledMs: now - 3 * day, lastSeenMs: now,
                                label: DeviceLabel(name: "Demo iPhone", platform: "iPhone"))
        devices = scenario == "one" ? [this] : [
            this,
            SyncedDevice(deviceId: Self.laptopId, thisDevice: false, enrolledMs: now - 40 * day, lastSeenMs: now - 600_000,
                         label: DeviceLabel(name: "Linux laptop", platform: "Linux")),
            SyncedDevice(deviceId: "e07a6d1c3b5f4a2896c1d0b7e3f5a842", thisDevice: false, enrolledMs: now - 20 * day,
                         lastSeenMs: now - day - 3_600_000, label: DeviceLabel(name: "Demo iPad", platform: "iPad")),
            SyncedDevice(deviceId: "2d8c5e1f0a4b4c7d9e3f6a1b2c5d8e0f", thisDevice: false, enrolledMs: now - 2 * day, lastSeenMs: nil, label: nil),
        ]
        rotation = scenario == "interrupted" ? .unconfirmed(revokingDeviceId: Self.laptopId) : .idle
        reentry = scenario == "reentry"
    }

    func seed(_ model: DevicesModel) {
        model.refreshRotation()
        if scenario == "revoked" { model.syncFailed(.DeviceRevoked) }
        if scenario == "keys" || scenario == "reentry" { model.syncFailed(.KeyUpdateRequired) }
        if scenario == "reentry" { model.refreshReentry(received: true) }
    }

    func status(_ store: AstraStore) -> SyncStatus {
        let now = UInt64(Date().timeIntervalSince1970 * 1000)
        let vaults = ((try? store.vaults()) ?? []).filter(\.personal)
        return SyncStatus(accountId: "demo", serverUrl: SyncMessages.defaultServer, registered: true,
                          vaults: vaults.map { VaultSyncStatus(vaultId: $0.id, lastSyncedMs: now) })
    }

    func syncedDevices() async throws -> [SyncedDevice] {
        try await Task.sleep(for: .milliseconds(scenario == "loading" ? 60_000 : 600))
        if scenario == "error" { throw AstraError.SyncHttp(status: 503) }
        return devices
    }

    func revoke(_ id: String) async throws {
        try await Task.sleep(for: .seconds(2))
        if scenario == "fail" { throw AstraError.SyncHttp(status: 503) }
        devices.removeAll { $0.deviceId == id }
    }

    func reenter() async throws {
        try await Task.sleep(for: .seconds(1))
        reentry = false
    }

    func continueRotation() async throws {
        try await Task.sleep(for: .seconds(2))
        if case .unconfirmed(let id?) = rotation { devices.removeAll { $0.deviceId == id } }
        rotation = .idle
    }
}
#endif
