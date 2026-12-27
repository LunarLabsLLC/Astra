import AstraFFI
import Foundation

package enum SyncMessages {
    package static let defaultServer = "https://sync.lunarlabs.dev/astra"

    package static func addressError(_ address: String) -> String? {
        if address.utf8.count > 2048 { return "That server address is too long." }
        if !address.hasPrefix("https://") { return "The server address must start with https://." }
        if address.utf8.contains(where: { !(0x21...0x7e).contains($0) }) ||
            address.contains(where: { "@?#\\".contains($0) }) {
            return "Enter only the server address, without a username, query or fragment."
        }
        if URL(string: address, encodingInvalidCharacters: false)?.host?.isEmpty != false {
            return "Enter a valid HTTPS server address."
        }
        return nil
    }

    package static func isUploadLimit(_ error: AstraError) -> Bool {
        switch error {
        case .SyncUploadTooLarge, .SyncHttp(status: 413): true
        default: false
        }
    }

    package static func failure(_ error: AstraError, server: String) -> String {
        switch error {
        case .SyncTransport: "Astra couldn’t reach \(host(server)). Check your connection and try again."
        case .SyncHttp(status: 429): "Too many requests. Wait a few minutes and try again."
        case .SyncUploadTooLarge, .SyncHttp(status: 413):
            "Sync reached a size limit. Your codes still work on this iPhone."
        case .SyncHeadMoved: "The sync data changed while Astra was checking it. Try again."
        case .Unsupported: "This server isn’t compatible with this version of Astra."
        case .PairingIncomplete: "Astra couldn’t finish sending the pairing data. The new device may already have been added."
        case .RecoveryKeyUnconfirmed: "Create a Recovery Key for this vault before turning on sync."
        default: "Astra couldn’t complete the sync request."
        }
    }

    package static func deleteFailure(_ error: AstraError, server: String) -> String {
        switch error {
        case .Unsupported: "This server doesn’t support deleting sync accounts."
        case .DeviceRevoked: "This iPhone was revoked. Delete the sync account from another device."
        default: failure(error, server: server)
        }
    }

    package static func scalaCloudFailure(_ error: Error, server: String) -> String? {
        switch error {
        case ScalaCloudConnectError.cancelled:
            return nil
        case ScalaCloudConnectError.invalidGrant:
            return "The Scala Cloud sign-in expired. Try again."
        case ScalaCloudConnectError.accountDeleting:
            return "This Scala Cloud account is being deleted."
        case ScalaCloudConnectError.syncDisabled:
            return "Astra Sync isn’t turned on for this Scala Cloud account."
        case ScalaCloudConnectError.syncAccountLimit:
            return "This Scala Cloud account already has a sync account. Pair this iPhone from a device that uses it instead."
        case ScalaCloudConnectError.rateLimited:
            return "Too many requests. Wait a few minutes and try again."
        case ScalaCloudConnectError.unsupportedServer:
            return "This server doesn’t support signing in with Scala Cloud."
        case ScalaCloudConnectError.transportFailed:
            return "Astra couldn’t reach Scala Cloud. Check your connection and try again."
        case AstraError.AccountAlreadyLinked:
            return "This sync account is already linked to a different Scala Cloud account."
        case AstraError.LinkTokenInvalid:
            return "Scala Cloud didn’t accept the link. Try again."
        case AstraError.SyncHttp(status: 403):
            return "The server refused the Scala Cloud sign-in. Try again."
        case let astra as AstraError:
            return Self.failure(astra, server: server)
        default:
            return "Astra couldn’t connect to Scala Cloud. Try again."
        }
    }

    package static func host(_ server: String) -> String {
        URL(string: server)?.host ?? server
    }

    package static func receipt(_ milliseconds: UInt64?) -> String {
        guard let milliseconds else { return "Not synced yet" }
        let date = Date(timeIntervalSince1970: Double(milliseconds) / 1000)
        return "Last synced " + date.formatted(date: .abbreviated, time: .shortened)
    }
}
