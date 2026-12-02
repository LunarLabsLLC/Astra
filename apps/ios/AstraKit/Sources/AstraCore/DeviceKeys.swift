import AstraFFI
import CryptoKit
import Foundation
import LocalAuthentication
import Security

package enum UnlockMethod: String, Codable {
    case biometry
    case passcode

    var flags: SecAccessControlCreateFlags {
        switch self {
        case .biometry: .userPresence
        case .passcode: .devicePasscode
        }
    }
}

enum DeviceKeyKind: String, Codable {
    case secureEnclave
    case keychain
}

package struct DeviceKeyRecord: Codable, Equatable {
    var kind: DeviceKeyKind
    var method: UnlockMethod
    var enclaveKey: Data?
    var account: String?
    var enclaveFailed: Bool?
}

struct StagedDeviceKey {
    let key: DeviceKey
    let record: DeviceKeyRecord
}

final class EnclaveAgreementKey: AgreementKey, @unchecked Sendable {
    private let key: SecureEnclave.P256.KeyAgreement.PrivateKey

    init(_ key: SecureEnclave.P256.KeyAgreement.PrivateKey) {
        self.key = key
    }

    func publicKey() throws -> Data {
        key.publicKey.x963Representation
    }

    func agree(ephemeralPublicKey: Data) throws -> SecretBytes {
        do {
            let peer = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
            let shared = try key.sharedSecretFromKeyAgreement(with: peer)
            return shared.withUnsafeBytes { Data($0) }
        } catch {
            throw DeviceKeys.reason(for: error)
        }
    }

    func protectionLevel() throws -> ProtectionLevel {
        .secureEnclave
    }
}

final class KeychainWrappingKey: WrappingKey, @unchecked Sendable {
    private let key: SymmetricKey

    init(_ key: SymmetricKey) {
        self.key = key
    }

    func wrap(aad: Data, key plaintext: Data) throws -> Data {
        do {
            return try ChaChaPoly.seal(plaintext, using: key, authenticating: aad).combined
        } catch {
            throw DeviceKeyError.Failed
        }
    }

    func unwrap(aad: Data, wrapped: Data) throws -> SecretBytes {
        do {
            return try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: wrapped), using: key, authenticating: aad)
        } catch {
            throw DeviceKeyError.Failed
        }
    }

    func protectionLevel() throws -> ProtectionLevel {
        .keychain
    }
}

package struct DeviceKeys {
    let recordURL: URL
    let service: String

    private static let legacyAccount = "device-wrapping-key"

    static var secureEnclaveUsable: Bool {
        #if targetEnvironment(simulator)
        false
        #else
        SecureEnclave.isAvailable
        #endif
    }

    package var record: DeviceKeyRecord? {
        guard let data = try? Data(contentsOf: recordURL) else { return nil }
        return try? JSONDecoder().decode(DeviceKeyRecord.self, from: data)
    }

    func stage(method: UnlockMethod) throws -> StagedDeviceKey {
        var enclaveFailed = false
        if Self.secureEnclaveUsable {
            do {
                let key = try makeEnclaveKey(method: method)
                return StagedDeviceKey(
                    key: .agreement(key: EnclaveAgreementKey(key)),
                    record: DeviceKeyRecord(kind: .secureEnclave, method: method, enclaveKey: key.dataRepresentation)
                )
            } catch {
                enclaveFailed = true
            }
        }
        let key = SymmetricKey(size: .bits256)
        let account = "device-wrapping-key-\(UUID().uuidString)"
        try addKeychainItem(key, method: method, account: account)
        return StagedDeviceKey(
            key: .wrapping(key: KeychainWrappingKey(key)),
            record: DeviceKeyRecord(kind: .keychain, method: method, account: account, enclaveFailed: enclaveFailed ? true : nil)
        )
    }

    func commit(_ staged: StagedDeviceKey) throws {
        let previous = record
        try save(staged.record)
        if let previous, previous.kind == .keychain, (previous.account ?? Self.legacyAccount) != staged.record.account {
            SecItemDelete(query(account: previous.account ?? Self.legacyAccount) as CFDictionary)
        }
    }

    func discard(_ staged: StagedDeviceKey) {
        if let account = staged.record.account {
            SecItemDelete(query(account: account) as CFDictionary)
        }
    }

    func authenticate(reason: String, method: UnlockMethod? = nil) async throws -> LAContext {
        guard let record else { throw DeviceKeyError.Invalidated }
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        do {
            if (method ?? record.method) == .biometry {
                _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            } else {
                let access = try accessControl(method: .passcode, privateKeyUsage: record.kind == .secureEnclave)
                let operation: LAAccessControlOperation = record.kind == .secureEnclave ? .useKeyKeyExchange : .useItem
                _ = try await context.evaluateAccessControl(access, operation: operation, localizedReason: reason)
            }
        } catch {
            throw Self.reason(for: error)
        }
        return context
    }

    func load(context: LAContext) throws -> DeviceKey {
        guard let record else { throw DeviceKeyError.Invalidated }
        switch record.kind {
        case .secureEnclave:
            guard let data = record.enclaveKey else { throw DeviceKeyError.Invalidated }
            do {
                let key = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: data, authenticationContext: context)
                return .agreement(key: EnclaveAgreementKey(key))
            } catch {
                let reason = Self.reason(for: error)
                throw reason == .Cancelled ? reason : DeviceKeyError.Invalidated
            }
        case .keychain:
            return .wrapping(key: KeychainWrappingKey(try readKeychainItem(context: context, account: record.account ?? Self.legacyAccount)))
        }
    }

    func delete() throws {
        SecItemDelete(query(account: record?.account ?? Self.legacyAccount) as CFDictionary)
        if FileManager.default.fileExists(atPath: recordURL.path) {
            try FileManager.default.removeItem(at: recordURL)
        }
    }

    static func reason(for error: Error) -> DeviceKeyError {
        if let error = error as? DeviceKeyError { return error }
        if let error = error as? LAError {
            switch error.code {
            case .userCancel, .systemCancel, .appCancel, .userFallback: return .Cancelled
            case .passcodeNotSet: return .Invalidated
            case .notInteractive, .biometryLockout: return .Unavailable
            default: return .Failed
            }
        }
        let code = (error as NSError).code
        switch OSStatus(truncatingIfNeeded: code) {
        case errSecUserCanceled: return .Cancelled
        case errSecInteractionNotAllowed: return .Unavailable
        case errSecItemNotFound: return .Invalidated
        default: return .Failed
        }
    }

    private func makeEnclaveKey(method: UnlockMethod) throws -> SecureEnclave.P256.KeyAgreement.PrivateKey {
        try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: false,
            accessControl: accessControl(method: method, privateKeyUsage: true)
        )
    }

    private func accessControl(method: UnlockMethod, privateKeyUsage: Bool) throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        let flags: SecAccessControlCreateFlags = privateKeyUsage ? [.privateKeyUsage, method.flags] : method.flags
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, flags, &error) else {
            throw error.map { $0.takeRetainedValue() as Error } ?? DeviceKeyError.Failed
        }
        return access
    }

    private func save(_ record: DeviceKeyRecord) throws {
        try JSONEncoder().encode(record).write(to: recordURL, options: [.atomic, .completeFileProtection])
    }

    private func query(account: String) -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private func addKeychainItem(_ key: SymmetricKey, method: UnlockMethod, account: String) throws {
        var query = query(account: account)
        query[kSecAttrAccessControl as String] = try accessControl(method: method, privateKeyUsage: false)
        query[kSecAttrSynchronizable as String] = false
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw Self.reason(for: NSError(domain: NSOSStatusErrorDomain, code: Int(status)))
        }
    }

    private func readKeychainItem(context: LAContext, account: String) throws -> SymmetricKey {
        var query = query(account: account)
        query[kSecReturnData as String] = true
        query[kSecMatchLimit as String] = kSecMatchLimitOne
        query[kSecUseAuthenticationContext as String] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data, data.count == 32 else {
            throw Self.reason(for: NSError(domain: NSOSStatusErrorDomain, code: Int(status)))
        }
        return SymmetricKey(data: data)
    }
}
