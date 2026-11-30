import CryptoKit
import Foundation
import LocalAuthentication
import Security

enum UnlockMethod: String, Codable {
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

struct DeviceKeyRecord: Codable, Equatable {
    var kind: DeviceKeyKind
    var method: UnlockMethod
    var enclaveKey: Data?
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

struct DeviceKeys {
    let recordURL: URL
    let service: String

    private static let account = "device-wrapping-key"

    static var secureEnclaveUsable: Bool {
        #if targetEnvironment(simulator)
        false
        #else
        SecureEnclave.isAvailable
        #endif
    }

    var record: DeviceKeyRecord? {
        guard let data = try? Data(contentsOf: recordURL) else { return nil }
        return try? JSONDecoder().decode(DeviceKeyRecord.self, from: data)
    }

    func create(method: UnlockMethod) throws -> DeviceKey {
        try delete()
        if Self.secureEnclaveUsable, let key = try? makeEnclaveKey(method: method) {
            try save(DeviceKeyRecord(kind: .secureEnclave, method: method, enclaveKey: key.dataRepresentation))
            return .agreement(key: EnclaveAgreementKey(key))
        }
        let key = SymmetricKey(size: .bits256)
        try addKeychainItem(key, method: method)
        try save(DeviceKeyRecord(kind: .keychain, method: method, enclaveKey: nil))
        return .wrapping(key: KeychainWrappingKey(key))
    }

    func authenticate(reason: String, method: UnlockMethod? = nil) async throws -> LAContext {
        guard let record else { throw DeviceKeyError.Invalidated }
        let context = LAContext()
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
                throw Self.reason(for: error)
            }
        case .keychain:
            return .wrapping(key: KeychainWrappingKey(try readKeychainItem(context: context)))
        }
    }

    func delete() throws {
        SecItemDelete(baseQuery() as CFDictionary)
        if FileManager.default.fileExists(atPath: recordURL.path) {
            try FileManager.default.removeItem(at: recordURL)
        }
    }

    static func reason(for error: Error) -> DeviceKeyError {
        if let error = error as? DeviceKeyError { return error }
        if let error = error as? LAError {
            switch error.code {
            case .userCancel, .systemCancel, .appCancel, .userFallback: return .Cancelled
            case .notInteractive, .biometryLockout, .passcodeNotSet: return .Unavailable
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

    private func baseQuery() -> [String: Any] {
        [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: Self.account,
            kSecUseDataProtectionKeychain as String: true,
        ]
    }

    private func addKeychainItem(_ key: SymmetricKey, method: UnlockMethod) throws {
        var query = baseQuery()
        query[kSecAttrAccessControl as String] = try accessControl(method: method, privateKeyUsage: false)
        query[kSecAttrSynchronizable as String] = false
        query[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw Self.reason(for: NSError(domain: NSOSStatusErrorDomain, code: Int(status)))
        }
    }

    private func readKeychainItem(context: LAContext) throws -> SymmetricKey {
        var query = baseQuery()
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
