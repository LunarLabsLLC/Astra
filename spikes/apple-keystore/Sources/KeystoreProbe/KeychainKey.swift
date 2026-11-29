import CryptoKit
import Foundation
import LocalAuthentication
import Security

public struct KeychainError: Error, CustomStringConvertible {
    public let status: OSStatus
    public let step: String

    public var description: String {
        let message = SecCopyErrorMessageString(status, nil) as String? ?? ""
        return "\(step): OSStatus \(status) \(message)"
    }
}

public enum AccessibilityClass {
    public static let names: [(String, CFString)] = [
        ("kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly", kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly),
        ("kSecAttrAccessibleWhenUnlockedThisDeviceOnly", kSecAttrAccessibleWhenUnlockedThisDeviceOnly),
        ("kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly", kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly),
        ("kSecAttrAccessibleWhenUnlocked", kSecAttrAccessibleWhenUnlocked),
    ]
}

public struct KeychainKey {
    public let service: String
    public let account: String
    public let access: SecAccessControl?

    public init(service: String, account: String, access: SecAccessControl? = nil) {
        self.service = service
        self.account = account
        self.access = access
    }

    private var base: [CFString: Any] {
        [
            kSecClass: kSecClassGenericPassword,
            kSecAttrService: service,
            kSecAttrAccount: account,
            kSecUseDataProtectionKeychain: true,
            kSecAttrSynchronizable: false,
        ]
    }

    public func create() throws {
        var bytes = Data(count: 32)
        let random = bytes.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }
        guard random == errSecSuccess else { throw KeychainError(status: random, step: "SecRandomCopyBytes") }
        var query = base
        query[kSecValueData] = bytes
        if let access {
            query[kSecAttrAccessControl] = access
        } else {
            query[kSecAttrAccessible] = accessibility
        }
        let status = SecItemAdd(query as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError(status: status, step: "SecItemAdd") }
    }

    public func attributes() throws -> [String: String] {
        var query = base
        query[kSecReturnAttributes] = true
        query[kSecUseAuthenticationContext] = silentContext()
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let attributes = result as? [String: Any] else {
            throw KeychainError(status: status, step: "SecItemCopyMatching attributes")
        }
        return [
            "pdmn": "\(attributes[kSecAttrAccessible as String] ?? "nil")",
            "sync": "\(attributes[kSecAttrSynchronizable as String] ?? "nil")",
            "accessControl": attributes[kSecAttrAccessControl as String] == nil ? "absent" : "present",
        ]
    }

    public func secret(context: LAContext) throws -> SymmetricKey {
        var query = base
        query[kSecReturnData] = true
        query[kSecUseAuthenticationContext] = context
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            throw KeychainError(status: status, step: "SecItemCopyMatching data")
        }
        return SymmetricKey(data: data)
    }

    public func wrap(aad: Data, key: Data, context: LAContext) throws -> Data {
        try ChaChaPoly.seal(key, using: secret(context: context), authenticating: aad).combined
    }

    public func unwrap(aad: Data, wrapped: Data, context: LAContext) throws -> Data {
        try ChaChaPoly.open(ChaChaPoly.SealedBox(combined: wrapped), using: secret(context: context), authenticating: aad)
    }

    @discardableResult
    public func delete() -> OSStatus {
        SecItemDelete(base as CFDictionary)
    }
}
