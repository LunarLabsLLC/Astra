import CryptoKit
import Foundation
import LocalAuthentication
import Security

public let accessibility: CFString = ProcessInfo.processInfo.environment["SPIKE_ACCESSIBLE"] == "afterFirstUnlock"
    ? kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
    : kSecAttrAccessibleWhenUnlockedThisDeviceOnly

public enum AccessPolicy: String, CaseIterable {
    case privateKeyUsage
    case userPresence
    case biometryCurrentSet
    case biometryAny
    case devicePasscode
    case biometryCurrentSetOrPasscode
    case biometryAnyOrPasscode

    public var flags: SecAccessControlCreateFlags {
        switch self {
        case .privateKeyUsage: [.privateKeyUsage]
        case .userPresence: [.privateKeyUsage, .userPresence]
        case .biometryCurrentSet: [.privateKeyUsage, .biometryCurrentSet]
        case .biometryAny: [.privateKeyUsage, .biometryAny]
        case .devicePasscode: [.privateKeyUsage, .devicePasscode]
        case .biometryCurrentSetOrPasscode: [.privateKeyUsage, .biometryCurrentSet, .or, .devicePasscode]
        case .biometryAnyOrPasscode: [.privateKeyUsage, .biometryAny, .or, .devicePasscode]
        }
    }

    public func accessControl() throws -> SecAccessControl {
        var error: Unmanaged<CFError>?
        guard let control = SecAccessControlCreateWithFlags(
            nil, accessibility, flags, &error
        ) else {
            throw error!.takeRetainedValue() as Error
        }
        return control
    }
}

public func silentContext() -> LAContext {
    let context = LAContext()
    context.interactionNotAllowed = true
    return context
}

public final class EnclaveKey: @unchecked Sendable {
    public let key: SecureEnclave.P256.KeyAgreement.PrivateKey
    private let lock = NSLock()
    private var publicKeyCalls = 0
    private var agreeCalls = 0

    public init(policy: AccessPolicy, context: LAContext?) throws {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            compactRepresentable: false,
            accessControl: policy.accessControl(),
            authenticationContext: context
        )
    }

    public init(dataRepresentation: Data, context: LAContext?) throws {
        key = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: dataRepresentation,
            authenticationContext: context
        )
    }

    public var counts: (publicKey: Int, agree: Int) {
        lock.withLock { (publicKeyCalls, agreeCalls) }
    }

    public func resetCounts() {
        lock.withLock {
            publicKeyCalls = 0
            agreeCalls = 0
        }
    }

    public func publicKeyBytes() -> Data {
        lock.withLock { publicKeyCalls += 1 }
        return key.publicKey.x963Representation
    }

    public func agree(_ ephemeralPublicKey: Data) throws -> Data {
        lock.withLock { agreeCalls += 1 }
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKey)
        let shared = try key.sharedSecretFromKeyAgreement(with: peer)
        return shared.withUnsafeBytes { Data($0) }
    }
}

public func authenticationState() -> [String: String] {
    var report: [String: String] = [:]
    let policies: [(String, LAPolicy)] = [
        ("deviceOwnerAuthenticationWithBiometrics", .deviceOwnerAuthenticationWithBiometrics),
        ("deviceOwnerAuthentication", .deviceOwnerAuthentication),
    ]
    for (name, policy) in policies {
        let context = LAContext()
        var error: NSError?
        let can = context.canEvaluatePolicy(policy, error: &error)
        report["canEvaluate \(name)"] = can ? "true" : "false \(error.map(describe) ?? "")"
        report["biometryType after \(name)"] = "\(context.biometryType.rawValue)"
        report["biometry stateHash bytes after \(name)"] = "\(context.domainState.biometry.stateHash?.count ?? -1)"
    }
    report["SecureEnclave.isAvailable"] = "\(SecureEnclave.isAvailable)"
    return report
}
