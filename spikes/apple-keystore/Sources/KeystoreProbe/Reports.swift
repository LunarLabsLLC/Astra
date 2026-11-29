import CryptoKit
import Foundation
import Security

public func enclaveReport() -> [String] {
    var lines = authenticationState().sorted { $0.key < $1.key }.map { "\($0.key): \($0.value)" }
    #if targetEnvironment(simulator)
    lines.append("targetEnvironment(simulator): true")
    #else
    lines.append("targetEnvironment(simulator): false")
    #endif
    do {
        let enclave = try EnclaveKey(policy: .privateKeyUsage, context: nil)
        let restored = try EnclaveKey(dataRepresentation: enclave.key.dataRepresentation, context: nil)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let software = try ephemeral.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(x963Representation: restored.publicKeyBytes())
        ).withUnsafeBytes { Data($0) }
        let shared = try restored.agree(ephemeral.publicKey.x963Representation)
        lines.append("SE privateKeyUsage create+restore+agree: ok, dataRepresentation \(enclave.key.dataRepresentation.count) bytes, equals software ECDH: \(shared == software)")
    } catch {
        lines.append("SE privateKeyUsage: \(describe(error))")
    }
    return lines
}

public func keychainReport() -> [String] {
    var lines = AccessibilityClass.names.map { "\($0.0) = \($0.1)" }
    for access in [nil, try? AccessPolicy.userPresence.accessControl()] as [SecAccessControl?] {
        let label = access == nil ? "plain" : "userPresence"
        let key = KeychainKey(service: "gg.scala.astra.spike", account: "dwk-\(label)", access: access)
        key.delete()
        do {
            try key.create()
            lines.append("keychain \(label) add: ok")
            lines.append("keychain \(label) attributes: \(try key.attributes().sorted { $0.key < $1.key })")
            let aad = Data("astra/v1/spike".utf8)
            let user = Data(repeating: 7, count: 32)
            let wrapped = try key.wrap(aad: aad, key: user, context: silentContext())
            let opened = try key.unwrap(aad: aad, wrapped: wrapped, context: silentContext())
            lines.append("keychain \(label) wrap+unwrap: \(opened == user ? "round-trips, wrapped \(wrapped.count) bytes" : "mismatch")")
            let tampered = try? key.unwrap(aad: Data("other".utf8), wrapped: wrapped, context: silentContext())
            lines.append("keychain \(label) wrong aad refused: \(tampered == nil)")
        } catch {
            lines.append("keychain \(label): \(error)")
        }
        lines.append("keychain \(label) delete: \(key.delete())")
    }
    return lines
}
