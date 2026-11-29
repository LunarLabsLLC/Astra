import CryptoKit
import Foundation
import LocalAuthentication
import Security

final class EnclaveAgreementKey: AgreementKey, @unchecked Sendable {
    let enclave: EnclaveKey

    init(_ enclave: EnclaveKey) {
        self.enclave = enclave
    }

    func publicKey() throws -> Data {
        enclave.publicKeyBytes()
    }

    func agree(ephemeralPublicKey: Data) throws -> Data {
        do {
            return try enclave.agree(ephemeralPublicKey)
        } catch {
            print("agree failed: \(describe(error))")
            if let la = error as? LAError, la.code == .userCancel || la.code == .systemCancel {
                throw DeviceKeyError.Cancelled
            }
            throw DeviceKeyError.Failed
        }
    }

    func protectionLevel() throws -> ProtectionLevel {
        .secureEnclave
    }
}

let seedBase32 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
let seed = Data("12345678901234567890".utf8)

func totp(at time: Date) -> String {
    var counter = UInt64(time.timeIntervalSince1970 / 30).bigEndian
    let message = Data(bytes: &counter, count: 8)
    let mac = Array(HMAC<Insecure.SHA1>.authenticationCode(for: message, using: SymmetricKey(data: seed)))
    let offset = Int(mac[19] & 0x0f)
    let value = (UInt32(mac[offset] & 0x7f) << 24 | UInt32(mac[offset + 1]) << 16
        | UInt32(mac[offset + 2]) << 8 | UInt32(mac[offset + 3])) % 1_000_000
    return String(format: "%06u", value)
}

func checkCode(_ store: AstraStore) throws {
    let personal = try store.vaults().first { $0.personal }!.id
    let entry = try store.entries(vaultId: personal).first!
    let before = Date()
    let code = try store.currentCode(vaultId: personal, entryId: entry.id).code
    let expected = [totp(at: before), totp(at: Date())]
    print("current code matches RFC 6238 seed: \(expected.contains(code))")
}

func printCounts(_ step: String, _ enclave: EnclaveKey) {
    let counts = enclave.counts
    print("\(step): public_key calls \(counts.publicKey), agree calls \(counts.agree)")
    enclave.resetCounts()
}

func outcome(_ step: String, _ run: () throws -> Void) {
    do {
        try run()
        print("\(step): ok")
    } catch {
        print("\(step): \(error)")
    }
}

let arguments = CommandLine.arguments
print("accessibility class: \(accessibility)")
switch arguments[1] {
case "auth-state":
    for (name, value) in authenticationState().sorted(by: { $0.key < $1.key }) {
        print("\(name): \(value)")
    }

case "vector":
    for (name, passed) in try AgreementVector.load(URL(fileURLWithPath: arguments[2])).check().sorted(by: { $0.key < $1.key }) {
        print("\(name): \(passed)")
    }

case "se-create":
    let policy = AccessPolicy(rawValue: arguments[2])!
    let interactive = arguments.count > 4 && arguments[4] == "interactive"
    do {
        let enclave = try EnclaveKey(policy: policy, context: interactive ? nil : silentContext())
        let blob = enclave.key.dataRepresentation
        try blob.write(to: URL(fileURLWithPath: arguments[3]))
        let publicKey = enclave.publicKeyBytes()
        print("\(policy.rawValue) create: ok, public \(publicKey.count) bytes, prefix \(String(format: "%02x", publicKey.first!)), dataRepresentation \(blob.count) bytes")
    } catch {
        print("\(policy.rawValue) create: \(describe(error))")
    }

case "se-agree":
    let label = arguments[2]
    let interactive = arguments.count > 4 && arguments[4] == "interactive"
    do {
        let blob = try Data(contentsOf: URL(fileURLWithPath: arguments[3]))
        let enclave = try EnclaveKey(dataRepresentation: blob, context: interactive ? nil : silentContext())
        let devicePublic = enclave.publicKeyBytes()
        print("\(label) restore: ok, public \(devicePublic.count) bytes")
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let software = try ephemeral.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(x963Representation: devicePublic)
        ).withUnsafeBytes { Data($0) }
        let enclaveShared = try enclave.agree(ephemeral.publicKey.x963Representation)
        print("\(label) agree: ok, \(enclaveShared.count) bytes, equals software ECDH: \(enclaveShared == software)")
    } catch {
        print("\(label) agree: \(describe(error))")
    }

case "store-create":
    let enclave = try EnclaveKey(policy: .privateKeyUsage, context: nil)
    try enclave.key.dataRepresentation.write(to: URL(fileURLWithPath: arguments[3]))
    let store = AstraStore(path: arguments[2])
    try store.create(protection: .device(key: .agreement(key: EnclaveAgreementKey(enclave))))
    printCounts("create", enclave)
    let recovery = try store.takeNewRecoveryKey()!
    print("recovery key shown once: \(recovery.grouped.count) characters (not logged)")
    print("device protection: \(String(describing: try store.deviceProtection()))")
    let personal = try store.vaults().first { $0.personal }!.id
    _ = try store.addFromUri(vaultId: personal, uri: Data("otpauth://totp/Spike:probe?secret=\(seedBase32)&issuer=Spike".utf8), allowSeedSwap: false)
    try checkCode(store)
    printCounts("add entry", enclave)
    store.lock()
    print("locked: \(store.isLocked())")
    try Data(recovery.grouped.utf8).write(to: URL(fileURLWithPath: arguments[3] + ".rk"))

case "store-unlock":
    let blob = try Data(contentsOf: URL(fileURLWithPath: arguments[3]))
    let enclave = try EnclaveKey(dataRepresentation: blob, context: nil)
    let store = AstraStore(path: arguments[2])
    print("store exists: \(store.exists()), locked: \(store.isLocked())")
    outcome("unlock with a fresh Secure Enclave key (must fail)") {
        let other = try EnclaveKey(policy: .privateKeyUsage, context: nil)
        try store.unlock(credential: .device(key: .agreement(key: EnclaveAgreementKey(other))))
    }
    print("still locked: \(store.isLocked())")
    try store.unlock(credential: .device(key: .agreement(key: EnclaveAgreementKey(enclave))))
    printCounts("unlock from dataRepresentation in a new process", enclave)
    print("device protection: \(String(describing: try store.deviceProtection()))")
    print("needs device enrolment: \(try store.needsDeviceEnrolment())")
    try checkCode(store)
    store.lock()
    let recovery = try Data(contentsOf: URL(fileURLWithPath: arguments[3] + ".rk"))
    try store.unlock(credential: .recoveryKey(recoveryKey: recovery))
    print("recovery key unlock: ok, needs device enrolment: \(try store.needsDeviceEnrolment())")
    try store.enrolDevice(key: .agreement(key: EnclaveAgreementKey(enclave)))
    printCounts("enrol device", enclave)
    store.lock()
    try store.unlock(credential: .device(key: .agreement(key: EnclaveAgreementKey(enclave))))
    printCounts("unlock after re-enrolment", enclave)
    try checkCode(store)
    store.lock()

case "keychain":
    keychainReport().forEach { print($0) }

default:
    print("unknown command")
    exit(2)
}
