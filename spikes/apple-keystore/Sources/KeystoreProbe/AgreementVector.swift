import CryptoKit
import Foundation

public struct AgreementVector: Decodable {
    public let deviceSecretHex: String
    public let devicePublicHex: String
    public let ephemeralSecretHex: String
    public let ephemeralPublicHex: String
    public let sharedSecretHex: String
    public let wrappingSubkeyHex: String

    public static func load(_ url: URL) throws -> AgreementVector {
        let decoder = JSONDecoder()
        decoder.keyDecodingStrategy = .convertFromSnakeCase
        return try decoder.decode(AgreementVector.self, from: Data(contentsOf: url))
    }

    public func check() throws -> [String: Bool] {
        let device = try P256.KeyAgreement.PrivateKey(rawRepresentation: Hex.decode(deviceSecretHex))
        let ephemeral = try P256.KeyAgreement.PrivateKey(rawRepresentation: Hex.decode(ephemeralSecretHex))
        let devicePublic = device.publicKey.x963Representation
        let ephemeralPublic = ephemeral.publicKey.x963Representation
        let shared = try device.sharedSecretFromKeyAgreement(with: ephemeral.publicKey)
        let sharedBytes = shared.withUnsafeBytes { Data($0) }
        let subkey = shared.hkdfDerivedSymmetricKey(
            using: SHA256.self,
            salt: Data(),
            sharedInfo: Data("astra/v1/device-agreement".utf8) + ephemeralPublic + devicePublic,
            outputByteCount: 32
        )
        return [
            "device public is 65-byte SEC1 uncompressed": devicePublic.count == 65 && devicePublic.first == 0x04,
            "device public matches vector": Hex.encode(devicePublic) == devicePublicHex,
            "ephemeral public matches vector": Hex.encode(ephemeralPublic) == ephemeralPublicHex,
            "shared secret matches vector": Hex.encode(sharedBytes) == sharedSecretHex,
            "HKDF subkey matches vector": subkey.withUnsafeBytes { Hex.encode($0) } == wrappingSubkeyHex,
        ]
    }
}
