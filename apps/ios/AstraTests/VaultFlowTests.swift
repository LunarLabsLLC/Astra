import AstraFFI
import CryptoKit
import SQLite3
import XCTest
@testable import AstraCore

final class VaultFlowTests: XCTestCase {
    private var directory: URL!
    private let password = Data("correct horse battery staple".utf8)

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func newStore(_ key: KeychainWrappingKey) throws -> (AstraStore, String) {
        let store = AstraStore(path: directory.appendingPathComponent("vault.sqlite").path)
        try store.create(protection: .device(key: .wrapping(key: key)))
        let recoveryKey = try XCTUnwrap(store.takeNewRecoveryKey()).grouped()
        return (store, recoveryKey)
    }

    func testAKeychainKeyIsReportedAsTheKeychainAndCannotSetAMasterPassword() throws {
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        let (store, recoveryKey) = try newStore(key)
        XCTAssertEqual(try store.deviceProtection(), .keychain)
        XCTAssertEqual(RecoveryKeyText.groups(recoveryKey).count, 14)
        XCTAssertThrowsError(try store.setMasterPassword(credential: .device(key: .wrapping(key: key)), password: password, profile: .standard, mayHaveLeaked: false, recoveryKey: nil, key: nil)) {
            XCTAssertEqual($0 as? AstraError, .CredentialTooWeak)
        }
        try store.setMasterPassword(credential: .recoveryKey(recoveryKey: Data(recoveryKey.utf8)), password: password, profile: .standard, mayHaveLeaked: false, recoveryKey: nil, key: nil)
        XCTAssertEqual(try store.unlockMethods(), UnlockMethods(deviceKey: true, recoveryKey: true, password: true))
        store.lock()
        try store.unlock(credential: .recoveryKey(recoveryKey: Data(recoveryKey.utf8)))
        let replacement = Data("a different horse battery staple".utf8)
        XCTAssertThrowsError(try store.setMasterPassword(credential: .recoveryKey(recoveryKey: Data(recoveryKey.utf8)), password: replacement, profile: .standard, mayHaveLeaked: false, recoveryKey: nil, key: nil))
        try store.setMasterPassword(credential: .recoveryKey(recoveryKey: Data(recoveryKey.utf8)), password: replacement, profile: .standard, mayHaveLeaked: false, recoveryKey: nil, key: .wrapping(key: key))
        store.lock()
        try store.unlock(credential: .password(password: replacement))
    }

    @MainActor
    func testPairingWithAKeychainKeyRequestsTheRecoveryKeyBeforeUsingTheScan() async throws {
        let model = AppModel(directory: directory)
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        try model.store.create(protection: .device(key: .wrapping(key: key)))
        model.refreshMethods()
        model.enterVault()
        XCTAssertTrue(model.canApprovePairing)
        XCTAssertTrue(model.methods.recoveryKey)
        XCTAssertFalse(model.methods.password)
        do {
            try await model.approvePairing(scan: PairingScan(noHandle: .init()), code: "428 152",
                                           server: "https://sync.example/astra", credential: nil)
            XCTFail("A Keychain key cannot approve pairing")
        } catch AstraError.CredentialTooWeak {}
    }

    func testAManualAccountMakesCodesAndSurvivesLockAndUnlock() throws {
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        let (store, _) = try newStore(key)
        let personal = try XCTUnwrap(store.vaults().first(where: \.personal))
        let entry = ManualEntry(issuer: "GitHub", label: "mira-okafor", kind: .totp(periodSeconds: 30), algorithm: .sha1, digits: 6)
        guard case .added(let id) = try store.addManual(vaultId: personal.id, entry: entry, secretBase32: Data("JBSW Y3DP EHPK 3PXP".utf8), allowSeedSwap: false) else {
            return XCTFail("not added")
        }
        let code = try store.currentCode(vaultId: personal.id, entryId: id)
        XCTAssertEqual(code.code.count, 6)
        XCTAssertNotNil(code.secondsRemaining)
        store.lock()
        XCTAssertThrowsError(try store.vaults())
        try store.unlock(credential: .device(key: .wrapping(key: key)))
        XCTAssertEqual(try store.currentCode(vaultId: personal.id, entryId: id).code.count, 6)
    }

    func testAnotherDeviceKeyDoesNotOpenTheVault() throws {
        let (store, _) = try newStore(KeychainWrappingKey(SymmetricKey(size: .bits256)))
        store.lock()
        XCTAssertThrowsError(try store.unlock(credential: .device(key: .wrapping(key: KeychainWrappingKey(SymmetricKey(size: .bits256))))))
        XCTAssertTrue(store.isLocked())
    }

    func testARecoveryKeyUnlockAsksForTheDeviceToBeSetUpAgain() throws {
        let (store, recoveryKey) = try newStore(KeychainWrappingKey(SymmetricKey(size: .bits256)))
        store.lock()
        try store.unlock(credential: .recoveryKey(recoveryKey: Data(recoveryKey.lowercased().utf8)))
        XCTAssertTrue(try store.needsDeviceEnrolment())
        let replacement = KeychainWrappingKey(SymmetricKey(size: .bits256))
        try store.enrolDevice(key: .wrapping(key: replacement), credential: nil)
        store.lock()
        try store.unlock(credential: .device(key: .wrapping(key: replacement)))
    }

    func testFoldersFavouritesTrashAndTheSameAccountMarker() throws {
        let (store, _) = try newStore(KeychainWrappingKey(SymmetricKey(size: .bits256)))
        let personal = try XCTUnwrap(store.vaults().first(where: \.personal))
        let folder = try store.createFolder(vaultId: personal.id, name: "Dev tools", parentId: nil)
        let uri = "otpauth://totp/GitHub:mira?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        guard case .added(let first) = try store.addFromUri(vaultId: personal.id, uri: Data(uri.utf8), allowSeedSwap: false) else { return XCTFail() }
        guard case .duplicate = try store.addFromUri(vaultId: personal.id, uri: Data(uri.utf8), allowSeedSwap: false) else { return XCTFail() }
        let swapped = Data("otpauth://totp/GitHub:mira?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub".utf8)
        guard case .possibleSeedSwap = try store.addFromUri(vaultId: personal.id, uri: swapped, allowSeedSwap: false) else { return XCTFail() }
        guard case .added(let second) = try store.addFromUri(vaultId: personal.id, uri: swapped, allowSeedSwap: true) else { return XCTFail() }
        try store.moveEntryToFolder(vaultId: personal.id, entryId: first, folderId: folder)
        try store.setFavourite(vaultId: personal.id, entryId: first, favourite: true)

        var data = VaultData.load(store)
        XCTAssertEqual(data.favourites.map(\.id), [first])
        XCTAssertEqual(data.place(of: data.favourites[0]), "Personal › Dev tools")
        XCTAssertEqual(data.sameAccountPairs(in: personal.id), [first, second])

        try store.trashEntry(vaultId: personal.id, entryId: second)
        data = VaultData.load(store)
        XCTAssertEqual(data.trash.map(\.id), [second])
        XCTAssertFalse((data.entries[personal.id] ?? []).contains { $0.id == second })
        XCTAssertTrue(data.sameAccountPairs(in: personal.id).isEmpty)
        XCTAssertThrowsError(try store.currentCode(vaultId: personal.id, entryId: second))

        try store.restoreEntry(vaultId: personal.id, entryId: second)
        try store.deleteFolder(vaultId: personal.id, folderId: folder)
        data = VaultData.load(store)
        XCTAssertNil(data.entries[personal.id]?.first { $0.id == first }?.folderId)
    }

    func testTheSecureEnclaveAgreementPathOpensTheVault() throws {
        guard SecureEnclave.isAvailable else { throw XCTSkip("no Secure Enclave") }
        let access = try XCTUnwrap(SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .privateKeyUsage, nil))
        let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let key = EnclaveAgreementKey(enclave)
        let store = AstraStore(path: directory.appendingPathComponent("enclave.sqlite").path)
        try store.create(protection: .device(key: .agreement(key: key)))
        XCTAssertEqual(try store.deviceProtection(), .secureEnclave)
        store.lock()
        let restored = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: enclave.dataRepresentation)
        try store.unlock(credential: .device(key: .agreement(key: EnclaveAgreementKey(restored))))
        XCTAssertFalse(store.isLocked())
    }

    func testANewVaultKeepsItsRecoveryKeyPendingUntilItIsSaved() throws {
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        let store = AstraStore(path: directory.appendingPathComponent("pending.sqlite").path)
        try store.createWithPendingRecoveryKey(protection: .device(key: .wrapping(key: key)))
        let shown = try XCTUnwrap(store.pendingNewRecoveryKey()).grouped()
        store.lock()
        try store.unlock(credential: .device(key: .wrapping(key: key)))
        XCTAssertEqual(try store.pendingNewRecoveryKey()?.grouped(), shown)
        try store.finishNewRecoveryKey(saved: true)
        XCTAssertNil(try store.pendingNewRecoveryKey())
    }

    @MainActor
    func testAFailedDeviceKeySaveRemovesTheNewVaultSoCreatingCanBeRetried() async throws {
        let blocker = directory.appendingPathComponent("device-key.json", isDirectory: true)
        try FileManager.default.createDirectory(at: blocker.appendingPathComponent("held"), withIntermediateDirectories: true)
        let model = AppModel(directory: directory)
        do {
            try await model.createVault(method: .biometry)
            XCTFail("created without saving the device key")
        } catch {}
        XCTAssertFalse(model.store.exists())
        XCTAssertTrue(model.store.isLocked())
        XCTAssertEqual(try FileManager.default.contentsOfDirectory(atPath: directory.path).filter { $0.hasPrefix("vault.sqlite") }, [])
        try FileManager.default.removeItem(at: blocker)
        try await model.createVault(method: .biometry)
        XCTAssertTrue(model.store.exists())
        XCTAssertNotNil(model.pendingRecoveryKey())
        model.store.lock()
        try model.keys.delete()
    }

    func testTheSimulatorNeverGetsTheSecureEnclaveLabel() throws {
        #if targetEnvironment(simulator)
        XCTAssertFalse(DeviceKeys.secureEnclaveUsable)
        let keys = DeviceKeys(recordURL: directory.appendingPathComponent("device-key.json"), service: "gg.scala.astra.tests.\(UUID().uuidString)")
        let first = try keys.stage(method: .biometry)
        guard case .wrapping = first.key else { return XCTFail("expected the Keychain key") }
        XCTAssertNil(keys.record)
        try keys.commit(first)
        XCTAssertEqual(keys.record?.kind, .keychain)
        let second = try keys.stage(method: .biometry)
        keys.discard(second)
        XCTAssertEqual(keys.record, first.record)
        try keys.delete()
        XCTAssertNil(keys.record)
        #else
        throw XCTSkip("simulator only")
        #endif
    }

    @MainActor
    func testAnUnsupportedVaultShowsTheUnsupportedPhaseAndCanBeReset() async throws {
        let initial = AppModel(directory: directory)
        try await initial.createVault(method: .biometry)
        initial.store.lock()

        let compatible = AppModel(directory: directory)
        XCTAssertEqual(compatible.phase, .locked)
        XCTAssertFalse(compatible.resetUnsupportedVault())
        XCTAssertTrue(compatible.store.exists())

        let vaultPath = directory.appendingPathComponent("vault.sqlite").path
        var db: OpaquePointer?
        XCTAssertEqual(sqlite3_open(vaultPath, &db), SQLITE_OK)
        defer { sqlite3_close(db) }
        XCTAssertEqual(sqlite3_exec(db, "PRAGMA user_version = 2;", nil, nil, nil), SQLITE_OK)

        let unsupported = AppModel(directory: directory)
        XCTAssertEqual(unsupported.phase, .unsupportedVault)
        XCTAssertTrue(unsupported.resetUnsupportedVault())
        XCTAssertEqual(unsupported.phase, .welcome)
        XCTAssertFalse(unsupported.store.exists())
        XCTAssertNil(unsupported.keys.record)
    }

    @MainActor
    func testASkippedRecoveryKeyAsksForANewKeyBeforeScalaCloudSignIn() async throws {
        let model = AppModel(directory: directory)
        model.beginCreating()
        try await model.createVault(method: .biometry)
        XCTAssertTrue(model.finishRecoveryKey(saved: false))
        model.enterVault()
        XCTAssertFalse(try model.store.syncStatus().registered)
        XCTAssertTrue(model.recoveryKeyMissing)
        do {
            try await model.connectScalaCloud()
            XCTFail("started the Moonstead sign-in without a Recovery Key")
        } catch AstraError.RecoveryKeyUnconfirmed {
        } catch {
            XCTFail("unexpected error: \(error)")
        }
        model.store.lock()
        try model.keys.delete()
    }
}
