import AstraFFI
import CryptoKit
import XCTest
@testable import AstraAdd
@testable import AstraCore

final class AddFlowTests: XCTestCase {
    private var directory: URL!

    override func setUpWithError() throws {
        directory = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: directory)
    }

    private func newStore() throws -> (AstraStore, VaultView) {
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        let store = AstraStore(path: directory.appendingPathComponent("vault.sqlite").path)
        try store.create(protection: .device(key: .wrapping(key: key)))
        let personal = try XCTUnwrap(store.vaults().first(where: \.personal))
        return (store, personal)
    }

    func testReviewRejectsInvalidEditedNameWithoutWritingAndAllowsRetry() throws {
        let (store, vault) = try newStore()
        let link = try XCTUnwrap(SetupLink("otpauth://totp/GitHub:mira?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"))

        let rejected = AccountAddition.review(
            store: store,
            vaultId: vault.id,
            link: link,
            service: "Acme: prod",
            account: "mira",
            allowSeedSwap: false
        )
        if case .error(let message) = rejected {
            XCTAssertEqual(message, Messages.badAccountText)
        } else {
            XCTFail("expected invalid account text error")
        }
        XCTAssertTrue(try store.entries(vaultId: vault.id).isEmpty)

        let retried = AccountAddition.review(
            store: store,
            vaultId: vault.id,
            link: link,
            service: "Acme prod",
            account: "mira",
            allowSeedSwap: false
        )
        if case .completed(.added, let name) = retried {
            XCTAssertEqual(name, "Acme prod · mira")
        } else {
            XCTFail("expected retry with valid name to add without hitting duplicate")
        }
        let entries = try store.entries(vaultId: vault.id)
        XCTAssertEqual(entries.count, 1)
        XCTAssertEqual(entries.first?.issuer, "Acme prod")
        XCTAssertEqual(entries.first?.label, "mira")
    }

    func testManualAddReportsInvalidAccountTextOnAccountFieldInsteadOfKeyField() throws {
        let (store, vault) = try newStore()

        let invalidText = AccountAddition.manual(
            store: store,
            vaultId: vault.id,
            service: "Acme: prod",
            account: "mira",
            secret: "JBSWY3DPEHPK3PXP",
            counter: false,
            digits: 6,
            period: 30,
            algorithm: .sha1,
            allowSeedSwap: false
        )
        if case .accountError(let message) = invalidText {
            XCTAssertEqual(message, Messages.badAccountText)
        } else {
            XCTFail("expected accountError for invalid service text")
        }
        XCTAssertTrue(try store.entries(vaultId: vault.id).isEmpty)

        let invalidKey = AccountAddition.manual(
            store: store,
            vaultId: vault.id,
            service: "Acme",
            account: "mira",
            secret: "0189",
            counter: false,
            digits: 6,
            period: 30,
            algorithm: .sha1,
            allowSeedSwap: false
        )
        if case .keyError(let message) = invalidKey {
            XCTAssertEqual(message, Messages.invalidKey)
        } else {
            XCTFail("expected keyError for invalid setup key")
        }
        XCTAssertTrue(try store.entries(vaultId: vault.id).isEmpty)
    }

    @MainActor
    func testHandleOmitsFolderFromToastWhenFolderMoveFails() throws {
        let model = AppModel(directory: directory)
        let key = KeychainWrappingKey(SymmetricKey(size: .bits256))
        try model.store.create(protection: .device(key: .wrapping(key: key)))
        let data = VaultData.load(model.store)
        let vault = try XCTUnwrap(data.personal)
        let result = try model.store.addFromUriWithNames(
            vaultId: vault.id,
            uri: Data("otpauth://totp/GitHub:mira?secret=JBSWY3DPEHPK3PXP&issuer=GitHub".utf8),
            issuer: "GitHub",
            label: "mira",
            allowSeedSwap: false
        )
        let missingFolder = FolderView(
            id: "00000000-0000-0000-0000-000000000000",
            vaultId: vault.id,
            name: "Ghost",
            parentId: nil
        )

        let outcome = model.handle(result, name: "GitHub · mira", vault: vault, folder: missingFolder, data: data) {}
        XCTAssertNil(outcome)
        XCTAssertEqual(model.toast?.text, Messages.added("GitHub", to: vault.name))
    }
}
