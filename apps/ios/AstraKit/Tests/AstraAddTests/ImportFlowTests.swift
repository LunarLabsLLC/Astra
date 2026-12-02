import AstraFFI
import CryptoKit
import XCTest
@testable import AstraAdd
@testable import AstraCore

final class ImportFlowTests: XCTestCase {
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

    func testCopyAndPluralsMatchSpecification() {
        XCTAssertEqual(ImportText.accountsFound(1), "1 account found")
        XCTAssertEqual(ImportText.accountsFound(4), "4 accounts found")
        XCTAssertEqual(ImportText.accountsImported(1), "1 account imported")
        XCTAssertEqual(ImportText.accountsImported(3), "3 accounts imported")
        XCTAssertEqual(ImportText.importButtonTitle(selected: 0), "Choose accounts to import")
        XCTAssertEqual(ImportText.importButtonTitle(selected: 1), "Import 1 account")
        XCTAssertEqual(ImportText.importButtonTitle(selected: 5), "Import 5 accounts")
        XCTAssertNil(ImportText.withoutOtpLine(0))
        XCTAssertEqual(ImportText.withoutOtpLine(1), "1 other item in this file has no two-step code.")
        XCTAssertEqual(ImportText.withoutOtpLine(7), "7 other items in this file have no two-step code.")
        XCTAssertEqual(ImportText.placeSentence(vault: "Personal", folder: nil), "Into Personal, with no folder.")
        XCTAssertEqual(ImportText.placeSentence(vault: "Personal", folder: "Work"), "Into Personal › Work.")
    }

    func testWholeFileErrorMessagesCoverEveryImportFailure() {
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .unknownFormat), app: .protonPass),
            "Astra can't read this file as a Proton Pass export. Check it's the file from the steps above. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .malformed), app: .bitwarden),
            "Astra can't read this file as a Bitwarden export. Check it's the file from the steps above. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .accountEncrypted), app: .bitwarden),
            "This export only opens in Bitwarden. Export again and choose .json or Password protected. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .encryptedUnsupported), app: .protonPass),
            "Astra can't open an encrypted Proton Pass export. Export again without encryption. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .tooLarge), app: .protonAuthenticator),
            "This file is larger than Astra can import. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(AstraError.Import(reason: .tooManyItems), app: .protonAuthenticator),
            "This file is larger than Astra can import. Nothing was imported."
        )
        XCTAssertEqual(
            ImportText.wholeFileError(NSError(domain: NSCocoaErrorDomain, code: 257), app: .bitwarden),
            "Astra couldn't open this file. Nothing was imported."
        )
        XCTAssertTrue(ImportText.isPasswordRequired(AstraError.Import(reason: .passwordRequired)))
        XCTAssertTrue(ImportText.isWrongPassword(AstraError.Import(reason: .wrongPassword)))
    }

    func testDeleteWarningCopyMatchesEachFormatCategory() {
        let plainAuth = ImportText.deleteWarningText(fileName: "proton-auth.json", format: .protonAuthenticatorJson)
        XCTAssertTrue(plainAuth.contains("proton-auth.json holds your setup keys without protection."))
        XCTAssertTrue(plainAuth.contains(ImportText.deleteCopiesSentence))

        let plainManager = ImportText.deleteWarningText(fileName: "bitwarden.json", format: .bitwardenJson)
        XCTAssertTrue(plainManager.contains("bitwarden.json holds your passwords and setup keys without protection."))
        XCTAssertTrue(plainManager.contains(ImportText.deleteCopiesSentence))

        let locked = ImportText.deleteWarningText(fileName: "locked.json", format: .bitwardenPasswordProtectedJson)
        XCTAssertTrue(locked.contains("It's locked, but anyone who learns its password can make your codes."))
        XCTAssertTrue(locked.contains(ImportText.deleteCopiesSentence))
    }

    func testCandidateFormattingShowsNonDefaultSettingsOnly() {
        let common = ImportCandidate(
            index: 0,
            issuer: "GitHub",
            label: "mira@example.com",
            sourceName: nil,
            kind: .totp(periodSeconds: 30),
            algorithm: .sha1,
            digits: 6,
            warnings: [],
            matched: .new
        )
        XCTAssertEqual(ImportText.candidateTitle(common), "GitHub")
        XCTAssertEqual(ImportText.candidateDetail(common), "mira@example.com")

        let custom = ImportCandidate(
            index: 1,
            issuer: "Proton",
            label: "mira@proton.me",
            sourceName: nil,
            kind: .totp(periodSeconds: 60),
            algorithm: .sha256,
            digits: 8,
            warnings: [],
            matched: .new
        )
        XCTAssertEqual(ImportText.candidateDetail(custom), "mira@proton.me · 8 digits · every 60 seconds")

        let hotpNoIssuer = ImportCandidate(
            index: 2,
            issuer: nil,
            label: "ops@example.com",
            sourceName: nil,
            kind: .hotp(counter: 1),
            algorithm: .sha1,
            digits: 6,
            warnings: [.hotpCounterMayBeBehind],
            matched: .new
        )
        XCTAssertEqual(ImportText.candidateTitle(hotpNoIssuer), "ops@example.com")
        XCTAssertEqual(ImportText.candidateDetail(hotpNoIssuer), "counter-based")

        let blank = ImportCandidate(
            index: 3,
            issuer: nil,
            label: "",
            sourceName: nil,
            kind: .totp(periodSeconds: 30),
            algorithm: .sha1,
            digits: 6,
            warnings: [],
            matched: .new
        )
        XCTAssertEqual(ImportText.candidateTitle(blank), "Entry 4")
        XCTAssertNil(ImportText.candidateDetail(blank))
    }

    func testInPlaceFileReaderRejectsOversizedFiles() throws {
        let small = directory.appendingPathComponent("small.json")
        try Data("{\"items\":[]}".utf8).write(to: small)
        XCTAssertEqual(try ImportFileReader.readInPlace(url: small, maxBytes: 1024), Data("{\"items\":[]}".utf8))

        let big = directory.appendingPathComponent("big.json")
        try Data(repeating: 0x41, count: 64).write(to: big)
        XCTAssertThrowsError(try ImportFileReader.readInPlace(url: big, maxBytes: 32)) { error in
            XCTAssertEqual(error as? AstraError, .Import(reason: .tooLarge))
        }
    }

    func testPreviewAndApplyImportWithFolderDuplicatesSeedSwapAndWithoutOtp() throws {
        let (store, personal) = try newStore()
        let workFolder = try store.createFolder(vaultId: personal.id, name: "Work", parentId: nil)

        let existingUri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        guard case .added = try store.addFromUri(vaultId: personal.id, uri: Data(existingUri.utf8), allowSeedSwap: false) else {
            return XCTFail("expected initial add")
        }

        let bitwardenExport = """
        {
          "encrypted": false,
          "folders": [],
          "items": [
            {
              "type": 1,
              "name": "GitHub",
              "login": {
                "username": "alice",
                "totp": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
              }
            },
            {
              "type": 1,
              "name": "GitHub New Key",
              "login": {
                "username": "alice",
                "totp": "otpauth://totp/GitHub:alice?secret=GEZDGNBVGY3TQOJQ&issuer=GitHub"
              }
            },
            {
              "type": 1,
              "name": "GitLab",
              "login": {
                "username": "alice",
                "totp": "otpauth://totp/GitLab:alice?secret=MFRGGZDFMZTWQ2LK&issuer=GitLab"
              }
            },
            {
              "type": 1,
              "name": "GitLab Copy",
              "login": {
                "username": "alice",
                "totp": "otpauth://totp/GitLab:alice?secret=MFRGGZDFMZTWQ2LK&issuer=GitLab"
              }
            },
            {
              "type": 1,
              "name": "Password Only Login",
              "login": {
                "username": "alice"
              }
            },
            {
              "type": 1,
              "name": "Steam",
              "login": {
                "username": "alice",
                "totp": "steam://JBSWY3DPEHPK3PXP"
              }
            }
          ]
        }
        """

        let preview = try store.previewImport(vaultId: personal.id, file: Data(bitwardenExport.utf8), password: nil)
        XCTAssertEqual(preview.format, .bitwardenJson)
        XCTAssertEqual(preview.withoutOtp, 1)

        let plan = ImportReviewPlan(preview: preview)
        XCTAssertEqual(plan.newCandidates.count, 1)
        XCTAssertEqual(plan.seedSwapCandidates.count, 1)
        XCTAssertEqual(plan.notImportedRows.count, 3)
        XCTAssertEqual(plan.defaultSelection, Set(plan.newCandidates.map(\.index)))
        XCTAssertFalse(plan.defaultSelection.contains(plan.seedSwapCandidates[0].index))

        let summary = try store.applyImport(
            ticket: preview.ticket,
            selected: plan.orderedSelection(plan.defaultSelection),
            folderId: workFolder,
            progress: nil
        )
        XCTAssertEqual(summary.added, 1)

        let data = VaultData.load(store)
        let imported = try XCTUnwrap((data.entries[personal.id] ?? []).first { $0.issuer == "GitLab" })
        XCTAssertEqual(imported.folderId, workFolder)

        let afterNotImported = plan.notImportedAfterApply(selected: plan.defaultSelection)
        XCTAssertTrue(afterNotImported.contains { $0.reason == "Same account, different key. You left it out." })
        XCTAssertTrue(afterNotImported.contains { $0.reason == "Already in Astra" })
        XCTAssertTrue(afterNotImported.contains { $0.reason == "Listed twice in this file" })
        XCTAssertTrue(afterNotImported.contains { $0.reason == "A kind of code Astra doesn't make" })
    }

    func testAllDuplicatesPreviewFlagsAllAlreadyInAstra() throws {
        let (store, personal) = try newStore()
        let uri = "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"
        guard case .added = try store.addFromUri(vaultId: personal.id, uri: Data(uri.utf8), allowSeedSwap: false) else {
            return XCTFail("expected initial add")
        }
        let protonAuth = """
        {
          "version": 1,
          "entries": [
            {
              "id": "1",
              "content": {
                "uri": "otpauth://totp/GitHub:alice?secret=JBSWY3DPEHPK3PXP&issuer=GitHub",
                "entry_type": "Totp",
                "name": "GitHub"
              }
            }
          ]
        }
        """
        let preview = try store.previewImport(vaultId: personal.id, file: Data(protonAuth.utf8), password: nil)
        let plan = ImportReviewPlan(preview: preview)
        XCTAssertFalse(plan.hasImportable)
        XCTAssertTrue(plan.allAlreadyInAstra)
    }

    func testDroppingTheSourceAfterAnImportKeepsTheReviewOnScreen() throws {
        let (store, personal) = try newStore()
        let protonAuth = """
        {"version":1,"entries":[{"id":"1","content":{"uri":"otpauth://totp/Example:mira?secret=JBSWY3DPEHPK3PXP&issuer=Example","entry_type":"Totp","name":"Example"}}]}
        """
        let preview = try store.previewImport(vaultId: personal.id, file: Data(protonAuth.utf8), password: nil)
        var routed: ParsedImportSession? = ParsedImportSession(
            preview: preview,
            fileName: "export.json",
            fileData: Data(protonAuth.utf8),
            passwordData: Data("secret".utf8)
        )
        _ = try store.applyImport(ticket: preview.ticket, selected: [0], folderId: nil, progress: nil)
        routed?.dropSource()
        let kept = try XCTUnwrap(routed)
        XCTAssertTrue(kept.fileData.isEmpty)
        XCTAssertNil(kept.passwordData)
        XCTAssertEqual(kept.preview.ticket, preview.ticket)
    }

    func testProgressCountsAndFloorAndCopy() {
        let start = Date(timeIntervalSince1970: 1_000)
        var progress = ImportProgressModel(total: 24, started: start)
        XCTAssertEqual(progress.count, "0 of 24")
        XCTAssertNil(progress.advance(to: 12, at: start.addingTimeInterval(0.2)))
        XCTAssertEqual(progress.count, "12 of 24")
        XCTAssertEqual(progress.fraction, 0.5)
        XCTAssertNil(progress.advance(to: 3, at: start.addingTimeInterval(0.3)))
        XCTAssertEqual(progress.done, 12)
        XCTAssertEqual(progress.remainingMinimum(at: start.addingTimeInterval(0.25)), 0.75, accuracy: 0.0001)
        XCTAssertEqual(progress.remainingMinimum(at: start.addingTimeInterval(2)), 0)
        progress.finish()
        XCTAssertEqual(progress.fraction, 1)
        XCTAssertEqual(ImportText.importingTitle(1), "Importing 1 account")
        XCTAssertEqual(ImportText.importingTitle(24), "Importing 24 accounts")
        XCTAssertEqual(ImportText.progressAnnouncement(done: 6, total: 24), "6 of 24 imported")
    }

    func testQuarterAnnouncementsWaitThreeSecondsAndNeverQueue() {
        let start = Date(timeIntervalSince1970: 1_000)
        var progress = ImportProgressModel(total: 24, started: start)
        XCTAssertNil(progress.advance(to: 6, at: start.addingTimeInterval(1)))
        XCTAssertEqual(progress.advance(to: 12, at: start.addingTimeInterval(3.5)), "12 of 24 imported")
        XCTAssertNil(progress.advance(to: 18, at: start.addingTimeInterval(4)))
        XCTAssertNil(progress.advance(to: 20, at: start.addingTimeInterval(7)))
        XCTAssertNil(progress.advance(to: 24, at: start.addingTimeInterval(8)))
    }

    func testQuarterAnnouncementsSkipToTheLatestQuarter() {
        let start = Date(timeIntervalSince1970: 1_000)
        var progress = ImportProgressModel(total: 8, started: start)
        XCTAssertEqual(progress.advance(to: 7, at: start.addingTimeInterval(5)), "7 of 8 imported")
        XCTAssertNil(progress.advance(to: 8, at: start.addingTimeInterval(9)))
    }
}
