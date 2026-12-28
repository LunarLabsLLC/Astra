import AstraFFI
import XCTest
@testable import AstraCore

final class PresentationTests: XCTestCase {
    private func entry(issuer: String? = "GitHub", label: String = "mira-okafor", custom: String? = nil, folder: String? = nil) -> EntryView {
        EntryView(id: "e1", vaultId: "v1", vaultName: "Personal", issuer: issuer, label: label, customName: custom, domains: [], folderId: folder, favourite: false, kind: .totp(periodSeconds: 30), digits: 6)
    }

    func testSyncUploadLimitsHaveLocalRecoveryCopy() {
        for error in [AstraError.SyncUploadTooLarge, .SyncHttp(status: 413)] {
            XCTAssertTrue(SyncMessages.isUploadLimit(error))
            XCTAssertTrue(SyncMessages.failure(error, server: SyncMessages.defaultServer).contains("Your codes still work"))
        }
        XCTAssertFalse(SyncMessages.isUploadLimit(.InvalidData))
        XCTAssertFalse(SyncMessages.isUploadLimit(.SyncIntegrity))
        XCTAssertFalse(SyncMessages.isUploadLimit(.SyncHttp(status: 429)))
    }

    func testPairingOnlyRetriesMistakesInTheSubmittedCredential() {
        let password = Credential.password(password: Data())
        let key = Credential.recoveryKey(recoveryKey: Data())
        XCTAssertEqual(SyncMessages.pairingCredentialFailure(.WrongCredential, credential: password), "That password isn’t right.")
        for error in [AstraError.WrongCredential, .RecoveryKeyMistyped, .InvalidInput] {
            XCTAssertEqual(SyncMessages.pairingCredentialFailure(error, credential: key), "That Recovery Key isn’t right. Check each group against your copy.")
        }
        XCTAssertNil(SyncMessages.pairingCredentialFailure(.WrongCredential, credential: nil))
        XCTAssertNil(SyncMessages.pairingCredentialFailure(.InvalidInput, credential: password))
        XCTAssertNil(SyncMessages.pairingCredentialFailure(.PairingExpired, credential: key))
        XCTAssertNil(SyncMessages.pairingCredentialFailure(.PairingIncomplete, credential: password))
        XCTAssertEqual(SyncMessages.failure(.PairingIncomplete, server: SyncMessages.defaultServer),
                       "The new device may already have been added. Try again to finish pairing.")
    }

    func testSyncDeleteFailureMessages() {
        XCTAssertEqual(
            SyncMessages.deleteFailure(.Unsupported, server: SyncMessages.defaultServer),
            "This server doesn’t support deleting sync accounts."
        )
        XCTAssertEqual(
            SyncMessages.deleteFailure(.DeviceRevoked, server: SyncMessages.defaultServer),
            "This iPhone was revoked. Delete the sync account from another device."
        )
    }

    func testTitleIsTheCustomNameThenTheServiceThenTheAccount() {
        XCTAssertEqual(AccountText.title(entry()), "GitHub")
        XCTAssertEqual(AccountText.title(entry(custom: "Calder release bot")), "Calder release bot")
        XCTAssertEqual(AccountText.title(entry(issuer: nil)), "mira-okafor")
    }

    func testSecondLineShowsTheServiceBeforeTheAccountWhenACustomNameIsSet() {
        XCTAssertEqual(AccountText.subtitle(entry()), "mira-okafor")
        XCTAssertEqual(AccountText.subtitle(entry(custom: "Calder release bot")), "GitHub · mira-okafor")
        XCTAssertNil(AccountText.subtitle(entry(issuer: nil)))
    }

    func testListKeepsDistinctLabelsAndSkipsRepeatedNames() {
        XCTAssertNil(AccountText.subtitle(entry(label: "GitHub")))
        XCTAssertEqual(AccountText.subtitle(entry(label: "mira+team@example.com", custom: "GitHub")), "mira+team@example.com")
        XCTAssertEqual(AccountText.subtitle(entry(custom: "mira-okafor")), "GitHub")
        XCTAssertEqual(AccountText.monogram("Calder Works"), "CW")
        XCTAssertEqual(AccountText.monogram("Local"), "L")
    }

    func testPlaceJoinsVaultAndFolder() {
        XCTAssertEqual(AccountText.place(vault: "Personal", folder: "Dev tools"), "Personal › Dev tools")
        XCTAssertEqual(AccountText.place(vault: "Personal", folder: nil), "Personal")
    }

    func testCodesAreGroupedInHalvesAndSpokenAsDigits() {
        XCTAssertEqual(CodeText.grouped("482913"), "482 913")
        XCTAssertEqual(CodeText.grouped("48291312"), "4829 1312")
        XCTAssertEqual(CodeText.grouped("1234"), "1234")
        XCTAssertEqual(CodeText.spoken("067241"), "0 6 7, 2 4 1")
    }

    func testLockDelaysHaveNoNeverAndCountFromTheLastTouch() {
        XCTAssertEqual(LockDelay.choices.map(LockDelay.label), ["Immediately", "30 seconds", "1 minute", "5 minutes", "15 minutes"])
        XCTAssertEqual(LockDelay.standard, 60)
        let start = Date(timeIntervalSince1970: 1_000)
        XCTAssertFalse(LockDelay.expired(lastActivity: start, now: start.addingTimeInterval(59), delay: 60))
        XCTAssertTrue(LockDelay.expired(lastActivity: start, now: start.addingTimeInterval(60), delay: 60))
        XCTAssertFalse(LockDelay.expired(lastActivity: start, now: start.addingTimeInterval(29), delay: 0))
        XCTAssertTrue(LockDelay.expired(lastActivity: start, now: start.addingTimeInterval(30), delay: 0))
    }

    func testRecoveryKeySplitsIntoFourteenGroups() {
        let key = ["A7KQ", "2MXD", "9FTR", "C4HP", "W6NB", "J3YE", "5G8S", "Z8VA", "R2SM", "K7DX", "H4QC", "T9PF", "6WJN", "E3BY"].joined(separator: "-")
        XCTAssertEqual(RecoveryKeyText.groups(key).count, 14)
        XCTAssertEqual(RecoveryKeyText.groups(key).first, "A7KQ")
    }

    func testMessagesUseTheApprovedWording() {
        XCTAssertEqual(Messages.moved("GitLab", vault: "Personal", folder: "Money"), "GitLab moved to Personal › Money.")
        XCTAssertEqual(Messages.moved("GitLab", vault: "Personal", folder: nil), "GitLab moved to Personal with no folder.")
        XCTAssertEqual(Messages.folderDeleted("Dev tools", accounts: 2, vault: "Personal"), "Dev tools deleted. Its 2 accounts are in Personal with no folder.")
        XCTAssertEqual(Messages.folderDeleted("Dev tools", accounts: 0, vault: "Personal"), "Dev tools deleted.")
        XCTAssertFalse(Messages.copied.contains("erase"))
        XCTAssertEqual(Messages.notSetUpAgain(check: "Face ID", hasPassword: false).1, "Astra will ask for your Recovery Key next time.")
    }

    func testAWriteRefusedDuringSyncSaysAstraIsSyncing() {
        XCTAssertEqual(Messages.failure(AstraError.Busy, otherwise: Messages.notSetupCode), Messages.syncBusy)
        XCTAssertEqual(Messages.failure(AstraError.Busy, otherwise: Messages.badName), Messages.syncBusy)
    }

    func testAChangeHeldByAKeyUpdateSaysHowToFinishIt() {
        XCTAssertEqual(Messages.failure(AstraError.RotationRequired, otherwise: Messages.folderFailed), Messages.keyUpdateHeld)
        XCTAssertEqual(Messages.failure(AstraError.Storage, otherwise: Messages.folderFailed), Messages.folderFailed)
        XCTAssertTrue(Messages.keyUpdateHeld.contains("nothing was changed"))
        XCTAssertTrue(Messages.keyUpdateHeld.contains("Resume"))
    }

    func testSearchCountNamesTheFilteredVault() {
        XCTAssertEqual(Messages.searchCount(1, of: 1, in: "Calder Works"), "1 of 1 account · Calder Works")
        XCTAssertEqual(Messages.searchCount(2, of: 5, in: nil), "2 of 5 accounts · all vaults")
    }

    func testTheRecoveryKeyFileHasFourGroupsALine() {
        let key = (1...14).map { String(format: "%04d", $0) }.joined(separator: "-")
        let text = Messages.recoveryFile(key, date: "29 November 2026", hasPassword: false)
        XCTAssertTrue(text.hasPrefix("Astra Recovery Key\n\n0001 0002 0003 0004\n"))
        XCTAssertTrue(text.contains("\n0013 0014\n\nMade on 29 November 2026.\n"))
        XCTAssertFalse(text.contains("master password"))
    }

    func testVaultDeletionMessages() {
        XCTAssertEqual(Messages.vaultDeleted("Calder Works", accounts: 3, toTrash: false), "Calder Works deleted. Its 3 accounts are in Personal.")
        XCTAssertEqual(Messages.vaultDeleted("Calder Works", accounts: 3, toTrash: true), "Calder Works deleted. Its 3 accounts are in Trash and restore to Personal.")
        XCTAssertEqual(Messages.vaultDeleted("Calder Works", accounts: 0, toTrash: true), "Calder Works deleted.")
    }

    func testPasswordStrengthReadsAsAWordAndABar() {
        XCTAssertEqual(PasswordText.strength(.veryStrong), "Very strong")
        XCTAssertEqual(PasswordText.bars(.weak), 1)
        XCTAssertEqual(passwordStrength(password: Data("7 chars".utf8)), .weak)
        XCTAssertEqual(passwordStrength(password: Data("8 letter".utf8)), .fair)
    }
}
