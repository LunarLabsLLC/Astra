import AstraFFI
import CryptoKit
import XCTest
@testable import AstraCore

@MainActor
private final class FakeDeviceService: DeviceService {
    var devices: [SyncedDevice] = []
    var listError: Error?
    var status: RotationStatus? = .idle
    var key: DeviceKey? = .wrapping(key: KeychainWrappingKey(SymmetricKey(size: .bits256)))
    var keyError: Error?
    var revokeError: Error?
    var statusAfterRevokeError: RotationStatus? = .idle
    var committedBeforeRevokeError = false
    var continueError: Error?
    var syncError: Error?
    var prompts: [String] = []
    var revoked: [(id: String, credential: Credential, key: DeviceKey?, password: Data?)] = []
    var continued: [(key: DeviceKey?, password: Data?)] = []
    var hasPassword = true
    var needsReentry = false
    var hardwareProtected = true
    var reentered: [Data] = []
    var reentryRecoveryKeys: [Data?] = []
    var reenterError: Error?
    var syncs = 0
    var toasts: [String] = []

    func syncedDevices() async throws -> [SyncedDevice] {
        if let listError { throw listError }
        return devices
    }

    func rotationStatus() -> RotationStatus? { status }

    func deviceKey(reason: String) async throws -> DeviceKey? {
        prompts.append(reason)
        if let keyError { throw keyError }
        return key
    }

    func revokeDevice(_ id: String, credential: Credential, key: DeviceKey?, password: Data?) async throws {
        revoked.append((id, credential, key, password))
        if let revokeError {
            status = statusAfterRevokeError
            if committedBeforeRevokeError { devices.removeAll { $0.deviceId == id } }
            throw revokeError
        }
        dropPasswordUnless(password)
        devices.removeAll { $0.deviceId == id }
    }

    func continueRotation(key: DeviceKey?, password: Data?) async throws {
        continued.append((key, password))
        if let continueError { throw continueError }
        dropPasswordUnless(password)
        status = .idle
    }

    private func dropPasswordUnless(_ password: Data?) {
        if hasPassword && password == nil {
            hasPassword = false
            needsReentry = true
        }
    }

    func passwordNeedsReentry() -> Bool { needsReentry }

    func reenterPassword(_ password: Data, recoveryKey: Data?) async throws {
        reentered.append(password)
        reentryRecoveryKeys.append(recoveryKey)
        if let reenterError { throw reenterError }
        hasPassword = true
        needsReentry = false
    }

    func syncForKeyUpdate() async throws {
        syncs += 1
        if let syncError { throw syncError }
    }

    func show(_ text: String, failure: Bool) {
        toasts.append(text)
    }
}

@MainActor
final class DevicesModelTests: XCTestCase {
    private let now = Date(timeIntervalSince1970: 1_800_000_000)
    private var service: FakeDeviceService!
    private var model: DevicesModel!

    override func setUp() async throws {
        service = FakeDeviceService()
        let ms = UInt64(now.timeIntervalSince1970 * 1000)
        service.devices = [
            SyncedDevice(deviceId: "ccccccccdddd", thisDevice: false, enrolledMs: ms - 200_000_000, lastSeenMs: nil, label: nil),
            SyncedDevice(deviceId: "aaaaaaaabbbb", thisDevice: false, enrolledMs: ms - 900_000_000, lastSeenMs: ms - 600_000, label: nil),
            SyncedDevice(deviceId: "1111111122223333", thisDevice: true, enrolledMs: ms - 300_000_000, lastSeenMs: ms, label: nil),
            SyncedDevice(deviceId: "eeeeeeeeffff", thisDevice: false, enrolledMs: ms - 900_000_000, lastSeenMs: ms - 7_200_000, label: nil),
        ]
        model = DevicesModel(service: service, thisPlatform: "iPhone")
    }

    private func loaded() -> [DeviceInfo] {
        guard case .loaded(let devices) = model.list else { return [] }
        return devices
    }

    private func device(_ prefix: String) -> DeviceInfo {
        loaded().first { $0.id.hasPrefix(prefix) }!
    }

    func testTheListPutsThisDeviceFirstThenMostRecentlySeenAndNeverSeenLast() async {
        XCTAssertEqual(model.list, .loading)
        await model.load()
        XCTAssertEqual(loaded().map(\.name), ["Device 11111111", "Device aaaaaaaa", "Device eeeeeeee", "Device cccccccc"])
        let this = loaded()[0]
        XCTAssertTrue(this.detail(now: now).hasPrefix("This device · iPhone · Added "))
        XCTAssertEqual(this.systemImage, "iphone")
        XCTAssertEqual(loaded()[1].detail(now: now), "Last seen 10 min ago")
        XCTAssertEqual(loaded()[1].spoken(now: now), "Device aaaaaaaa, last seen 10 minutes ago")
        XCTAssertEqual(loaded()[2].detail(now: now), "Last seen 2 h ago")
        XCTAssertTrue(loaded()[3].detail(now: now).hasPrefix("Added "))
    }

    func testRelativeTimesFollowTheSyncFormatterRules() {
        XCTAssertEqual(DeviceInfo.relative(now.addingTimeInterval(-20), now: now, spoken: false), "just now")
        XCTAssertEqual(DeviceInfo.relative(now.addingTimeInterval(-60), now: now, spoken: true), "1 minute ago")
        XCTAssertEqual(DeviceInfo.relative(now.addingTimeInterval(-3 * 3600), now: now, spoken: true), "3 hours ago")
        XCTAssertEqual(DeviceInfo.relative(now.addingTimeInterval(-10 * 86400), now: now, spoken: false),
                       DeviceInfo.day(now.addingTimeInterval(-10 * 86400), spoken: false))
    }

    func testALoadFailureShowsTheErrorStateAndARevokedDeviceIsFlagged() async {
        service.listError = AstraError.SyncHttp(status: 503)
        await model.load()
        XCTAssertEqual(model.list, .failed)
        XCTAssertFalse(model.thisDeviceRevoked)
        service.listError = AstraError.DeviceRevoked
        await model.load()
        XCTAssertTrue(model.thisDeviceRevoked)
    }

    func testRotationStatusMapsToTheInterruptedBanner() {
        for (status, interrupted) in [(RotationStatus.idle, false), (.local, false), (.delivering, true),
                                      (.unconfirmed(revokingDeviceId: nil), true)] {
            service.status = status
            model.refreshRotation()
            XCTAssertEqual(model.interrupted, interrupted, "\(status)")
        }
        service.status = .unconfirmed(revokingDeviceId: "aaaaaaaabbbb")
        model.refreshRotation()
        XCTAssertEqual(model.revokingName, "Device aaaaaaaa")
        service.status = .delivering
        model.refreshRotation()
        XCTAssertNil(model.revokingName)
    }

    func testARevokeWithTheDeviceKeyReportsSuccessAndRefreshesTheList() async {
        await model.load()
        let laptop = device("aaaa")
        let outcome = await model.revoke(laptop, with: .device)
        XCTAssertEqual(outcome, .revoked)
        XCTAssertEqual(service.prompts, ["Revoke Device aaaaaaaa"])
        guard case .device = service.revoked.first?.credential else { return XCTFail("not a device credential") }
        XCTAssertNil(service.revoked.first?.key)
        XCTAssertEqual(service.toasts, ["Device aaaaaaaa revoked. Encryption keys updated."])
        XCTAssertFalse(loaded().contains(laptop))
        XCTAssertNil(model.progress)
    }

    func testAPasswordRevokeAlsoPassesTheDeviceKeyAndPasswordToReseal() async {
        await model.load()
        let outcome = await model.revoke(device("aaaa"), with: .password(Data("pw".utf8)))
        XCTAssertEqual(outcome, .revoked)
        let call = service.revoked.first
        guard case .password = call?.credential else { return XCTFail("not a password credential") }
        XCTAssertNotNil(call?.key)
        XCTAssertEqual(call?.password, Data("pw".utf8))
    }

    func testThisDeviceIsNeverRevokedAndNothingRunsWhileARotationIsPending() async {
        await model.load()
        let outcome = await model.revoke(device("1111"), with: .device)
        XCTAssertEqual(outcome, .cancelled)
        service.status = .delivering
        model.refreshRotation()
        let blocked = await model.revoke(device("aaaa"), with: .device)
        XCTAssertEqual(blocked, .cancelled)
        XCTAssertTrue(service.revoked.isEmpty)
        XCTAssertTrue(service.prompts.isEmpty)
    }

    func testCancellingTheSystemPromptChangesNothing() async {
        await model.load()
        service.keyError = DeviceKeyError.Cancelled
        let outcome = await model.revoke(device("aaaa"), with: .device)
        XCTAssertEqual(outcome, .cancelled)
        XCTAssertTrue(service.revoked.isEmpty)
        XCTAssertTrue(service.toasts.isEmpty)
    }

    func testRevokeErrorsMapByRotationStatus() async {
        await model.load()
        let laptop = device("aaaa")
        service.revokeError = AstraError.SyncHttp(status: 503)
        let nothing = await model.revoke(laptop, with: .device)
        XCTAssertEqual(nothing, .failed("Nothing was changed. Device aaaaaaaa can still sync. Check your connection and try again."))

        service.revokeError = AstraError.SyncHttp(status: 429)
        let limited = await model.revoke(laptop, with: .device)
        XCTAssertEqual(limited, .failed("Too many changes right now. Try again in a few minutes."))

        service.revokeError = AstraError.WrongCredential
        let wrongPassword = await model.revoke(laptop, with: .password(Data("x".utf8)))
        XCTAssertEqual(wrongPassword, .wrongCredential("That password isn’t right."))
        let wrongKey = await model.revoke(laptop, with: .recoveryKey(Data("x".utf8)))
        XCTAssertEqual(wrongKey, .wrongCredential("That Recovery Key isn’t right. Check each group against your copy."))

        service.revokeError = AstraError.CredentialTooWeak
        let weak = await model.revoke(laptop, with: .device)
        XCTAssertEqual(weak, .useFallback)

        service.revokeError = AstraError.SyncHttp(status: 503)
        service.statusAfterRevokeError = .unconfirmed(revokingDeviceId: laptop.id)
        let unknown = await model.revoke(laptop, with: .device)
        XCTAssertEqual(unknown, .interrupted)
        XCTAssertTrue(model.interrupted)

        service.status = .idle
        model.refreshRotation()
        service.statusAfterRevokeError = .delivering
        let committed = await model.revoke(laptop, with: .device)
        XCTAssertEqual(committed, .interrupted)

        service.status = .idle
        model.refreshRotation()
        service.statusAfterRevokeError = nil
        let unread = await model.revoke(laptop, with: .device)
        XCTAssertEqual(unread, .failed("Astra couldn’t revoke Device aaaaaaaa. Check your connection and try again."))
        XCTAssertTrue(service.toasts.isEmpty)
    }

    func testARevokeCommittedBeforeATransientSyncErrorReportsSuccess() async {
        await model.load()
        let laptop = device("aaaa")
        service.revokeError = AstraError.SyncHttp(status: 429)
        service.committedBeforeRevokeError = true
        let outcome = await model.revoke(laptop, with: .device)
        XCTAssertEqual(outcome, .revoked)
        XCTAssertEqual(service.toasts, ["Device aaaaaaaa revoked. Encryption keys updated."])
        XCTAssertFalse(loaded().contains(laptop))
        XCTAssertNil(model.progress)
    }

    func testOnlyAVerifiedStillActiveDeviceSaysNothingChangedAndIntegrityErrorsNeverCountAsSuccess() async {
        await model.load()
        let laptop = device("aaaa")
        service.revokeError = AstraError.SyncTransport
        let offline = await model.revoke(laptop, with: .device)
        XCTAssertEqual(offline, .failed("Nothing was changed. Device aaaaaaaa can still sync. Check your connection and try again."))
        XCTAssertTrue(loaded().contains(laptop))

        service.listError = AstraError.SyncTransport
        let unverified = await model.revoke(laptop, with: .device)
        XCTAssertEqual(unverified, .failed("Astra couldn’t revoke Device aaaaaaaa. Check your connection and try again."))
        service.listError = nil

        service.committedBeforeRevokeError = true
        service.revokeError = AstraError.SyncIntegrity
        let integrity = await model.revoke(laptop, with: .device)
        XCTAssertEqual(integrity, .failed("Astra couldn’t revoke Device aaaaaaaa. Check your connection and try again."))
        XCTAssertTrue(service.toasts.isEmpty)
    }

    func testUnlockResumesAnInterruptedRotationWithTheUnlockKeyAndNoSecondPrompt() async {
        service.status = .unconfirmed(revokingDeviceId: "aaaaaaaabbbb")
        await model.unlocked(key: service.key)
        XCTAssertEqual(service.continued.count, 1)
        XCTAssertNotNil(service.continued.first?.key)
        XCTAssertTrue(service.prompts.isEmpty)
        XCTAssertEqual(service.syncs, 0)
        XCTAssertFalse(model.interrupted)
        XCTAssertEqual(service.toasts, ["Device aaaaaaaa revoked. Encryption keys updated."])
        XCTAssertNil(model.progress)
    }

    func testUnlockAfterAPasswordAsksForTheDeviceKeyToResume() async {
        service.status = .delivering
        await model.unlocked(key: nil)
        XCTAssertEqual(service.prompts, ["Finish the key update"])
        XCTAssertEqual(service.continued.count, 1)
        XCTAssertEqual(service.toasts, ["Encryption keys updated."])
    }

    func testUnlockWithNothingPendingJustSyncs() async {
        await model.unlocked(key: service.key)
        XCTAssertEqual(service.syncs, 1)
        XCTAssertTrue(service.continued.isEmpty)
        XCTAssertFalse(model.keysReplaced)
    }

    func testAKeyUpdateFromAnotherDeviceShowsTheNoticeAndTakesTheNewKey() async {
        service.syncError = AstraError.KeyUpdateRequired
        model.syncFailed(.KeyUpdateRequired)
        await model.unlocked(key: service.key)
        XCTAssertTrue(model.keysReplaced)
        XCTAssertEqual(service.continued.count, 1)
        XCTAssertTrue(service.toasts.isEmpty)
    }

    func testAFailedResumeKeepsTheBannerAndShowsTheError() async {
        service.status = .unconfirmed(revokingDeviceId: nil)
        model.refreshRotation()
        service.continueError = AstraError.SyncHttp(status: 503)
        service.status = .unconfirmed(revokingDeviceId: nil)
        await model.resume()
        XCTAssertTrue(model.interrupted)
        XCTAssertTrue(model.resumeFailed)
        XCTAssertFalse(model.resuming)
        XCTAssertNil(model.progress)

        service.continueError = nil
        await model.resume()
        XCTAssertFalse(model.interrupted)
        XCTAssertFalse(model.resumeFailed)
    }

    func testAResumeCancelledAtThePromptIsNotAFailure() async {
        service.status = .delivering
        model.refreshRotation()
        service.keyError = AstraError.DeviceKey(reason: .Cancelled)
        await model.resume()
        XCTAssertTrue(model.interrupted)
        XCTAssertFalse(model.resumeFailed)
        XCTAssertTrue(service.continued.isEmpty)
    }

    func testLockingClearsDeviceState() async {
        await model.load()
        model.syncFailed(.DeviceRevoked)
        model.syncFailed(.KeyUpdateRequired)
        service.needsReentry = true
        model.refreshReentry()
        model.reset()
        XCTAssertEqual(model.list, .loading)
        XCTAssertFalse(model.thisDeviceRevoked)
        XCTAssertFalse(model.keysReplaced)
        XCTAssertNil(model.reentry)
    }

    func testLabelsGiveTheNameAndPlatformAndTheIdIsOnlyAFallback() async {
        let ms = UInt64(now.timeIntervalSince1970 * 1000)
        service.devices = [
            SyncedDevice(deviceId: "1111111122223333", thisDevice: true, enrolledMs: ms, lastSeenMs: ms,
                         label: DeviceLabel(name: "Work iPhone", platform: "iPhone")),
            SyncedDevice(deviceId: "aaaaaaaabbbb", thisDevice: false, enrolledMs: ms, lastSeenMs: ms - 600_000,
                         label: DeviceLabel(name: "Linux laptop", platform: "Linux")),
            SyncedDevice(deviceId: "ccccccccdddd", thisDevice: false, enrolledMs: ms, lastSeenMs: nil, label: nil),
        ]
        await model.load()
        XCTAssertEqual(loaded().map(\.name), ["Work iPhone", "Linux laptop", "Device cccccccc"])
        let laptop = device("aaaa")
        XCTAssertEqual(laptop.platform, "Linux")
        XCTAssertEqual(laptop.systemImage, "laptopcomputer")
        XCTAssertEqual(laptop.detail(now: now), "Linux · Last seen 10 min ago")
        XCTAssertEqual(laptop.spoken(now: now), "Linux laptop, Linux, last seen 10 minutes ago")
        XCTAssertNil(device("cccc").platform)
        XCTAssertTrue(loaded()[0].detail(now: now).hasPrefix("This device · iPhone · Added "))

        let outcome = await model.revoke(laptop, with: .password(Data("pw".utf8)))
        XCTAssertEqual(outcome, .revoked)
        XCTAssertEqual(service.prompts, ["Revoke Linux laptop"])
        XCTAssertEqual(service.toasts, ["Linux laptop revoked. Encryption keys updated."])

        service.status = .unconfirmed(revokingDeviceId: "ccccccccdddd")
        model.refreshRotation()
        XCTAssertEqual(model.revokingName, "Device cccccccc")
    }

    func testThePasswordIsAskedForFirstSoRevokingKeepsThisIPhonesPassword() {
        XCTAssertEqual(DevicesModel.revokeStep(hardware: true, password: true, recoveryKey: true), .password)
        XCTAssertEqual(DevicesModel.revokeStep(hardware: false, password: true, recoveryKey: false), .password)
        XCTAssertEqual(DevicesModel.revokeStep(hardware: true, password: false, recoveryKey: true), .device)
        XCTAssertEqual(DevicesModel.revokeStep(hardware: true, password: false, recoveryKey: false), .device)
        XCTAssertEqual(DevicesModel.revokeStep(hardware: false, password: false, recoveryKey: true), .recoveryKey)
    }

    func testAKeychainOnlyIPhoneWithNoPasswordOrRecoveryKeyCannotRevoke() {
        XCTAssertEqual(DevicesModel.revokeStep(hardware: false, password: false, recoveryKey: false),
                       .unavailable("Revoking a device from this iPhone needs a master password or a Recovery Key, and this vault has neither. Revoke it from another device."))
    }

    func testAPasswordRevokeKeepsThePasswordAndAsksForNothingAfterwards() async {
        await model.load()
        _ = await model.revoke(device("aaaa"), with: .password(Data("pw".utf8)))
        XCTAssertTrue(service.hasPassword)
        XCTAssertNil(model.reentry)
    }

    func testARecoveryKeyRevokeThatDropsThePasswordAsksForItAgain() async {
        await model.load()
        _ = await model.revoke(device("aaaa"), with: .recoveryKey(Data("key".utf8)))
        XCTAssertEqual(model.reentry, "Your encryption keys were updated. Enter your master password to continue.")
    }

    func testUnlockingWithThePasswordPassesItToTheResumeSoNothingIsAskedAgain() async {
        service.status = .unconfirmed(revokingDeviceId: "aaaaaaaabbbb")
        await model.unlocked(key: nil, password: Data("pw".utf8))
        XCTAssertEqual(service.continued.first?.password, Data("pw".utf8))
        XCTAssertTrue(service.hasPassword)
        XCTAssertNil(model.reentry)
    }

    func testAKeyUpdateTakenAfterAPasswordUnlockKeepsThePassword() async {
        service.syncError = AstraError.KeyUpdateRequired
        await model.unlocked(key: service.key, password: Data("pw".utf8))
        XCTAssertEqual(service.continued.first?.password, Data("pw".utf8))
        XCTAssertNil(model.reentry)
    }

    func testAKeyUpdateTakenAfterFaceIDAsksForThePasswordWithTheOtherDeviceHint() async {
        service.syncError = AstraError.KeyUpdateRequired
        await model.unlocked(key: service.key)
        XCTAssertNil(service.continued.first?.password)
        XCTAssertEqual(model.reentry, "Your encryption keys were updated on another device. Enter your master password to continue.")

        let error = await model.reenter(Data("pw".utf8))
        XCTAssertNil(error)
        XCTAssertEqual(service.reentered, [Data("pw".utf8)])
        XCTAssertNil(model.reentry)
        XCTAssertTrue(service.hasPassword)
    }

    func testAResumeWithoutAPasswordAsksForItWithoutClaimingAnotherDevice() async {
        service.status = .unconfirmed(revokingDeviceId: nil)
        model.refreshRotation()
        await model.resume()
        XCTAssertEqual(model.reentry, "Your encryption keys were updated. Enter your master password to continue.")
    }

    func testAnEarlierPostponedReentryIsAskedForAgainOnTheNextUnlock() async {
        service.needsReentry = true
        await model.unlocked(key: service.key)
        XCTAssertNotNil(model.reentry)
        model.postponeReentry()
        XCTAssertNil(model.reentry)
        XCTAssertTrue(service.reentered.isEmpty)
        model.reset()
        await model.unlocked(key: service.key)
        XCTAssertEqual(model.reentry, "Your encryption keys were updated. Enter your master password to continue.")
    }

    func testKeychainReentryRestartsAfterCancelAndRejectsAWrongRecoveryKey() async {
        service.hardwareProtected = false
        service.needsReentry = true
        await model.unlocked(key: service.key)
        XCTAssertTrue(model.asksForReentryRecoveryKey)

        let password = Data("master password".utf8)
        _ = await model.reenter(password)
        XCTAssertTrue(service.reentered.isEmpty)

        let wrong = Data("wrong key".utf8)
        model.stageReentryRecoveryKey(wrong)
        model.postponeReentry()
        XCTAssertTrue(service.reentered.isEmpty)
        XCTAssertTrue(service.needsReentry)
        model.reset()
        await model.unlocked(key: service.key)
        XCTAssertTrue(model.asksForReentryRecoveryKey)

        model.stageReentryRecoveryKey(wrong)
        service.reenterError = AstraError.WrongCredential
        _ = await model.reenter(password)
        XCTAssertTrue(model.asksForReentryRecoveryKey)
        XCTAssertNotNil(model.reentryRecoveryError)
        XCTAssertTrue(service.needsReentry)

        let correct = Data("right key".utf8)
        model.stageReentryRecoveryKey(correct)
        service.reenterError = nil
        let error = await model.reenter(password)
        XCTAssertNil(error)
        XCTAssertEqual(service.reentryRecoveryKeys, [wrong, correct])
        XCTAssertNil(model.reentry)
        model.reset()
        await model.unlocked(key: service.key)
        XCTAssertNil(model.reentry)
    }

    func testReentryErrorsKeepThePromptOrCloseItWhenCancelledOrLocked() async {
        service.needsReentry = true
        model.refreshReentry()
        service.reenterError = AstraError.PasswordTooWeak
        let weak = await model.reenter(Data("a".utf8))
        XCTAssertEqual(weak, "Use at least 8 characters with 5 different characters.")
        XCTAssertNotNil(model.reentry)

        service.reenterError = AstraError.SyncTransport
        let failed = await model.reenter(Data("pw".utf8))
        XCTAssertEqual(failed, "Astra couldn’t save your master password. Try again.")
        XCTAssertNotNil(model.reentry)

        service.reenterError = DeviceKeyError.Cancelled
        let cancelled = await model.reenter(Data("pw".utf8))
        XCTAssertNil(cancelled)
        XCTAssertNil(model.reentry)
        XCTAssertTrue(service.needsReentry)

        model.refreshReentry()
        service.reenterError = AstraError.Locked
        let locked = await model.reenter(Data("pw".utf8))
        XCTAssertNil(locked)
        XCTAssertNil(model.reentry)
    }
}
