import AstraFFI
import Foundation
import UIKit

package struct DeviceInfo: Equatable, Identifiable {
    package let id: String
    package let name: String
    package let platform: String?
    package let thisDevice: Bool
    package let enrolled: Date?
    package let lastSeen: Date?

    package init(_ device: SyncedDevice, thisPlatform: String) {
        id = device.deviceId
        name = device.label?.name ?? Self.name(id: device.deviceId)
        platform = device.label?.platform ?? (device.thisDevice ? thisPlatform : nil)
        thisDevice = device.thisDevice
        enrolled = device.enrolledMs.map(Self.date)
        lastSeen = device.lastSeenMs.map(Self.date)
    }

    package static func name(id: String) -> String {
        "Device " + id.prefix(8)
    }

    package var systemImage: String {
        switch platform {
        case "iPhone", "iOS": "iphone"
        case "iPad": "ipad"
        case "Linux", "macOS", "Windows": "laptopcomputer"
        default: "desktopcomputer"
        }
    }

    package func detail(now: Date = Date()) -> String {
        parts(now: now, spoken: false).joined(separator: " · ")
    }

    package func spoken(now: Date = Date()) -> String {
        ([name] + parts(now: now, spoken: true)).joined(separator: ", ")
    }

    package func added(spoken: Bool = false) -> String? {
        enrolled.map { Self.day($0, spoken: spoken) }
    }

    package func seen(now: Date = Date(), spoken: Bool = false) -> String? {
        lastSeen.map { Self.relative($0, now: now, spoken: spoken) }
    }

    private func parts(now: Date, spoken: Bool) -> [String] {
        var parts: [String] = []
        if thisDevice { parts.append(spoken ? "this device" : "This device") }
        if let platform { parts.append(platform) }
        if !thisDevice, let seen = seen(now: now, spoken: spoken) {
            parts.append((spoken ? "last seen " : "Last seen ") + seen)
        } else if let added = added(spoken: spoken) {
            parts.append((spoken ? "added " : "Added ") + added)
        }
        return parts
    }

    package static func sorted(_ devices: [DeviceInfo]) -> [DeviceInfo] {
        devices.sorted { a, b in
            if a.thisDevice != b.thisDevice { return a.thisDevice }
            switch (a.lastSeen, b.lastSeen) {
            case let (x?, y?): return x > y
            case (.some, nil): return true
            case (nil, .some): return false
            case (nil, nil): return (a.enrolled ?? .distantFuture) < (b.enrolled ?? .distantFuture)
            }
        }
    }

    static func relative(_ date: Date, now: Date, spoken: Bool) -> String {
        let seconds = now.timeIntervalSince(date)
        if seconds < 60 { return "just now" }
        if seconds < 3600 {
            let minutes = Int(seconds / 60)
            return spoken ? "\(minutes) minute\(minutes == 1 ? "" : "s") ago" : "\(minutes) min ago"
        }
        if seconds < 86400 {
            let hours = Int(seconds / 3600)
            return spoken ? "\(hours) hour\(hours == 1 ? "" : "s") ago" : "\(hours) h ago"
        }
        if Calendar.current.isDate(date, inSameDayAs: now.addingTimeInterval(-86400)) { return "yesterday" }
        return day(date, spoken: spoken)
    }

    static func day(_ date: Date, spoken: Bool) -> String {
        date.formatted(.dateTime.day().month(spoken ? .wide : .abbreviated).year())
    }

    private static func date(_ milliseconds: UInt64) -> Date {
        Date(timeIntervalSince1970: Double(milliseconds) / 1000)
    }
}

package enum RevokeCredential: Equatable {
    case device
    case password(Data)
    case recoveryKey(Data)
}

package enum RevokeStep: Equatable {
    case device
    case password
    case recoveryKey
    case unavailable(String)
}

package enum RevokeOutcome: Equatable {
    case revoked
    case cancelled
    case useFallback
    case wrongCredential(String)
    case failed(String)
    case interrupted
}

@MainActor
package protocol DeviceService: AnyObject {
    func syncedDevices() async throws -> [SyncedDevice]
    func rotationStatus() -> RotationStatus?
    func deviceKey(reason: String) async throws -> DeviceKey?
    func revokeDevice(_ id: String, credential: Credential, key: DeviceKey?, password: Data?) async throws
    func continueRotation(key: DeviceKey?, password: Data?) async throws
    func syncForKeyUpdate() async throws
    func passwordNeedsReentry() -> Bool
    var hardwareProtected: Bool { get }
    func reenterPassword(_ password: Data, recoveryKey: Data?) async throws
    func show(_ text: String, failure: Bool)
}

@MainActor
package final class DevicesModel: ObservableObject {
    package enum List: Equatable {
        case loading
        case loaded([DeviceInfo])
        case failed
    }

    @Published package private(set) var list = List.loading
    @Published package private(set) var rotation = RotationStatus.idle
    @Published package private(set) var progress: String?
    @Published package private(set) var resuming = false
    @Published package private(set) var resumeFailed = false
    @Published package private(set) var thisDeviceRevoked = false
    @Published package var keysReplaced = false
    @Published package private(set) var reentry: String?

    @Published private var reentryRecoveryKey: Data?
    @Published package private(set) var reentryRecoveryError: String?

    package var asksForReentryRecoveryKey: Bool {
        service?.hardwareProtected == false && reentryRecoveryKey == nil
    }

    package weak var service: DeviceService?
    private let thisPlatform: String

    package init(service: DeviceService? = nil, thisPlatform: String? = nil) {
        self.service = service
        self.thisPlatform = thisPlatform ?? (UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")
    }

    package var interrupted: Bool {
        switch rotation {
        case .unconfirmed, .delivering, .replacingPassword: true
        default: false
        }
    }

    package var needsNewPassword: Bool {
        if case .replacingPassword = rotation { return true }
        return false
    }

    package var revokingName: String? {
        guard case .unconfirmed(let id?) = rotation else { return nil }
        if case .loaded(let devices) = list, let device = devices.first(where: { $0.id == id }) { return device.name }
        return DeviceInfo.name(id: id)
    }

    package func reset() {
        list = .loading
        rotation = .idle
        progress = nil
        resuming = false
        resumeFailed = false
        thisDeviceRevoked = false
        keysReplaced = false
        postponeReentry()
    }

    package static let noRevokeCredential = "Revoking a device from this iPhone needs a master password or a Recovery Key, and this vault has neither. Revoke it from another device."

    package static func revokeStep(hardware: Bool, password: Bool, recoveryKey: Bool) -> RevokeStep {
        if password { return .password }
        if hardware { return .device }
        if recoveryKey { return .recoveryKey }
        return .unavailable(noRevokeCredential)
    }

    package func refreshReentry(received: Bool = false) {
        guard service?.passwordNeedsReentry() == true else {
            postponeReentry()
            return
        }
        reentry = received
            ? "Your encryption keys were updated on another device. Enter your master password to continue."
            : "Your encryption keys were updated. Enter your master password to continue."
    }

    package func stageReentryRecoveryKey(_ key: Data) {
        guard reentry != nil, asksForReentryRecoveryKey else { return }
        reentryRecoveryError = nil
        reentryRecoveryKey = key
    }

    package func clearReentryRecoveryKey() {
        reentryRecoveryKey = nil
        reentryRecoveryError = nil
    }

    package func postponeReentry() {
        clearReentryRecoveryKey()
        reentry = nil
    }

    package func reenter(_ password: Data) async -> String? {
        guard let service, reentry != nil else { return nil }
        let recoveryKey = reentryRecoveryKey
        guard service.hardwareProtected || recoveryKey != nil else { return nil }
        do {
            try await service.reenterPassword(password, recoveryKey: recoveryKey)
        } catch AstraError.PasswordTooWeak {
            return PasswordText.tooWeak
        } catch AstraError.Locked {
            postponeReentry()
            return nil
        } catch {
            switch error as? AstraError {
            case .WrongCredential?, .RecoveryKeyMistyped?, .InvalidInput?:
                guard recoveryKey != nil else { break }
                reentryRecoveryError = "That Recovery Key isn’t right. Check each group against your copy."
                reentryRecoveryKey = nil
                return reentryRecoveryError
            default:
                break
            }
            if Self.cancelled(error) {
                postponeReentry()
                return nil
            }
            return "Astra couldn’t save your master password. Try again."
        }
        postponeReentry()
        return nil
    }

    package func refreshRotation() {
        let was = interrupted
        rotation = service?.rotationStatus() ?? .idle
        if interrupted && !was { announce("Key update not finished") }
    }

    package func syncFailed(_ error: AstraError) {
        switch error {
        case .DeviceRevoked where !thisDeviceRevoked:
            thisDeviceRevoked = true
            announce("This device was removed from sync")
        case .KeyUpdateRequired where !keysReplaced:
            keysReplaced = true
            announce("A device was removed from sync")
        default: break
        }
    }

    private func announce(_ text: String) {
        UIAccessibility.post(notification: .announcement, argument: text)
    }

    package func load() async {
        guard let service else { return }
        if case .loaded = list {} else { list = .loading }
        do {
            let devices = try await service.syncedDevices()
            list = .loaded(DeviceInfo.sorted(devices.map { DeviceInfo($0, thisPlatform: thisPlatform) }))
        } catch AstraError.Locked {
            return
        } catch {
            if let error = error as? AstraError { syncFailed(error) }
            list = .failed
        }
    }

    package func revoke(_ device: DeviceInfo, with credential: RevokeCredential) async -> RevokeOutcome {
        guard let service, !device.thisDevice, !interrupted, progress == nil else { return .cancelled }
        do {
            let key = try await service.deviceKey(reason: "Revoke \(device.name)")
            progress = "Revoking \(device.name)"
            defer { progress = nil }
            switch credential {
            case .device:
                guard let key else { return .useFallback }
                try await service.revokeDevice(device.id, credential: .device(key: key), key: nil, password: nil)
            case .password(let password):
                try await service.revokeDevice(device.id, credential: .password(password: password), key: key, password: password)
            case .recoveryKey(let recoveryKey):
                try await service.revokeDevice(device.id, credential: .recoveryKey(recoveryKey: recoveryKey), key: key, password: nil)
            }
        } catch {
            return await failed(error, device: device, credential: credential)
        }
        refreshRotation()
        refreshReentry()
        service.show("\(device.name) revoked. Encryption keys updated.", failure: false)
        await load()
        return .revoked
    }

    private func failed(_ error: Error, device: DeviceInfo, credential: RevokeCredential) async -> RevokeOutcome {
        let status = service?.rotationStatus()
        refreshRotation()
        if Self.cancelled(error) { return .cancelled }
        let astra = error as? AstraError
        if let astra { syncFailed(astra) }
        if thisDeviceRevoked { return .cancelled }
        let unknown = RevokeOutcome.failed("Astra couldn’t revoke \(device.name). Check your connection and try again.")
        guard let status else { return unknown }
        if interrupted { return .interrupted }
        guard case .idle = status else { return unknown }
        switch astra {
        case .CredentialTooWeak?:
            return .useFallback
        case .WrongCredential?, .RecoveryKeyMistyped?, .InvalidInput?:
            if case .password = credential { return .wrongCredential("That password isn’t right.") }
            return .wrongCredential("That Recovery Key isn’t right. Check each group against your copy.")
        case let astra? where Self.transient(astra):
            switch await stillActive(device) {
            case true?:
                if case .SyncHttp(status: 429) = astra { return .failed("Too many changes right now. Try again in a few minutes.") }
                return .failed("Nothing was changed. \(device.name) can still sync. Check your connection and try again.")
            case false?:
                service?.show("\(device.name) revoked. Encryption keys updated.", failure: false)
                return .revoked
            case nil:
                return unknown
            }
        default:
            return unknown
        }
    }

    private func stillActive(_ device: DeviceInfo) async -> Bool? {
        guard let service, case .loaded(let before) = list, before.contains(where: { $0.id == device.id }) else { return nil }
        progress = "Revoking \(device.name)"
        defer { progress = nil }
        guard let devices = try? await service.syncedDevices() else { return nil }
        list = .loaded(DeviceInfo.sorted(devices.map { DeviceInfo($0, thisPlatform: thisPlatform) }))
        return devices.contains { $0.deviceId == device.id }
    }

    private static func transient(_ error: AstraError) -> Bool {
        switch error {
        case .SyncTransport, .SyncHttp, .SyncHeadMoved, .RekeyPending, .Busy: true
        default: false
        }
    }

    package func resume(password: Data? = nil) async {
        await finish(key: nil, password: password, cover: true)
        refreshReentry()
    }

    package func unlocked(key: DeviceKey?, password: Data? = nil) async {
        guard let service else { return }
        refreshRotation()
        if needsNewPassword { return }
        if interrupted {
            await finish(key: key, password: password, cover: false)
            refreshReentry()
            return
        }
        do {
            try await service.syncForKeyUpdate()
        } catch AstraError.KeyUpdateRequired {
            await finish(key: key, password: password, cover: false)
            refreshReentry(received: true)
            return
        } catch {
        }
        refreshReentry()
    }

    private func finish(key: DeviceKey?, password: Data?, cover: Bool) async {
        guard let service, !resuming else { return }
        let wasInterrupted = interrupted
        let name = revokingName
        resuming = true
        resumeFailed = false
        defer {
            resuming = false
            progress = nil
        }
        do {
            var key = key
            if key == nil { key = try await service.deviceKey(reason: "Finish the key update") }
            if cover { progress = name.map { "Revoking \($0)" } ?? "Updating encryption keys" }
            try await service.continueRotation(key: key, password: password)
        } catch {
            refreshRotation()
            if let error = error as? AstraError { syncFailed(error) }
            resumeFailed = interrupted && !Self.cancelled(error)
            return
        }
        refreshRotation()
        if wasInterrupted {
            service.show(name.map { "\($0) revoked. Encryption keys updated." } ?? "Encryption keys updated.", failure: false)
        }
        if case .loaded = list { await load() }
    }

    package static func cancelled(_ error: Error) -> Bool {
        switch error {
        case DeviceKeyError.Cancelled, AstraError.DeviceKey(reason: .Cancelled): true
        default: false
        }
    }
}
