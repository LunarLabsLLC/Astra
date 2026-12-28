import AstraFFI
import Combine
import LocalAuthentication
import Network
import SwiftUI
import UIKit
import UniformTypeIdentifiers

package enum Phase: Equatable {
    case welcome
    case creating
    case recoveryKey
    case locked
    case unlockFailed
    case keyMissing
    case unsupportedVault
    case open
}

package struct Toast: Equatable, Identifiable {
    package let id = UUID()
    package let text: String
    package let failure: Bool
}

package struct Notice: Equatable {
    package let title: String
    package let body: String
}

@MainActor
public final class AppModel: ObservableObject {
    @Published package private(set) var phase: Phase
    @Published private(set) var revision = 0
    @Published package private(set) var scrub = 0
    @Published package private(set) var methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
    @Published package var toast: Toast?
    @Published package var notice: Notice?
    @Published package private(set) var syncStatus: SyncStatus?
    @Published package private(set) var syncReady = false
    @Published package private(set) var syncBusy = false
    @Published package private(set) var syncOffline = false
    @Published private var syncFailure: (error: AstraError, server: String)?

    package var syncError: String? {
        syncFailure.map { SyncMessages.failure($0.error, server: $0.server) }
    }

    package var syncUploadLimited: Bool {
        syncFailure.map { SyncMessages.isUploadLimit($0.error) } ?? false
    }
    @Published package private(set) var syncStopped = false
    @Published package private(set) var scalaCloudLinked: Bool?
    package let devices = DevicesModel()
    private var devicesChange: AnyCancellable?
    package enum Tab: Hashable {
        case codes, settings
    }

    @Published package var selectedTab: Tab = .codes
    @Published package var setNewPasswordAfterRecovery = false
    @Published package var lockDelay: Int {
        didSet { UserDefaults.standard.set(lockDelay, forKey: "lockDelay") }
    }
    @Published public var appearance: Appearance {
        didSet { UserDefaults.standard.set(appearance.rawValue, forKey: "appearance") }
    }

    package let store: AstraStore
    package let keys: DeviceKeys
    private let vaultURL: URL
    private let syncReachability = NWPathMonitor()
    package private(set) var sessionGeneration = 0
    private var syncQueued = false
    private var lastActivity = Date()
    private var scene: ScenePhase = .active
    private var shownCounterCodes: [String: String] = [:]
    private var recoveryCredential: (key: Data, until: Date, device: DeviceKey?)?
    private(set) var systemPromptOpen = false
    package private(set) var vaultCreated = false

    static let recoveryWindow: TimeInterval = 300

    public enum Appearance: String, CaseIterable {
        case system, light, dark

        package var label: String {
            switch self {
            case .system: "Match the system"
            case .light: "Light"
            case .dark: "Dark"
            }
        }

        public var scheme: ColorScheme? {
            switch self {
            case .system: nil
            case .light: .light
            case .dark: .dark
            }
        }
    }

    public init(directory: URL = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0].appendingPathComponent("Vault", isDirectory: true)) {
        let keys = DeviceKeys(recordURL: directory.appendingPathComponent("device-key.json"), service: "gg.scala.astra.device")
        #if DEBUG
        if ProcessInfo.processInfo.arguments.contains("-astra-reset") {
            try? keys.delete()
            try? FileManager.default.removeItem(at: directory)
            UserDefaults.standard.removeObject(forKey: "lockDelay")
            UserDefaults.standard.removeObject(forKey: "appearance")
        }
        #endif
        Self.prepare(directory)
        let vaultURL = directory.appendingPathComponent("vault.sqlite")
        let store = AstraStore(path: vaultURL.path)
        self.vaultURL = vaultURL
        self.keys = keys
        self.store = store
        lockDelay = UserDefaults.standard.object(forKey: "lockDelay") as? Int ?? LockDelay.standard
        appearance = Appearance(rawValue: UserDefaults.standard.string(forKey: "appearance") ?? "") ?? .system
        phase = store.exists() ? .locked : .welcome
        refreshMethods()
        devices.service = self
        devicesChange = devices.objectWillChange.sink { [weak self] in self?.objectWillChange.send() }
        syncReachability.pathUpdateHandler = { [weak self] path in
            Task { @MainActor in
                guard let self else { return }
                let wasOffline = self.syncOffline
                self.syncOffline = path.status == .unsatisfied
                if wasOffline && !self.syncOffline { self.scheduleSync() }
            }
        }
        syncReachability.start(queue: DispatchQueue(label: "gg.scala.astra.sync-reachability"))
    }

    private static func prepare(_ directory: URL) {
        let manager = FileManager.default
        try? manager.createDirectory(at: directory, withIntermediateDirectories: true, attributes: [
            .posixPermissions: 0o700,
            .protectionKey: FileProtectionType.complete,
        ])
        var url = directory
        var values = URLResourceValues()
        values.isExcludedFromBackup = true
        try? url.setResourceValues(values)
    }

    package var biometryName: String {
        let context = LAContext()
        _ = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)
        return context.biometryType == .touchID ? "Touch ID" : "Face ID"
    }

    package var unlockMethod: UnlockMethod {
        keys.record?.method ?? .biometry
    }

    var checkName: String {
        unlockMethod == .biometry ? biometryName : "your iPhone passcode"
    }

    private var protection: ProtectionLevel? {
        let reported: ProtectionLevel? = (try? store.deviceProtection()) ?? nil
        return reported ?? keys.record.map { record -> ProtectionLevel in record.kind == .secureEnclave ? .secureEnclave : .keychain }
    }

    package var hardwareProtected: Bool {
        protection == .secureEnclave
    }

    package var protectionLabel: String {
        switch protection {
        case .secureEnclave: return "Protected by the Secure Enclave"
        case .keychain: return "Protected by the Keychain"
        default: return "Password only"
        }
    }

    package var enclaveFailed: Bool {
        keys.record?.enclaveFailed == true
    }

    package var unlockSummary: String {
        unlockMethod == .biometry ? "\(biometryName), or your iPhone passcode" : "Your iPhone passcode"
    }

    func changed() {
        revision &+= 1
    }

    package func wrote() {
        recoveryCredential = nil
        setNewPasswordAfterRecovery = false
        changed()
        scheduleSync()
    }

    package func show(_ text: String, failure: Bool = false) {
        toast = Toast(text: text, failure: failure)
        UIAccessibility.post(notification: .announcement, argument: text)
    }

    func refreshMethods() {
        guard store.exists() else {
            methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
            return
        }
        do {
            self.methods = try store.unlockMethods()
        } catch AstraError.Unsupported {
            self.methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
            self.phase = .unsupportedVault
        } catch {
        }
    }

    package func resetUnsupportedVault() -> Bool {
        guard phase == .unsupportedVault else { return false }
        do {
            _ = try store.unlockMethods()
            refreshMethods()
            phase = .locked
            return false
        } catch AstraError.Unsupported {
            store.lock()
            try? keys.delete()
            removeVaultFiles()
            guard !store.exists() else {
                show("Astra couldn't erase the vault. Try again.", failure: true)
                return false
            }
            clearSession()
            methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
            phase = .welcome
            return true
        } catch {
            show("Astra couldn't erase the vault. Try again.", failure: true)
            return false
        }
    }

    package func beginCreating() {
        phase = .creating
    }

    package func cancelCreating() {
        guard !vaultCreated else { return }
        phase = .welcome
    }

    package func createVault(method: UnlockMethod) async throws {
        guard !vaultCreated else { return }
        let staged = try keys.stage(method: method)
        let store = store
        let key = staged.key
        do {
            try await Task.detached { try store.createWithPendingRecoveryKey(protection: .device(key: key)) }.value
        } catch {
            keys.discard(staged)
            store.lock()
            throw error
        }
        do {
            try keys.commit(staged)
        } catch {
            keys.discard(staged)
            store.lock()
            removeVaultFiles()
            throw error
        }
        vaultCreated = true
        lastActivity = Date()
        refreshMethods()
        if scene == .background { lockCreation() }
    }

    private func removeVaultFiles() {
        for suffix in ["", "-wal", "-shm", "-journal"] {
            try? FileManager.default.removeItem(atPath: vaultURL.path + suffix)
        }
    }

    package func setFirstPassword(_ password: Data) async throws {
        guard let recoveryKey = pendingRecoveryKey() else { throw AstraError.Locked }
        let store = store
        try await Task.detached {
            try store.setMasterPassword(
                credential: .recoveryKey(recoveryKey: Data(recoveryKey.utf8)),
                password: password,
                profile: .standard,
                mayHaveLeaked: false,
                recoveryKey: nil,
                key: nil
            )
        }.value
        refreshMethods()
    }

    package func pendingRecoveryKey() -> String? {
        (try? store.pendingNewRecoveryKey())?.grouped()
    }

    package func finishRecoveryKey(saved: Bool) -> Bool {
        do {
            try store.finishNewRecoveryKey(saved: saved)
            return true
        } catch {
            show("Astra couldn't save that. Try again.", failure: true)
            return false
        }
    }

    package func enterVault() {
        vaultCreated = false
        lastActivity = Date()
        phase = .open
        #if DEBUG
        seedForScreenshots()
        DemoDevices.active?.seed(devices)
        #endif
        changed()
        scheduleSync()
    }

    private func lockCreation() {
        store.lock()
        clearSession()
        phase = .locked
        vaultCreated = false
    }

    package func unlockWithDevice(method: UnlockMethod? = nil) async -> String? {
        guard phase == .locked || phase == .unlockFailed else { return nil }
        systemPromptOpen = true
        defer { systemPromptOpen = false }
        do {
            let context = try await keys.authenticate(reason: "Unlock your vault", method: method)
            let key = try keys.load(context: context)
            let store = store
            try await Task.detached { try store.unlock(credential: .device(key: key)) }.value
            systemPromptOpen = false
            if opened() { syncAfterUnlock(key: key) }
            return nil
        } catch let reason as DeviceKeyError {
            return failed(reason)
        } catch AstraError.DeviceKey(let reason) {
            return failed(reason)
        } catch AstraError.WrongCredential, AstraError.NotEnrolled {
            phase = .keyMissing
            return nil
        } catch AstraError.Unsupported {
            methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
            phase = .unsupportedVault
            return nil
        } catch AstraError.Locked {
            phase = .locked
            return nil
        } catch {
            phase = .unlockFailed
            return nil
        }
    }

    private func failed(_ reason: DeviceKeyError) -> String? {
        switch reason {
        case .Cancelled: return nil
        case .Invalidated:
            phase = .keyMissing
            return nil
        case .Unavailable, .Failed:
            phase = .unlockFailed
            return nil
        }
    }

    package func retryUnlock() {
        if phase == .unlockFailed { phase = .locked }
    }

    package func unlock(password: Data) async -> String? {
        await fallbackUnlock(.password(password: password), recoveryKey: nil)
    }

    package func unlock(recoveryKey: String) async -> String? {
        await fallbackUnlock(.recoveryKey(recoveryKey: Data(recoveryKey.utf8)), recoveryKey: Data(recoveryKey.utf8))
    }

    private func fallbackUnlock(_ credential: Credential, recoveryKey: Data?) async -> String? {
        let store = store
        do {
            try await Task.detached { try store.unlock(credential: credential) }.value
        } catch AstraError.WrongCredential {
            if case .recoveryKey = credential { return Messages.wrongRecoveryKey }
            return Messages.wrongPassword
        } catch AstraError.RecoveryKeyMistyped, AstraError.InvalidInput {
            return Messages.mistypedRecoveryKey
        } catch AstraError.Unsupported {
            methods = UnlockMethods(deviceKey: false, recoveryKey: false, password: false)
            phase = .unsupportedVault
            return nil
        } catch AstraError.Locked {
            return nil
        } catch {
            return Messages.unlockFailed
        }
        let keyMissing = phase == .keyMissing || keys.record == nil
        guard opened() else { return nil }
        var enrolled: DeviceKey?
        if keyMissing || ((try? store.needsDeviceEnrolment()) ?? false) {
            enrolled = await setUpDeviceAgain(credential: credential)
        }
        if let recoveryKey, methods.password, phase == .open {
            recoveryCredential = (recoveryKey, Date().addingTimeInterval(Self.recoveryWindow), enrolled)
            setNewPasswordAfterRecovery = true
        }
        if case .password(let typed) = credential {
            syncAfterUnlock(key: enrolled, password: typed)
        } else {
            syncAfterUnlock(key: enrolled)
        }
        return nil
    }

    private func setUpDeviceAgain(credential: Credential) async -> DeviceKey? {
        let needs = (try? store.needsDeviceEnrolment()) ?? false
        if !needs, (try? store.syncStatus())?.registered == true {
            let text = Messages.notSetUpAgainWhileSynced(check: checkName, hasPassword: methods.password)
            notice = Notice(title: text.0, body: text.1)
            return nil
        }
        let reason = "You unlocked with your \(isRecovery(credential) ? "Recovery Key" : "master password"). Confirm with \(checkName) so this iPhone can open Astra by itself again."
        systemPromptOpen = true
        defer { systemPromptOpen = false }
        var staged: StagedDeviceKey?
        do {
            let context = LAContext()
            _ = try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
            let next = try keys.stage(method: unlockMethod)
            staged = next
            let store = store
            try await Task.detached { try store.enrolDevice(key: next.key, credential: needs ? nil : credential) }.value
            try keys.commit(next)
            notice = nil
            refreshMethods()
            return next.key
        } catch {
            if let staged { keys.discard(staged) }
            let text = Messages.notSetUpAgain(check: checkName, hasPassword: methods.password)
            notice = Notice(title: text.0, body: text.1)
            refreshMethods()
            return nil
        }
    }

    private func isRecovery(_ credential: Credential) -> Bool {
        if case .recoveryKey = credential { return true }
        return false
    }

    package func setNewPassword(_ password: Data) async -> Bool {
        guard let recovery = recoveryCredential, recovery.until > Date() else {
            endPasswordReplacement()
            show(Messages.passwordNotChanged, failure: true)
            return false
        }
        recoveryCredential = nil
        let store = store
        do {
            var device = recovery.device
            if device == nil, keys.record != nil {
                systemPromptOpen = true
                defer { systemPromptOpen = false }
                device = try keys.load(context: await keys.authenticate(reason: "Unlock your vault"))
            }
            let key = device
            if syncStatus?.registered == true {
                guard let key else { throw AstraError.NotEnrolled }
                try await whenSyncIdle()
                try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
                    store.lock()
                    try store.unlock(credential: .device(key: key))
                    try store.setMasterPasswordSynced(
                        credential: .recoveryKey(recoveryKey: recovery.key), password: password, profile: .standard,
                        mayHaveLeaked: true, recoveryKey: nil, key: key, transport: transport
                    )
                }
            } else {
                try await Task.detached {
                    try store.setMasterPassword(
                        credential: .recoveryKey(recoveryKey: recovery.key),
                        password: password,
                        profile: .standard,
                        mayHaveLeaked: false,
                        recoveryKey: nil,
                        key: key
                    )
                }.value
            }
            setNewPasswordAfterRecovery = false
            changed()
            show(Messages.passwordChanged)
            return true
        } catch {
            setNewPasswordAfterRecovery = false
            devices.refreshRotation()
            if devices.interrupted {
                show("Key update started. Resume it from Sync.", failure: true)
            } else if case .NotEnrolled? = error as? AstraError {
                show("Your master password wasn’t changed. A synced vault needs this iPhone’s key to set a new one.", failure: true)
            } else {
                show(Messages.passwordNotChanged, failure: true)
            }
            return false
        }
    }

    package func endPasswordReplacement() {
        recoveryCredential = nil
        setNewPasswordAfterRecovery = false
    }

    @discardableResult
    private func opened() -> Bool {
        guard scene != .background else {
            store.lock()
            clearSession()
            phase = .locked
            return false
        }
        lastActivity = Date()
        refreshMethods()
        phase = pendingRecoveryKey() == nil ? .open : .recoveryKey
        changed()
        return true
    }

    private func clearSession() {
        sessionGeneration &+= 1
        syncQueued = false
        syncStatus = nil
        syncReady = false
        syncFailure = nil
        scalaCloudLinked = nil
        devices.reset()
        shownCounterCodes = [:]
        recoveryCredential = nil
        setNewPasswordAfterRecovery = false
        toast = nil
        scrub &+= 1
    }

    func lock() {
        switch phase {
        case .open, .recoveryKey:
            store.lock()
            clearSession()
            phase = .locked
        case .creating:
            if vaultCreated {
                lockCreation()
            } else {
                clearSession()
            }
        default:
            store.lock()
            clearSession()
        }
    }

    package func touched() {
        lastActivity = Date()
    }

    package func tick(now: Date = Date()) {
        if let recovery = recoveryCredential, recovery.until <= now {
            endPasswordReplacement()
        }
        if phase == .open || phase == .recoveryKey, store.isLocked() {
            clearSession()
            phase = .locked
        }
        if phase == .open || phase == .recoveryKey || (phase == .creating && vaultCreated), LockDelay.expired(lastActivity: lastActivity, now: now, delay: lockDelay) {
            lock()
        }
    }

    package func sceneChanged(to scene: ScenePhase) {
        self.scene = scene
        switch scene {
        case .background:
            lock()
        case .inactive:
            scrub &+= 1
            if lockDelay == 0 && !systemPromptOpen { lock() }
        case .active:
            tick()
            if syncQueued { scheduleSync() }
        default:
            break
        }
    }

    package func confirmOwner(reason: String) async -> Bool {
        systemPromptOpen = true
        defer { systemPromptOpen = false }
        return (try? await LAContext().evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)) ?? false
    }

    package var syncSummary: String {
        if syncStopped { return "Sync stopped" }
        if syncBusy { return "Syncing…" }
        guard syncStatus?.registered == true else {
            return syncStatus?.serverUrl == nil ? "Off" : "Setup incomplete"
        }
        if syncOffline { return "Offline" }
        if syncError != nil { return "Couldn’t sync" }
        return "Sync is on"
    }

    private func refreshSyncStatus() {
        guard phase == .open || phase == .recoveryKey, !syncBusy else { return }
        #if DEBUG
        if let demo = DemoDevices.active {
            syncStatus = demo.status(store)
            syncReady = true
            return
        }
        #endif
        syncStatus = try? store.syncStatus()
        syncReady = (try? store.syncReady()) != nil
    }

    private func scheduleSync() {
        guard phase == .open else { return }
        if scene != .active || systemPromptOpen || syncBusy {
            syncQueued = true
            return
        }
        syncQueued = false
        refreshSyncStatus()
        guard let server = syncStatus?.serverUrl, syncStatus?.registered == true,
              syncReady, !syncOffline, !syncStopped else { return }
        Task {
            guard phase == .open, syncStatus?.serverUrl == server else { return }
            guard scene == .active, !systemPromptOpen else {
                syncQueued = true
                return
            }
            try? await syncNow(server: server)
        }
    }

    package func syncNow(server: String) async throws {
        #if DEBUG
        if DemoDevices.active != nil { return }
        #endif
        try await performSync(server: server) { store, transport in
            try store.syncNow(transport: transport)
        }
    }

    package func enableSync(server: String, invite: Data?) async throws {
        let label = DeviceLabel(name: UIDevice.current.name, platform: UIDevice.current.userInterfaceIdiom == .pad ? "iPad" : "iPhone")
        try await performSync(server: server) { store, transport in
            try store.turnOnSync(serverUrl: server, invite: invite, transport: transport)
            try? store.setDeviceLabel(label: label, transport: transport)
        }
    }

    package func refreshScalaCloudLink(config: ScalaCloudConfig = .production) async {
        guard phase == .open, !syncBusy, !syncOffline, !syncStopped,
              syncStatus?.registered == true, syncStatus?.serverUrl == config.syncURL else { return }
        #if DEBUG
        if DemoDevices.active != nil { return }
        #endif
        let session = sessionGeneration
        let store = store
        let server = config.syncURL
        syncBusy = true
        let linked = try? await Task.detached {
            try store.accountLinkStatus(transport: SyncSessionTransport(server: server))
        }.value
        syncBusy = false
        if syncQueued { scheduleSync() }
        guard phase == .open, session == sessionGeneration else { return }
        scalaCloudLinked = linked
    }

    package func connectScalaCloud(
        config: ScalaCloudConfig = .production,
        authorizer: ScalaCloudBrowserAuthorizer? = nil,
        gateway: ScalaCloudGatewayTransport = URLSessionGatewayTransport()
    ) async throws {
        guard !recoveryKeyMissing else { throw AstraError.RecoveryKeyUnconfirmed }
        guard phase == .open, !syncBusy, !syncStopped, !syncOffline, syncReady else {
            throw AstraError.NotAllowed
        }
        let server = config.syncURL
        if let pinned = syncStatus?.serverUrl, pinned != server {
            throw ScalaCloudConnectError.unsupportedServer
        }
        let flow: ScalaCloudFlow
        if syncStatus?.registered == true, let accountId = syncStatus?.accountId {
            flow = .linkExisting(accountId: accountId)
        } else {
            flow = .enroll
        }
        guard let callbackHost = config.returnHost, let callbackPath = config.returnPath else {
            throw ScalaCloudConnectError.unsupportedServer
        }
        let session = sessionGeneration
        let info = try await Task.detached {
            try syncServerInfo(serverUrl: server, transport: SyncSessionTransport(server: server))
        }.value
        let pkce = try PKCEPair.generate()
        let url = try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: info.connectUrl, flow: flow, challenge: pkce.challenge
        )
        let callback: URL
        do {
            systemPromptOpen = true
            defer { systemPromptOpen = false }
            callback = try await (authorizer ?? SystemBrowserAuthorizer())
                .authorize(url: url, callbackHost: callbackHost, callbackPath: callbackPath)
        }
        guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
        let code = try ScalaCloudConnect.parseCallback(callback, expectedReturnURL: config.returnURL)
        switch flow {
        case .enroll:
            let grant = try await ScalaCloudConnect.exchangeEnrollCode(
                config: config, code: code, verifier: pkce.verifier, expectedServer: server, transport: gateway
            )
            guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
            try await enableSync(server: server, invite: grant.token)
            scalaCloudLinked = true
        case .linkExisting(let accountId):
            let grant = try await ScalaCloudConnect.exchangeLinkCode(
                config: config, code: code, verifier: pkce.verifier, expectedAccountId: accountId,
                expectedServer: server, transport: gateway
            )
            guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
            try await performSync(server: server) { store, transport in
                _ = try store.linkAccount(
                    expectedServerUrl: server, expectedAccountId: accountId, token: grant.token, transport: transport
                )
            }
            scalaCloudLinked = true
        }
    }

    package var canApprovePairing: Bool {
        methods.password || methods.recoveryKey || (methods.deviceKey && hardwareProtected)
    }

    package func scanPairing(_ qr: Data, server: String) async throws -> PairingScan {
        try await performSync(server: server, reportStatus: false) { store, transport in
            try store.pairingScan(qr: qr, transport: transport)
        }
    }

    package func pairingCode(_ scan: PairingScan, server: String) async throws -> String? {
        try await performSync(server: server, reportStatus: false) { store, transport in
            try store.pairingScanCode(scan: scan, transport: transport)
        }
    }

    package func approvePairing(scan: PairingScan, code: String, server: String, credential: Credential?) async throws {
        guard phase == .open, !syncBusy, !syncStopped, !syncOffline else {
            throw AstraError.NotAllowed
        }
        func confirm(_ credential: Credential) async throws {
            try await performSync(server: server, reportStatus: false) { store, transport in
                try store.pairingConfirm(scan: scan, confirmedCode: code, credential: credential, transport: transport)
            }
        }
        if let credential { return try await confirm(credential) }
        guard methods.deviceKey, hardwareProtected else { throw AstraError.CredentialTooWeak }
        let session = sessionGeneration
        systemPromptOpen = true
        defer {
            systemPromptOpen = false
            if syncQueued { scheduleSync() }
        }
        let context = try await keys.authenticate(reason: "Approve pairing a new device")
        defer { context.invalidate() }
        guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
        try await confirm(.device(key: keys.load(context: context)))
    }

    package func replaceLeakedPassword(_ password: Data, recoveryKey: Data) async -> String? {
        await changeSyncedCredential {
            let key = try await deviceKey(reason: "Replace your master password")
            try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
                try store.setMasterPasswordSynced(
                    credential: .recoveryKey(recoveryKey: recoveryKey), password: password, profile: .standard,
                    mayHaveLeaked: true, recoveryKey: nil, key: key, transport: transport
                )
            }
        }
    }

    package func beginSyncedRecoveryReplacement(_ recoveryKey: Data) throws -> String {
        guard phase == .open, !syncBusy, syncStatus?.registered == true else { throw AstraError.NotAllowed }
        return try store.replaceRecoveryKey(credential: .recoveryKey(recoveryKey: recoveryKey)).grouped()
    }

    package var recoveryKeyMissing: Bool {
        phase == .open && syncStatus?.registered != true && (try? store.recoveryKeyDisplayed()) == false
    }

    package func beginRecoveryKey() async throws -> String {
        guard recoveryKeyMissing, !syncBusy else { throw AstraError.NotAllowed }
        guard let key = try await deviceKey(reason: "Create a Recovery Key") else { throw AstraError.CredentialTooWeak }
        return try store.replaceRecoveryKey(credential: .device(key: key)).grouped()
    }

    package func confirmRecoveryKey(_ password: Data?) async -> String? {
        do {
            let key = try await deviceKey(reason: "Create a Recovery Key")
            let store = store
            try await Task.detached { try store.confirmRecoveryKey(key: key, password: password) }.value
            refreshSyncStatus()
            changed()
            return nil
        } catch {
            if DevicesModel.cancelled(error) { return "Confirmation was canceled." }
            if case .WrongCredential? = error as? AstraError { return "Check the master password and try again." }
            return "Astra couldn’t save the new Recovery Key. Try again."
        }
    }

    package func cancelSyncedRecoveryReplacement() {
        try? store.cancelRecoveryKeyReplacement()
    }

    package func confirmSyncedRecoveryReplacement(_ password: Data?) async -> String? {
        await changeSyncedCredential {
            let key = try await deviceKey(reason: "Replace your Recovery Key")
            try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
                try store.confirmRecoveryKeySynced(key: key, password: password, transport: transport)
            }
        }
    }

    package func resumePasswordReplacement(_ password: Data) async -> String? {
        guard case .replacingPassword(let profile)? = rotationStatus() else { return nil }
        return await changeSyncedCredential(resuming: true) {
            let key = try await deviceKey(reason: "Finish the key update")
            try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
                try store.continueRotation(key: key, password: password, newPasswordProfile: profile, transport: transport)
            }
        }
    }

    private func changeSyncedCredential(resuming: Bool = false, _ update: () async throws -> Void) async -> String? {
        let generation = sessionGeneration
        do {
            try await whenSyncIdle()
            try await update()
            refreshMethods()
            changed()
        } catch {
            guard phase == .open, sessionGeneration == generation else { return nil }
            devices.refreshRotation()
            if DevicesModel.cancelled(error) {
                return "Confirmation was canceled."
            }
            if case .NewPasswordRequired? = error as? AstraError {
                return "Enter a different password. The old password can’t be used."
            }
            if devices.interrupted {
                if resuming { return "Astra couldn’t finish the key update. Try again." }
                show("Key update started. Resume it from Sync.", failure: true)
                return nil
            }
            switch error as? AstraError {
            case .WrongCredential?, .RecoveryKeyMistyped?, .InvalidInput?:
                return "Check the credential you entered and try again."
            case .PasswordTooWeak?:
                return PasswordText.tooWeak
            default:
                return "The credential hasn’t changed. Try again."
            }
        }
        devices.refreshRotation()
        return nil
    }

    package func deleteSyncAccount(server: String) async throws {
        try await whenSyncIdle()
        try await performSync(server: server, reportStatus: false, allowWhenStopped: true) { store, transport in
            try store.deleteSyncAccount(transport: transport)
        }
        syncFailure = nil
        syncStopped = false
        scalaCloudLinked = nil
        devices.reset()
        refreshMethods()
        refreshSyncStatus()
        show("Sync account deleted.")
    }

    @discardableResult
    private func performSync<T>(server: String, reportStatus: Bool = true, allowWhenStopped: Bool = false,
                                operation: @escaping @Sendable (AstraStore, SyncSessionTransport) throws -> T) async throws -> T {
        guard phase == .open else { throw AstraError.Locked }
        guard !syncBusy else { throw AstraError.Busy }
        guard (allowWhenStopped || !syncStopped), !syncOffline else { throw AstraError.NotAllowed }
        let session = sessionGeneration
        let store = store
        syncBusy = true
        if reportStatus { syncFailure = nil }
        defer {
            syncBusy = false
            let queued = syncQueued
            syncQueued = false
            refreshSyncStatus()
            if phase == .open {
                if pendingRecoveryKey() != nil { phase = .recoveryKey }
                changed()
            }
            if queued { scheduleSync() }
        }
        do {
            let result = try await Task.detached {
                try operation(store, SyncSessionTransport(server: server))
            }.value
            guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
            return result
        } catch {
            if let failure = error as? AstraError {
                switch failure {
                case .SyncIntegrity, .SyncFork, .SyncRollback, .SyncCounterDispute, .Tampered, .InvalidData:
                    syncStopped = true
                    if phase == .open {
                        UIAccessibility.post(notification: .announcement, argument: "Sync stopped")
                    }
                case .Stale, .Locked:
                    if session == sessionGeneration { lock() }
                case .DeviceRevoked, .KeyUpdateRequired:
                    if phase == .open && session == sessionGeneration { devices.syncFailed(failure) }
                default:
                    if reportStatus && phase == .open && session == sessionGeneration {
                        syncFailure = (failure, server)
                    }
                }
            }
            throw error
        }
    }

    package func code(for entry: EntryView) -> CurrentCode? {
        if case .hotp = entry.kind {
            return shownCounterCodes[entry.id].map { CurrentCode(code: $0, secondsRemaining: nil) }
        }
        return try? store.currentCode(vaultId: entry.vaultId, entryId: entry.id)
    }

    package func nextCode(for entry: EntryView) {
        let code: CurrentCode
        do {
            code = try store.nextCode(vaultId: entry.vaultId, entryId: entry.id)
        } catch AstraError.RotationRequired {
            return show(Messages.keyUpdateHeld, failure: true)
        } catch AstraError.Busy {
            return show(Messages.syncBusy, failure: true)
        } catch {
            return
        }
        shownCounterCodes[entry.id] = code.code
        copy(code.code)
        wrote()
    }

    package func copy(_ entry: EntryView) {
        if case .hotp = entry.kind, shownCounterCodes[entry.id] == nil {
            nextCode(for: entry)
            return
        }
        guard let code = code(for: entry) else { return }
        copy(code.code)
    }

    package func copy(_ text: String, message: String = Messages.copied) {
        UIPasteboard.general.setItems(
            [[UTType.utf8PlainText.identifier: text]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(TimeInterval(Messages.clipboardSeconds))]
        )
        show(message)
    }
}

extension AppModel: DeviceService {
    private func syncAfterUnlock(key: DeviceKey?, password: Data? = nil) {
        refreshSyncStatus()
        guard phase == .open, syncStatus?.registered == true, scene == .active else {
            scheduleSync()
            devices.refreshReentry()
            return
        }
        Task { await devices.unlocked(key: key, password: password) }
    }

    private func syncedServer() throws -> String {
        guard let server = syncStatus?.serverUrl, syncStatus?.registered == true else { throw AstraError.NotAllowed }
        return server
    }

    private func whenSyncIdle() async throws {
        while syncBusy { try await Task.sleep(for: .milliseconds(100)) }
    }

    package func syncedDevices() async throws -> [SyncedDevice] {
        #if DEBUG
        if let demo = DemoDevices.active { return try await demo.syncedDevices() }
        #endif
        try await whenSyncIdle()
        return try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
            try store.syncedDevices(transport: transport)
        }
    }

    package func rotationStatus() -> RotationStatus? {
        #if DEBUG
        if let demo = DemoDevices.active { return demo.rotation }
        #endif
        return try? store.rotationStatus()
    }

    package func deviceKey(reason: String) async throws -> DeviceKey? {
        guard keys.record != nil else { return nil }
        systemPromptOpen = true
        defer {
            systemPromptOpen = false
            if syncQueued { scheduleSync() }
        }
        return try keys.load(context: await keys.authenticate(reason: reason))
    }

    package func revokeDevice(_ id: String, credential: Credential, key: DeviceKey?, password: Data?) async throws {
        #if DEBUG
        if let demo = DemoDevices.active { return try await demo.revoke(id) }
        #endif
        try await whenSyncIdle()
        try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
            try store.revokeSyncedDevice(
                deviceId: id, credential: credential, key: key, password: password, recoveryKey: nil, transport: transport
            )
        }
    }

    package func continueRotation(key: DeviceKey?, password: Data?) async throws {
        #if DEBUG
        if let demo = DemoDevices.active { return try await demo.continueRotation() }
        #endif
        try await whenSyncIdle()
        try await performSync(server: syncedServer(), reportStatus: false) { store, transport in
            try store.continueRotation(key: key, password: password, newPasswordProfile: nil, transport: transport)
        }
    }

    package func passwordNeedsReentry() -> Bool {
        guard phase == .open else { return false }
        #if DEBUG
        if let demo = DemoDevices.active { return demo.reentry }
        #endif
        return (try? store.masterPasswordNeedsReentry()) == true
    }

    package func reenterPassword(_ password: Data, recoveryKey: Data?) async throws {
        #if DEBUG
        if let demo = DemoDevices.active { return try await demo.reenter() }
        #endif
        try await whenSyncIdle()
        guard phase == .open else { throw AstraError.Locked }
        let session = sessionGeneration
        let credential: Credential
        let key: DeviceKey?
        if let recoveryKey {
            credential = .recoveryKey(recoveryKey: recoveryKey)
            key = nil
        } else {
            guard hardwareProtected, let device = try await deviceKey(reason: "Save your master password") else {
                throw AstraError.CredentialTooWeak
            }
            credential = .device(key: device)
            key = device
        }
        guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
        let store = store
        try await Task.detached {
            try store.setMasterPassword(
                credential: credential, password: password, profile: .standard,
                mayHaveLeaked: false, recoveryKey: nil, key: key
            )
        }.value
        guard phase == .open, session == sessionGeneration else { throw AstraError.Locked }
        refreshMethods()
    }

    package func syncForKeyUpdate() async throws {
        guard let server = syncStatus?.serverUrl, syncStatus?.registered == true,
              syncReady, !syncOffline, !syncStopped else { return }
        try await syncNow(server: server)
    }
}
