import Darwin
import XCTest

final class AstraUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    private func post(_ name: String) {
        typealias Post = @convention(c) (UnsafePointer<CChar>) -> UInt32
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "notify_post") else { return }
        _ = unsafeBitCast(symbol, to: Post.self)(name)
    }

    private func dismissFaceID() {
        post("com.apple.BiometricKit_Sim.pearl.nomatch")
        let springboard = XCUIApplication(bundleIdentifier: "com.apple.springboard")
        let cancel = springboard.buttons["Cancel"].firstMatch
        if cancel.waitForExistence(timeout: 5) { cancel.tap() }
        _ = app.wait(for: .runningForeground, timeout: 5)
    }

    private func matchFace() {
        post("com.apple.BiometricKit_Sim.pearl.match")
    }

    private func type(_ text: String, into label: String) {
        let field = app.textFields[label].firstMatch
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.typeText(text)
    }

    private func createVault(seed: Bool = false, importDemo: Bool = false, password: String? = nil, arguments: [String] = []) {
        app.launchArguments = ["-astra-reset"] + (seed ? ["-astra-seed"] : [])
            + (importDemo ? ["-astra-import-demo"] : []) + arguments
        app.launch()
        app.buttons["create-vault"].tap()
        app.buttons["use-biometry"].tap()
        if let password {
            let field = app.secureTextFields["Master password"]
            field.tap()
            field.typeText(password)
            app.secureTextFields["Type it again"].tap()
            app.secureTextFields["Type it again"].typeText(password)
            app.buttons["Set master password"].tap()
        } else {
            app.buttons["Skip"].tap()
        }
        XCTAssertTrue(app.descendants(matching: .any)["saved-key"].firstMatch.waitForExistence(timeout: 20))
        app.descendants(matching: .any)["saved-key"].firstMatch.tap()
        app.buttons["continue"].tap()
        XCTAssertTrue(app.staticTexts["Protected by the Keychain"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["Protected by the Secure Enclave"].exists)
        app.buttons["first-account"].tap()
    }

    private func unlockWithFace() {
        let codes = app.navigationBars["Codes"]
        for _ in 0..<20 where !codes.exists {
            matchFace()
            if codes.waitForExistence(timeout: 1) { break }
            if app.buttons["try-again"].exists, app.buttons["try-again"].isHittable {
                app.buttons["try-again"].tap()
            }
            if app.buttons["unlock-device"].exists, app.buttons["unlock-device"].isHittable {
                app.buttons["unlock-device"].tap()
            }
        }
        XCTAssertTrue(codes.waitForExistence(timeout: 5))
    }

    func testCreateAddCopyLockAndUnlock() {
        createVault()
        app.buttons["enter-setup-key"].firstMatch.tap()
        type("GitHub", into: "Service")
        type("mira-okafor", into: "Account")
        type("JBSW Y3DP EHPK 3PXP", into: "Setup key")
        app.buttons["add"].tap()

        let row = app.buttons["code-row-GitHub"].exists ? app.buttons["code-row-GitHub"] : app.descendants(matching: .any)["code-row-GitHub"]
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        XCTAssertTrue(row.label.contains("Code"))
        XCTAssertTrue(row.label.contains("seconds left"))
        XCTAssertNotNil(row.label.range(of: #"Code \d \d \d, \d \d \d"#, options: .regularExpression))

        let quickCopy = app.buttons["quick-copy-GitHub"]
        XCTAssertEqual(quickCopy.label, "Copy code")
        quickCopy.tap()
        XCTAssertTrue(app.staticTexts["Copied. Astra clears it after 30 seconds and keeps it off your other devices."].waitForExistence(timeout: 3))
        XCTAssertTrue(row.isHittable)

        row.tap()
        XCTAssertTrue(app.buttons["copy-code"].waitForExistence(timeout: 5))
        let addWebsite = app.buttons["Add website"]
        if !addWebsite.isHittable { app.scrollViews.firstMatch.swipeUp() }
        XCTAssertTrue(app.staticTexts["No websites added"].exists)
        addWebsite.tap()
        type("bad/path", into: "Hostname")
        app.buttons["Save"].tap()
        let validation = app.descendants(matching: .any).matching(NSPredicate(format: "label CONTAINS %@", "Enter a hostname like login.example.com.")).firstMatch
        XCTAssertTrue(validation.waitForExistence(timeout: 5))
        let hostname = app.textFields["Hostname"]
        hostname.tap()
        hostname.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "bad/path".count))
        hostname.typeText("LOGIN.Example.com.")
        app.buttons["Save"].tap()
        let added = app.buttons["login.example.com"]
        XCTAssertTrue(added.waitForExistence(timeout: 5))
        added.tap()
        XCTAssertEqual(hostname.value as? String, "login.example.com")
        hostname.tap()
        hostname.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "login.example.com".count))
        hostname.typeText("auth.example.com")
        app.buttons["Save"].tap()
        XCTAssertTrue(app.buttons["auth.example.com"].waitForExistence(timeout: 5))

        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["Vault locked"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.descendants(matching: .any)["code-row-GitHub"].exists)

        unlockWithFace()
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        row.tap()
        XCTAssertTrue(app.buttons["copy-code"].waitForExistence(timeout: 5))
        let saved = app.buttons["auth.example.com"]
        if !saved.isHittable { app.scrollViews.firstMatch.swipeUp() }
        saved.tap()
        app.buttons["Remove website"].tap()
        XCTAssertTrue(app.staticTexts["No websites added"].waitForExistence(timeout: 5))
    }

    func testSyncSetupRequiresInviteAndHTTPS() {
        createVault()
        app.tabBars.buttons["Settings"].tap()
        app.buttons["settings-sync"].tap()
        let disclosure = app.buttons["sync-privacy-disclosure"]
        XCTAssertTrue(disclosure.waitForExistence(timeout: 5))
        XCTAssertFalse(app.staticTexts["What the server sees"].exists)
        disclosure.tap()
        XCTAssertTrue(app.staticTexts["What the server sees"].waitForExistence(timeout: 5))
        disclosure.tap()
        let turnOn = app.buttons["Turn on sync"]
        if !turnOn.isHittable {
            app.scrollViews.firstMatch.swipeUp()
        }
        XCTAssertTrue(turnOn.waitForExistence(timeout: 5))
        XCTAssertTrue(app.staticTexts["On the first compatible connection to sync.lunarlabs.dev, Astra saves the server’s receipt-signing key."].exists)
        XCTAssertTrue(turnOn.isEnabled)
        let custom = app.buttons["Use another server"]
        if !custom.isHittable {
            app.scrollViews.firstMatch.swipeDown()
        }
        custom.tap()
        let address = app.textFields["Server address"]
        if !address.isHittable {
            app.scrollViews.firstMatch.swipeUp()
        }
        XCTAssertEqual(address.value as? String, "https://sync.lunarlabs.dev/astra")
        address.tap()
        address.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "https://sync.lunarlabs.dev/astra".count))
        address.typeText("http://sync.example.com")
        XCTAssertTrue(app.staticTexts["The server address must start with https://."].waitForExistence(timeout: 5))
        XCTAssertFalse(turnOn.isEnabled)
    }

    private static let demoPassword = "demo horse battery staple"
    private static let laptop = "device-9b3f4c2a71d84e05b6a9c3e1f2d40b7c"

    private func openDevices(_ scenario: String, arguments: [String] = []) {
        createVault(password: Self.demoPassword, arguments: arguments + ["-astra-devices-demo", scenario])
        app.tabBars.buttons["Settings"].tap()
        app.buttons["settings-sync"].tap()
    }

    private func reveal(_ element: XCUIElement) {
        XCTAssertTrue(element.waitForExistence(timeout: 10))
        for _ in 0..<5 where !element.isHittable { app.scrollViews.firstMatch.swipeUp() }
    }

    private func element(_ identifier: String) -> XCUIElement {
        app.descendants(matching: .any)[identifier].firstMatch
    }

    private func confirmRevoke() {
        app.alerts.buttons["Revoke device"].tap()
        let field = app.secureTextFields["Master password"]
        XCTAssertTrue(field.waitForExistence(timeout: 5))
        field.tap()
        field.typeText(Self.demoPassword)
        app.buttons["Continue"].tap()
    }

    private func approveFace(until element: XCUIElement) {
        for _ in 0..<20 where !element.exists {
            matchFace()
            if element.waitForExistence(timeout: 1) { break }
        }
    }

    func testSyncHidesVaultActionsButKeepsFoldersAvailable() {
        createVault(seed: true, arguments: ["-astra-devices-demo", "list"])
        app.tabBars.buttons["Settings"].tap()
        app.staticTexts["Vaults and folders"].tap()
        let reason = app.staticTexts["You can’t add or delete vaults while sync is on."]
        XCTAssertTrue(reason.waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["New vault"].exists)
        app.staticTexts["Calder Works"].tap()
        XCTAssertTrue(app.buttons["New folder"].waitForExistence(timeout: 5))
        XCTAssertTrue(reason.exists)
        XCTAssertFalse(app.buttons["Delete vault"].exists)
    }

    func testRevokeADeviceFromTheList() {
        openDevices("list")
        let laptop = element(Self.laptop)
        reveal(laptop)
        XCTAssertTrue(app.staticTexts["Last seen times come from sync.lunarlabs.dev and are approximate."].exists)
        XCTAssertTrue(laptop.label.hasPrefix("Linux laptop, Linux, last seen 10 minutes ago"))
        XCTAssertFalse(element("device-5c1e0a7d93b24f6e8a10c2d4e6f80a1b").exists)
        laptop.tap()
        app.buttons["revoke-device"].tap()
        XCTAssertTrue(app.alerts["Revoke Linux laptop?"].waitForExistence(timeout: 5))
        confirmRevoke()
        let progress = app.staticTexts["Revoking Linux laptop"]
        approveFace(until: progress)
        XCTAssertTrue(progress.exists)
        XCTAssertTrue(app.staticTexts["Linux laptop revoked. Encryption keys updated."].waitForExistence(timeout: 10))
        XCTAssertTrue(app.navigationBars["Sync"].waitForExistence(timeout: 5))
        XCTAssertTrue(element(Self.laptop).waitForNonExistence(timeout: 5))
    }

    func testDevicesScreenshotTour() {
        let tour = Tour(app: app, scheme: ProcessInfo.processInfo.environment["ASTRA_APPEARANCE"] ?? "light")
        let size = ProcessInfo.processInfo.environment["ASTRA_CONTENT_SIZE"].flatMap { $0.isEmpty ? nil : $0 }.map { ["-UIPreferredContentSizeCategoryName", $0] } ?? []
        let launch: (String) -> Void = { self.openDevices($0, arguments: size) }

        launch("loading")
        reveal(app.staticTexts["Loading devices…"])
        tour.shot("40-devices-loading")

        launch("error")
        reveal(element("devices-retry"))
        tour.shot("41-devices-error")

        launch("one")
        reveal(app.staticTexts["Only this iPhone uses this account. Pair another device to sync your codes to it."])
        tour.shot("42-devices-one")

        launch("list")
        let laptop = element(Self.laptop)
        reveal(laptop)
        tour.shot("43-devices-list")
        for _ in 0..<3 { app.scrollViews.firstMatch.swipeUp() }
        tour.shot("43-devices-list-end")
        for _ in 0..<3 where !laptop.isHittable { app.scrollViews.firstMatch.swipeDown() }
        laptop.tap()
        XCTAssertTrue(app.buttons["revoke-device"].waitForExistence(timeout: 5))
        tour.shot("44-device-details")
        app.buttons["revoke-device"].tap()
        XCTAssertTrue(app.alerts.firstMatch.waitForExistence(timeout: 5))
        tour.shot("45-revoke-confirm")
        app.alerts.buttons["Revoke device"].tap()
        XCTAssertTrue(app.secureTextFields["Master password"].waitForExistence(timeout: 5))
        tour.shot("46-revoke-password")
        app.secureTextFields["Master password"].tap()
        app.secureTextFields["Master password"].typeText(Self.demoPassword)
        app.buttons["Continue"].tap()
        let progress = app.staticTexts["Revoking Linux laptop"]
        approveFace(until: progress)
        tour.shot("47-revoke-progress")
        XCTAssertTrue(app.staticTexts["Linux laptop revoked. Encryption keys updated."].waitForExistence(timeout: 10))
        tour.shot("48-revoke-success")

        launch("fail")
        reveal(element(Self.laptop))
        element(Self.laptop).tap()
        app.buttons["revoke-device"].tap()
        confirmRevoke()
        let failure = app.alerts["Couldn’t revoke Linux laptop"]
        approveFace(until: failure)
        XCTAssertTrue(failure.waitForExistence(timeout: 10))
        tour.shot("49-revoke-failed")

        launch("interrupted")
        XCTAssertTrue(app.buttons["resume-key-update"].waitForExistence(timeout: 10))
        tour.shot("50-sync-interrupted")
        reveal(element(Self.laptop))
        element(Self.laptop).tap()
        XCTAssertTrue(app.staticTexts["Finish the key update first."].waitForExistence(timeout: 5))
        tour.shot("51-details-interrupted")
        app.tabBars.buttons["Codes"].tap()
        tour.shot("52-codes-interrupted")

        launch("revoked")
        XCTAssertTrue(app.staticTexts["This device was removed from sync"].waitForExistence(timeout: 10))
        tour.shot("53-sync-revoked")
        app.tabBars.buttons["Codes"].tap()
        tour.shot("54-codes-revoked")

        createVault(password: Self.demoPassword, arguments: size + ["-astra-devices-demo", "keys"])
        XCTAssertTrue(app.staticTexts["A device was removed from sync"].waitForExistence(timeout: 10))
        tour.shot("55-codes-keys-replaced")

        createVault(password: Self.demoPassword, arguments: size + ["-astra-devices-demo", "reentry"])
        let key = app.textViews["Recovery Key"]
        XCTAssertTrue(key.waitForExistence(timeout: 10))
        key.tap()
        key.typeText("demo recovery key")
        app.buttons["Use your Recovery Key"].tap()
        let hint = app.staticTexts["Your encryption keys were updated on another device. Enter your master password to continue."]
        XCTAssertTrue(hint.waitForExistence(timeout: 10))
        tour.shot("56-password-reentry")
        app.secureTextFields["Master password"].tap()
        app.secureTextFields["Master password"].typeText(Self.demoPassword)
        let again = app.secureTextFields["Type it again"]
        again.tap()
        again.typeText("demo horse battery")
        XCTAssertTrue(app.staticTexts["These don't match. Type the same password in both fields."].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["Continue"].isEnabled)
        tour.shot("57-password-reentry-mismatch")
        again.typeText(" staple")
        XCTAssertTrue(app.buttons["Continue"].isEnabled)
        app.buttons["Continue"].tap()
        XCTAssertTrue(hint.waitForNonExistence(timeout: 10))
    }

    private func openImportReview() -> XCUIElement {
        app.buttons["add-account"].tap()
        app.buttons["import-from-app"].tap()
        app.buttons["import-source-protonAuthenticator"].tap()
        app.buttons["import-choose-file"].tap()
        let commit = app.buttons["import-commit"]
        XCTAssertTrue(commit.waitForExistence(timeout: 10))
        return commit
    }

    func testImportShowsProgressThenImported() {
        createVault(importDemo: true)
        XCTAssertTrue(app.navigationBars["Codes"].waitForExistence(timeout: 5))
        let tour = Tour(app: app, scheme: ProcessInfo.processInfo.environment["ASTRA_APPEARANCE"] ?? "light")
        let commit = openImportReview()
        commit.tap()
        XCTAssertTrue(app.staticTexts["Importing 24 accounts"].waitForExistence(timeout: 2))
        tour.shot("28-import-progress")
        XCTAssertTrue(app.buttons["import-done"].waitForExistence(timeout: 10))
        let header = app.descendants(matching: .any).matching(NSPredicate(format: "label BEGINSWITH %@", "24 accounts imported")).firstMatch
        XCTAssertTrue(header.exists)
        tour.shot("29-imported")
        app.buttons["import-done"].tap()
        XCTAssertTrue(app.navigationBars["Codes"].waitForExistence(timeout: 5))
        XCTAssertTrue(app.descendants(matching: .any)["code-row-GitHub"].firstMatch.waitForExistence(timeout: 5))
        tour.shot("30-codes-imported")
    }

    func testLeavingReviewAndLockingDuringImportClearsTheFlow() {
        createVault(importDemo: true)
        let commit = openImportReview()

        app.navigationBars["Review import"].buttons.firstMatch.tap()
        let choose = app.buttons["import-choose-file"]
        XCTAssertTrue(choose.waitForExistence(timeout: 5))
        XCTAssertTrue(commit.waitForNonExistence(timeout: 5))
        choose.tap()
        XCTAssertTrue(commit.waitForExistence(timeout: 10))
        commit.tap()
        XCTAssertTrue(app.staticTexts["Importing 24 accounts"].waitForExistence(timeout: 2))

        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["Vault locked"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["import-done"].exists)
        unlockWithFace()
        XCTAssertFalse(app.buttons["import-done"].exists)
    }

    func testScreenshotTour() {
        let tour = Tour(app: app, scheme: ProcessInfo.processInfo.environment["ASTRA_APPEARANCE"] ?? "light")
        app.launchArguments = ["-astra-reset", "-astra-seed"]
        app.launch()
        tour.shot("01-welcome")
        app.buttons["create-vault"].tap()
        tour.shot("02-create-unlock")
        app.buttons["use-biometry"].tap()
        let field = app.secureTextFields["Master password"]
        field.tap()
        field.typeText("short")
        tour.shot("03-create-password-weak")
        field.typeText(" plus a longer passphrase")
        app.secureTextFields["Type it again"].tap()
        app.secureTextFields["Type it again"].typeText("short plus a longer passphrase")
        tour.shot("04-create-password")
        app.buttons["Set master password"].tap()
        XCTAssertTrue(app.descendants(matching: .any)["saved-key"].firstMatch.waitForExistence(timeout: 30))
        tour.shot("05-recovery-key")
        app.descendants(matching: .any)["saved-key"].firstMatch.tap()
        app.buttons["continue"].tap()
        tour.shot("06-ready")
        app.buttons["first-account"].tap()
        XCTAssertTrue(app.navigationBars["Codes"].waitForExistence(timeout: 5))
        tour.shot("07-codes")
        app.buttons["quick-copy-GitHub"].firstMatch.tap()
        tour.shot("08-copied")
        type("git", into: "search")
        tour.shot("09-search")
        app.buttons["Clear search"].tap()
        if app.keyboards.buttons["search"].exists { app.keyboards.buttons["search"].tap() }
        app.buttons["Calder Works"].tap()
        tour.shot("10-vault-filter")
        app.buttons["All"].tap()
        app.descendants(matching: .any)["code-row-GitLab"].firstMatch.press(forDuration: 1.2)
        tour.shot("11-row-menu")
        app.buttons["Move to a folder or vault"].tap()
        tour.shot("12-move")
        app.buttons["Cancel"].tap()
        app.buttons["code-row-GitHub"].firstMatch.tap()
        tour.shot("13-account")
        app.buttons["Edit name and account"].tap()
        tour.shot("14-edit")
        app.buttons["Close"].tap()
        app.buttons["Move to Trash"].tap()
        tour.shot("15-trash-confirm")
        app.alerts.buttons["Cancel"].tap()
        app.navigationBars.buttons.element(boundBy: 0).tap()
        app.buttons["add-account"].tap()
        tour.shot("16-add-menu")
        app.buttons["enter-setup-key"].tap()
        type("JBSW Y3DP EHPK 3PX8", into: "Setup key")
        type("mira", into: "Account")
        app.buttons["add"].tap()
        tour.shot("17-manual-invalid")
        app.buttons["Close"].tap()
        if app.keyboards.buttons["search"].exists { app.keyboards.buttons["search"].tap() }
        app.tabBars.buttons["Settings"].tap()
        tour.shot("18-settings")
        app.staticTexts["Trash"].tap()
        tour.shot("19-trash")
        app.navigationBars.buttons.element(boundBy: 0).tap()
        app.staticTexts["Security"].tap()
        tour.shot("20-security")
        app.buttons["lock-after"].tap()
        tour.shot("21-lock-after")
        app.buttons["Done"].tap()
        app.navigationBars.buttons.element(boundBy: 0).tap()
        app.staticTexts["Vaults and folders"].tap()
        tour.shot("22-vaults")
        app.staticTexts["Personal"].tap()
        tour.shot("23-vault")
        app.buttons["New folder"].tap()
        tour.shot("24-new-folder")
        app.buttons["Cancel"].tap()
        app.navigationBars.buttons.element(boundBy: 0).tap()
        app.navigationBars.buttons.element(boundBy: 0).tap()
        app.staticTexts["App settings"].tap()
        tour.shot("25-app-settings")
        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["Vault locked"].waitForExistence(timeout: 5))
        dismissFaceID()
        tour.shot("26-locked-password")
        app.buttons["Forgot your master password?"].tap()
        tour.shot("27-forgot")
    }
}

private struct Tour {
    let app: XCUIApplication
    let scheme: String

    func shot(_ name: String) {
        Thread.sleep(forTimeInterval: 0.8)
        let attachment = XCTAttachment(screenshot: app.screenshot())
        attachment.name = "\(name)-\(scheme)"
        attachment.lifetime = .keepAlways
        XCTContext.runActivity(named: attachment.name ?? name) { $0.add(attachment) }
    }
}
