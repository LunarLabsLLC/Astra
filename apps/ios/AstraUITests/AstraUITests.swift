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

    private func createVault(seed: Bool = false, importDemo: Bool = false) {
        app.launchArguments = ["-astra-reset"] + (seed ? ["-astra-seed"] : [])
            + (importDemo ? ["-astra-import-demo"] : [])
        app.launch()
        app.buttons["create-vault"].tap()
        app.buttons["use-biometry"].tap()
        app.buttons["Skip"].tap()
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
        XCTAssertTrue(app.staticTexts["On the first compatible connection to sync.scala.gg, Astra saves the server’s receipt-signing key."].exists)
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
        XCTAssertEqual(address.value as? String, "https://sync.scala.gg/astra")
        address.tap()
        address.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: "https://sync.scala.gg/astra".count))
        address.typeText("http://sync.example.com")
        XCTAssertTrue(app.staticTexts["The server address must start with https://."].waitForExistence(timeout: 5))
        XCTAssertFalse(turnOn.isEnabled)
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
