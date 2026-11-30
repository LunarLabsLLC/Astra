import Darwin
import XCTest

final class AstraUITests: XCTestCase {
    private var app: XCUIApplication!

    override func setUp() {
        continueAfterFailure = false
        app = XCUIApplication()
    }

    private func matchFace() {
        typealias Post = @convention(c) (UnsafePointer<CChar>) -> UInt32
        guard let symbol = dlsym(UnsafeMutableRawPointer(bitPattern: -2), "notify_post") else { return }
        _ = unsafeBitCast(symbol, to: Post.self)("com.apple.BiometricKit_Sim.pearl.match")
    }

    private func createVault(seed: Bool = false) {
        app.launchArguments = ["-astra-reset"] + (seed ? ["-astra-seed"] : [])
        app.launch()
        app.buttons["create-vault"].tap()
        app.buttons["use-biometry"].tap()
        app.buttons["Skip"].tap()
        XCTAssertTrue(app.otherElements["recovery-key"].waitForExistence(timeout: 20))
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
            if app.buttons["unlock-device"].exists, app.buttons["unlock-device"].isHittable {
                app.buttons["unlock-device"].tap()
            }
        }
        XCTAssertTrue(codes.waitForExistence(timeout: 5))
    }

    func testCreateAddCopyLockAndUnlock() {
        createVault()
        app.buttons["enter-setup-key"].firstMatch.tap()
        app.textFields["Service"].tap()
        app.textFields["Service"].typeText("GitHub")
        app.textFields["Account"].tap()
        app.textFields["Account"].typeText("mira-okafor")
        app.textFields["Setup key"].tap()
        app.textFields["Setup key"].typeText("JBSW Y3DP EHPK 3PXP")
        app.buttons["add"].tap()

        let row = app.buttons["code-row-GitHub"].exists ? app.buttons["code-row-GitHub"] : app.descendants(matching: .any)["code-row-GitHub"]
        XCTAssertTrue(row.waitForExistence(timeout: 5))
        XCTAssertTrue(row.label.contains("Code"))
        XCTAssertTrue(row.label.contains("seconds left"))
        XCTAssertNotNil(row.label.range(of: #"Code \d \d \d, \d \d \d"#, options: .regularExpression))

        row.tap()
        XCTAssertTrue(app.staticTexts["Copied. Astra clears it after 30 seconds and keeps it off your other devices."].waitForExistence(timeout: 3))

        XCUIDevice.shared.press(.home)
        app.activate()
        XCTAssertTrue(app.staticTexts["Vault locked"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.descendants(matching: .any)["code-row-GitHub"].exists)

        unlockWithFace()
        XCTAssertTrue(app.descendants(matching: .any)["code-row-GitHub"].waitForExistence(timeout: 5))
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
        XCTAssertTrue(app.otherElements["recovery-key"].waitForExistence(timeout: 30))
        tour.shot("05-recovery-key")
        app.descendants(matching: .any)["saved-key"].firstMatch.tap()
        app.buttons["continue"].tap()
        tour.shot("06-ready")
        app.buttons["first-account"].tap()
        XCTAssertTrue(app.navigationBars["Codes"].waitForExistence(timeout: 5))
        tour.shot("07-codes")
        app.descendants(matching: .any)["code-row-GitHub"].firstMatch.tap()
        tour.shot("08-copied")
        app.textFields["search"].tap()
        app.textFields["search"].typeText("git")
        tour.shot("09-search")
        app.buttons["Clear search"].tap()
        app.buttons["Calder Works"].tap()
        tour.shot("10-vault-filter")
        app.buttons["All"].tap()
        app.descendants(matching: .any)["code-row-GitLab"].firstMatch.press(forDuration: 1.2)
        tour.shot("11-row-menu")
        app.buttons["Move to a folder or vault"].tap()
        tour.shot("12-move")
        app.buttons["Cancel"].tap()
        app.descendants(matching: .any)["code-row-GitHub"].firstMatch.coordinate(withNormalizedOffset: CGVector(dx: 0.05, dy: 0.5)).tap()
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
        app.textFields["Setup key"].tap()
        app.textFields["Setup key"].typeText("JBSW Y3DP EHPK 3PX8")
        app.textFields["Account"].tap()
        app.textFields["Account"].typeText("mira")
        app.buttons["add"].tap()
        tour.shot("17-manual-invalid")
        app.buttons["Close"].tap()
        app.tabBars.buttons["Settings"].tap()
        tour.shot("18-settings")
        app.buttons["settings-trash"].tap()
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
