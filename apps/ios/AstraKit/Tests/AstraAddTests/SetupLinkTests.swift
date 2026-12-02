import XCTest
@testable import AstraAdd

final class SetupLinkTests: XCTestCase {
    func testSetupLinksAreReadForTheReviewStep() {
        let link = SetupLink("otpauth://totp/GitHub:mira-okafor?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&digits=8&period=60")
        XCTAssertEqual(link?.issuer, "GitHub")
        XCTAssertEqual(link?.label, "mira-okafor")
        XCTAssertEqual(link?.digits, 8)
        XCTAssertEqual(link?.period, 60)
        XCTAssertNil(SetupLink("https://example.com"))
    }
}
