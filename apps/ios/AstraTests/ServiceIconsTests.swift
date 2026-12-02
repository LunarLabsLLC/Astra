import XCTest
@testable import AstraCore
@testable import AstraDesign

final class ServiceIconsTests: XCTestCase {
    private var catalog: ServiceIcons!

    override func setUpWithError() throws {
        catalog = try XCTUnwrap(ServiceIcons.bundled)
    }

    func testEveryNameAndAliasResolvesExactly() {
        XCTAssertGreaterThan(catalog.names.count, catalog.icons.count)
        for (name, slug) in catalog.names {
            XCTAssertNotNil(catalog.icons[slug], name)
            XCTAssertEqual(catalog.slug(issuer: name, customName: nil), slug, name)
        }
    }

    func testEveryDomainAndItsSubdomainsResolve() {
        for (domain, slug) in catalog.domains {
            XCTAssertNotNil(catalog.icons[slug], domain)
            XCTAssertEqual(catalog.slug(issuer: domain, customName: nil), slug, domain)
            XCTAssertEqual(catalog.slug(issuer: "https://login.\(domain)/2fa", customName: nil), slug, domain)
        }
    }

    func testSpellingsFoldToOneService() {
        for issuer in ["BitWarden", "bitwarden", "Bit warden", "BITWARDEN", "Bitwärden"] {
            XCTAssertEqual(catalog.slug(issuer: issuer, customName: nil), "bitwarden", issuer)
        }
        XCTAssertEqual(catalog.slug(issuer: "vault.bitwarden.com", customName: nil), "bitwarden")
        XCTAssertEqual(catalog.slug(issuer: "github.com", customName: nil), "github")
        XCTAssertEqual(catalog.slug(issuer: "Proton Pass", customName: nil), "proton")
        XCTAssertEqual(catalog.slug(issuer: nil, customName: "GitHub"), "github")
        XCTAssertEqual(catalog.slug(issuer: "Work login", customName: "Discord"), "discord")
    }

    func testNeverMatchesASubstringOrAFuzzyName() {
        XCTAssertNil(catalog.slug(issuer: "Signal Ventures", customName: nil))
        XCTAssertNil(catalog.slug(issuer: "Scala Studios", customName: nil))
        XCTAssertNil(catalog.slug(issuer: "GitHubber", customName: nil))
        XCTAssertNil(catalog.slug(issuer: "My GitHub", customName: nil))
        XCTAssertNil(catalog.slug(issuer: "notgithub.com", customName: nil))
        XCTAssertNil(catalog.slug(issuer: "github.com.example.net", customName: nil))
    }

    func testNeverUsesAnEmailAddressOrTheAccountLabel() {
        XCTAssertNil(catalog.slug(issuer: "mira@proton.me", customName: nil))
        XCTAssertNil(catalog.slug(issuer: nil, customName: nil))
    }

    func testBrandColourOnlyWhereItReachesThreeToOne() {
        for (slug, icon) in catalog.icons {
            if let light = icon.light { XCTAssertGreaterThanOrEqual(contrast(light, "FFFFFF"), 3, slug) }
            if let dark = icon.dark { XCTAssertGreaterThanOrEqual(contrast(dark, "101936"), 3, slug) }
        }
        XCTAssertNil(catalog.icons["github"]?.dark)
    }

    func testEveryGlyphDecodesToWholeCommands() {
        let arguments = [0: 2, 1: 2, 2: 4, 3: 6, 4: 0]
        for (slug, icon) in catalog.icons {
            XCTAssertEqual(icon.path.first, 0, slug)
            var index = 0
            while index < icon.path.count {
                guard let count = arguments[Int(icon.path[index])] else { return XCTFail(slug) }
                index += 1 + count
            }
            XCTAssertEqual(index, icon.path.count, slug)
            XCTAssertFalse(ServiceGlyph(commands: icon.path).path(in: CGRect(x: 0, y: 0, width: 20, height: 20)).isEmpty, slug)
        }
    }

    private func contrast(_ a: String, _ b: String) -> Double {
        func luminance(_ hex: String) -> Double {
            let value = UInt32(hex, radix: 16) ?? 0
            let channels = [(value >> 16) & 0xFF, (value >> 8) & 0xFF, value & 0xFF].map { channel -> Double in
                let c = Double(channel) / 255
                return c <= 0.03928 ? c / 12.92 : pow((c + 0.055) / 1.055, 2.4)
            }
            return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2]
        }
        let high = max(luminance(a), luminance(b)), low = min(luminance(a), luminance(b))
        return (high + 0.05) / (low + 0.05)
    }
}
