import XCTest
@testable import AstraCore

final class ScalaCloudConnectTests: XCTestCase {
    private let config = ScalaCloudConfig.production
    private let account = "0123456789abcdef0123456789abcdef"
    private let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

    private final class FakeGateway: ScalaCloudGatewayTransport, @unchecked Sendable {
        let status: Int
        let body: String
        var requests: [(URL, Data)] = []

        init(status: Int, body: String) {
            self.status = status
            self.body = body
        }

        func postJSON(url: URL, body: Data) async throws -> GatewayResponse {
            requests.append((url, body))
            return GatewayResponse(status: status, body: Data(self.body.utf8))
        }
    }

    func testPKCEMatchesTheRFC7636Vector() throws {
        let pair = try PKCEPair.fromVerifier("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
        XCTAssertEqual(pair.challenge, challenge)
        XCTAssertNotEqual(try PKCEPair.generate().verifier, try PKCEPair.generate().verifier)
    }

    func testAuthorizationURLCarriesTheFlowAndRequiresTheAdvertisedConnectURL() throws {
        let enroll = try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: config.connectURL, flow: .enroll, challenge: challenge
        )
        let enrollItems = URLComponents(url: enroll, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(enroll.host, "portal.lunarlabs.dev")
        XCTAssertEqual(enrollItems.first { $0.name == "return" }?.value, "https://portal.lunarlabs.dev/connect/astra/done")
        XCTAssertEqual(enroll, try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: "https://portal.scala.gg/connect/astra", flow: .enroll, challenge: challenge
        ))
        XCTAssertNil(enrollItems.first { $0.name == "mode" })
        XCTAssertEqual(enrollItems.first { $0.name == "challenge" }?.value, challenge)

        let link = try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: config.connectURL, flow: .linkExisting(accountId: account), challenge: challenge
        )
        let linkItems = URLComponents(url: link, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(linkItems.first { $0.name == "mode" }?.value, "existing")
        XCTAssertEqual(linkItems.first { $0.name == "account" }?.value, account)

        XCTAssertThrowsError(try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: "https://evil.example/connect", flow: .enroll, challenge: challenge
        ))
        XCTAssertThrowsError(try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: nil, flow: .enroll, challenge: challenge
        ))
        XCTAssertThrowsError(try ScalaCloudConnect.authorizationURL(
            config: config, advertisedConnectURL: config.connectURL, flow: .linkExisting(accountId: "ABC"), challenge: challenge
        ))
    }

    func testCallbackAcceptsOnlyOneCodeOnTheExpectedReturnURL() throws {
        let ok = URL(string: config.returnURL + "?code=abc123")!
        XCTAssertEqual(try ScalaCloudConnect.parseCallback(ok, expectedReturnURL: config.returnURL), "abc123")
        for bad in [
            "https://evil.example/connect/astra/done?code=abc123",
            config.returnURL + "/other?code=abc123",
            config.returnURL + "?code=a&code=b",
            config.returnURL,
            "http://portal.lunarlabs.dev/connect/astra/done?code=abc123",
            "https://portal.scala.gg/connect/astra/done?code=abc123",
        ] {
            XCTAssertThrowsError(try ScalaCloudConnect.parseCallback(URL(string: bad)!, expectedReturnURL: config.returnURL), bad)
        }
        XCTAssertThrowsError(try ScalaCloudConnect.parseCallback(
            URL(string: config.returnURL + "?error=access_denied")!, expectedReturnURL: config.returnURL
        )) { XCTAssertEqual($0 as? ScalaCloudConnectError, .cancelled) }
    }

    func testLinkExchangeRejectsATokenForAnotherAccountOrServer() async throws {
        let good = """
        {"token":"link.token","purpose":"astra-link","accountId":"\(account)","expiresAt":"2026-12-01T10:00:00Z","expiresIn":300,"syncUrl":"\(config.tokenSyncURL)"}
        """
        let gateway = FakeGateway(status: 200, body: good)
        let result = try await ScalaCloudConnect.exchangeLinkCode(
            config: config, code: "c", verifier: String(repeating: "a", count: 43),
            expectedAccountId: account, expectedServer: config.syncURL, transport: gateway
        )
        XCTAssertEqual(result.token, Data("link.token".utf8))
        XCTAssertEqual(result.syncURL, config.syncURL)
        XCTAssertEqual(gateway.requests.first?.0, config.linkTokenURL)

        for body in [
            good.replacingOccurrences(of: account, with: String(repeating: "f", count: 32)),
            good.replacingOccurrences(of: config.tokenSyncURL, with: "https://other.example/astra"),
            good.replacingOccurrences(of: "astra-link", with: "astra-enroll"),
        ] {
            do {
                _ = try await ScalaCloudConnect.exchangeLinkCode(
                    config: config, code: "c", verifier: String(repeating: "a", count: 43),
                    expectedAccountId: account, expectedServer: config.syncURL,
                    transport: FakeGateway(status: 200, body: body)
                )
                XCTFail("accepted \(body)")
            } catch {
                XCTAssertEqual(error as? ScalaCloudConnectError, .invalidResponse)
            }
        }
    }

    func testGatewayErrorsMapToSpecificFailures() async {
        do {
            _ = try await ScalaCloudConnect.exchangeEnrollCode(
                config: config, code: "c", verifier: String(repeating: "a", count: 43),
                expectedServer: config.syncURL,
                transport: FakeGateway(status: 409, body: #"{"error":"sync_account_limit"}"#)
            )
            XCTFail("expected failure")
        } catch {
            XCTAssertEqual(error as? ScalaCloudConnectError, .syncAccountLimit)
        }
    }
}
