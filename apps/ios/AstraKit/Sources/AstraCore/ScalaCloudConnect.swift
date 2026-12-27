import AuthenticationServices
import CryptoKit
import Foundation
import Security
import UIKit

package struct ScalaCloudConfig: Equatable, Sendable {
    package let syncURL: String
    let tokenSyncURL: String
    let connectURL: String
    let formerConnectURL: String
    let returnURL: String
    let gatewayOrigin: String

    package static let production = ScalaCloudConfig(
        syncURL: SyncMessages.defaultServer,
        tokenSyncURL: "https://sync.scala.gg/astra",
        connectURL: "https://portal.lunarlabs.dev/connect/astra",
        formerConnectURL: "https://portal.scala.gg/connect/astra",
        returnURL: "https://portal.lunarlabs.dev/connect/astra/done",
        gatewayOrigin: "https://gateway.lunarlabs.dev"
    )

    var enrollTokenURL: URL? {
        URL(string: gatewayOrigin + "/v1/connect/astra/token", encodingInvalidCharacters: false)
    }

    var linkTokenURL: URL? {
        URL(string: gatewayOrigin + "/v1/connect/astra/link/token", encodingInvalidCharacters: false)
    }

    var returnHost: String? {
        URL(string: returnURL, encodingInvalidCharacters: false)?.host
    }

    var returnPath: String? {
        URL(string: returnURL, encodingInvalidCharacters: false)?.path
    }
}

enum ScalaCloudConnectError: Error, Equatable {
    case cancelled
    case unsupportedServer
    case invalidCallback
    case invalidResponse
    case invalidGrant
    case accountDeleting
    case syncDisabled
    case syncAccountLimit
    case rateLimited
    case transportFailed
    case gatewayHttp(Int)
}

enum ScalaCloudFlow: Equatable, Sendable {
    case enroll
    case linkExisting(accountId: String)
}

struct PKCEPair: Equatable, Sendable {
    let verifier: String
    let challenge: String

    static func generate() throws -> PKCEPair {
        var bytes = Data(count: 32)
        let status = bytes.withUnsafeMutableBytes { buffer -> OSStatus in
            guard let base = buffer.baseAddress else { return errSecParam }
            return SecRandomCopyBytes(kSecRandomDefault, buffer.count, base)
        }
        guard status == errSecSuccess else {
            throw ScalaCloudConnectError.invalidResponse
        }
        let verifier = SyncSessionTransport.base64URL(bytes)
        bytes.resetBytes(in: 0..<bytes.count)
        return try fromVerifier(verifier)
    }

    static func fromVerifier(_ verifier: String) throws -> PKCEPair {
        guard ScalaCloudConnect.isValidVerifier(verifier) else {
            throw ScalaCloudConnectError.invalidResponse
        }
        let digest = SHA256.hash(data: Data(verifier.utf8))
        let challenge = SyncSessionTransport.base64URL(Data(digest))
        guard ScalaCloudConnect.isValidChallenge(challenge) else {
            throw ScalaCloudConnectError.invalidResponse
        }
        return PKCEPair(verifier: verifier, challenge: challenge)
    }
}

struct EnrollTokenResult: Equatable, Sendable {
    let token: Data
    let syncURL: String
    let expiresAt: Date?
}

struct LinkTokenResult: Equatable, Sendable {
    let token: Data
    let accountId: String
    let syncURL: String
    let expiresAt: Date?
}

package struct GatewayResponse: Sendable {
    let status: Int
    let body: Data
}

package protocol ScalaCloudGatewayTransport: Sendable {
    func postJSON(url: URL, body: Data) async throws -> GatewayResponse
}

final class URLSessionGatewayTransport: ScalaCloudGatewayTransport {
    func postJSON(url: URL, body: Data) async throws -> GatewayResponse {
        guard url.scheme == "https",
              url.host != nil,
              url.user == nil,
              url.password == nil,
              url.fragment == nil else {
            throw ScalaCloudConnectError.transportFailed
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = body
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        let configuration = URLSessionConfiguration.ephemeral
        configuration.urlCache = nil
        configuration.httpCookieStorage = nil
        configuration.httpShouldSetCookies = false
        configuration.urlCredentialStorage = nil
        configuration.timeoutIntervalForRequest = 15
        configuration.timeoutIntervalForResource = 30

        return try await withCheckedThrowingContinuation { continuation in
            let delegate = GatewayResponseReceiver { result in
                continuation.resume(with: result)
            }
            let session = URLSession(configuration: configuration, delegate: delegate, delegateQueue: nil)
            delegate.attach(session)
            session.dataTask(with: request).resume()
        }
    }
}

private final class GatewayResponseReceiver: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private static let maxBytes = 64 * 1024
    private let lock = NSLock()
    private var completion: ((Result<GatewayResponse, Error>) -> Void)?
    private var session: URLSession?
    private var status: Int?
    private var body = Data()

    init(completion: @escaping (Result<GatewayResponse, Error>) -> Void) {
        self.completion = completion
    }

    func attach(_ session: URLSession) {
        lock.lock()
        self.session = session
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse,
              response.expectedContentLength <= Int64(Self.maxBytes) else {
            completionHandler(.cancel)
            return
        }
        lock.lock()
        status = http.statusCode
        lock.unlock()
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        lock.lock()
        if data.count > Self.maxBytes - body.count {
            status = nil
            lock.unlock()
            dataTask.cancel()
            return
        }
        body.append(data)
        lock.unlock()
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        lock.lock()
        let completion = self.completion
        self.completion = nil
        let status = self.status
        let body = self.body
        let attached = self.session
        self.session = nil
        lock.unlock()
        attached?.finishTasksAndInvalidate()
        guard let completion else { return }
        if error == nil, let status {
            completion(.success(GatewayResponse(status: status, body: body)))
        } else {
            completion(.failure(ScalaCloudConnectError.transportFailed))
        }
    }
}

@MainActor
package protocol ScalaCloudBrowserAuthorizer {
    func authorize(url: URL, callbackHost: String, callbackPath: String) async throws -> URL
}

@MainActor
final class SystemBrowserAuthorizer: NSObject, ScalaCloudBrowserAuthorizer, ASWebAuthenticationPresentationContextProviding {
    private var activeSession: ASWebAuthenticationSession?

    func authorize(url: URL, callbackHost: String, callbackPath: String) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(
                url: url,
                callback: .https(host: callbackHost, path: callbackPath)
            ) { [weak self] callbackURL, error in
                Task { @MainActor in
                    self?.activeSession = nil
                    if let callbackURL {
                        continuation.resume(returning: callbackURL)
                    } else if let authError = error as? ASWebAuthenticationSessionError,
                              authError.code == .canceledLogin {
                        continuation.resume(throwing: ScalaCloudConnectError.cancelled)
                    } else {
                        continuation.resume(throwing: ScalaCloudConnectError.invalidCallback)
                    }
                }
            }
            session.prefersEphemeralWebBrowserSession = false
            session.presentationContextProvider = self
            activeSession = session
            if !session.start() {
                activeSession = nil
                continuation.resume(throwing: ScalaCloudConnectError.invalidCallback)
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow)
            ?? UIApplication.shared.connectedScenes
                .compactMap { $0 as? UIWindowScene }
                .first
                .map { ASPresentationAnchor(windowScene: $0) }
            ?? ASPresentationAnchor()
    }
}

enum ScalaCloudConnect {
    static func authorizationURL(
        config: ScalaCloudConfig,
        advertisedConnectURL: String?,
        flow: ScalaCloudFlow,
        challenge: String
    ) throws -> URL {
        guard advertisedConnectURL == config.connectURL || advertisedConnectURL == config.formerConnectURL,
              isValidChallenge(challenge),
              let base = URL(string: config.connectURL, encodingInvalidCharacters: false),
              base.scheme == "https",
              base.host != nil,
              var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else {
            throw ScalaCloudConnectError.unsupportedServer
        }
        var items: [URLQueryItem] = []
        switch flow {
        case .enroll:
            break
        case .linkExisting(let accountId):
            guard isValidAccountId(accountId) else {
                throw ScalaCloudConnectError.invalidResponse
            }
            items.append(URLQueryItem(name: "mode", value: "existing"))
            items.append(URLQueryItem(name: "account", value: accountId))
        }
        items.append(URLQueryItem(name: "challenge", value: challenge))
        items.append(URLQueryItem(name: "return", value: config.returnURL))
        components.queryItems = items
        guard let url = components.url else {
            throw ScalaCloudConnectError.unsupportedServer
        }
        return url
    }

    static func parseCallback(_ url: URL, expectedReturnURL: String) throws -> String {
        guard let expected = URL(string: expectedReturnURL, encodingInvalidCharacters: false),
              expected.scheme == "https",
              let expectedHost = expected.host?.lowercased(),
              url.scheme == "https",
              url.host?.lowercased() == expectedHost,
              url.path == expected.path,
              url.user == nil,
              url.password == nil,
              url.fragment == nil,
              let components = URLComponents(url: url, resolvingAgainstBaseURL: false) else {
            throw ScalaCloudConnectError.invalidCallback
        }
        let items = components.queryItems ?? []
        if let errorItem = items.first(where: { $0.name == "error" }) {
            if errorItem.value == "access_denied" {
                throw ScalaCloudConnectError.cancelled
            }
            throw ScalaCloudConnectError.invalidCallback
        }
        let codes = items.filter { $0.name == "code" }.compactMap(\.value)
        guard codes.count == 1,
              let code = codes.first,
              !code.isEmpty,
              code.utf8.count <= 256,
              code.utf8.allSatisfy({ (0x21...0x7e).contains($0) }) else {
            throw ScalaCloudConnectError.invalidCallback
        }
        return code
    }

    static func exchangeEnrollCode(
        config: ScalaCloudConfig,
        code: String,
        verifier: String,
        expectedServer: String,
        transport: ScalaCloudGatewayTransport
    ) async throws -> EnrollTokenResult {
        guard expectedServer == config.syncURL,
              let url = config.enrollTokenURL else {
            throw ScalaCloudConnectError.unsupportedServer
        }
        let payload = EnrollTokenRequestBody(code: code, verifier: verifier)
        let body = try JSONEncoder().encode(payload)
        let response = try await transport.postJSON(url: url, body: body)
        guard response.status == 200 else {
            throw mapGatewayError(status: response.status, body: response.body)
        }
        guard let decoded = try? JSONDecoder().decode(EnrollTokenResponseBody.self, from: response.body),
              decoded.syncUrl == config.tokenSyncURL,
              isValidWireToken(decoded.token) else {
            throw ScalaCloudConnectError.invalidResponse
        }
        return EnrollTokenResult(
            token: Data(decoded.token.utf8),
            syncURL: expectedServer,
            expiresAt: parseISO8601(decoded.expiresAt)
        )
    }

    static func exchangeLinkCode(
        config: ScalaCloudConfig,
        code: String,
        verifier: String,
        expectedAccountId: String,
        expectedServer: String,
        transport: ScalaCloudGatewayTransport
    ) async throws -> LinkTokenResult {
        guard expectedServer == config.syncURL,
              isValidAccountId(expectedAccountId),
              let url = config.linkTokenURL else {
            throw ScalaCloudConnectError.unsupportedServer
        }
        let payload = LinkTokenRequestBody(code: code, verifier: verifier, account: expectedAccountId)
        let body = try JSONEncoder().encode(payload)
        let response = try await transport.postJSON(url: url, body: body)
        guard response.status == 200 else {
            throw mapGatewayError(status: response.status, body: response.body)
        }
        guard let decoded = try? JSONDecoder().decode(LinkTokenResponseBody.self, from: response.body),
              decoded.purpose == "astra-link",
              decoded.accountId == expectedAccountId,
              decoded.syncUrl == config.tokenSyncURL,
              isValidWireToken(decoded.token) else {
            throw ScalaCloudConnectError.invalidResponse
        }
        return LinkTokenResult(
            token: Data(decoded.token.utf8),
            accountId: decoded.accountId,
            syncURL: expectedServer,
            expiresAt: parseISO8601(decoded.expiresAt)
        )
    }

    static func isValidAccountId(_ value: String) -> Bool {
        value.utf8.count == 32 && value.utf8.allSatisfy {
            (0x30...0x39).contains($0) || (0x61...0x66).contains($0)
        }
    }

    static func isValidChallenge(_ value: String) -> Bool {
        value.utf8.count == 43 && value.utf8.allSatisfy(isBase64URLByte)
    }

    static func isValidVerifier(_ value: String) -> Bool {
        (43...128).contains(value.utf8.count) && value.utf8.allSatisfy {
            isBase64URLByte($0) || $0 == 0x2e || $0 == 0x7e
        }
    }

    static func isValidWireToken(_ value: String) -> Bool {
        !value.isEmpty && value.utf8.count <= 512 && value.utf8.allSatisfy { (0x21...0x7e).contains($0) }
    }

    private static func isBase64URLByte(_ byte: UInt8) -> Bool {
        (0x41...0x5a).contains(byte)
            || (0x61...0x7a).contains(byte)
            || (0x30...0x39).contains(byte)
            || byte == 0x2d
            || byte == 0x5f
    }

    private static func mapGatewayError(status: Int, body: Data) -> ScalaCloudConnectError {
        let code = (try? JSONDecoder().decode(GatewayErrorBody.self, from: body))?.error
        switch (status, code) {
        case (400, "invalid_grant"):
            return .invalidGrant
        case (403, "account_deleting"):
            return .accountDeleting
        case (404, "sync_disabled"):
            return .syncDisabled
        case (409, "sync_account_limit"):
            return .syncAccountLimit
        case (429, _):
            return .rateLimited
        default:
            return .gatewayHttp(status)
        }
    }

    private static func parseISO8601(_ value: String) -> Date? {
        let fractional = ISO8601DateFormatter()
        fractional.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let parsed = fractional.date(from: value) {
            return parsed
        }
        let standard = ISO8601DateFormatter()
        standard.formatOptions = [.withInternetDateTime]
        return standard.date(from: value)
    }
}

private struct EnrollTokenRequestBody: Encodable {
    let code: String
    let verifier: String
}

private struct EnrollTokenResponseBody: Decodable {
    let token: String
    let expiresAt: String
    let expiresIn: Int
    let syncUrl: String
}

private struct LinkTokenRequestBody: Encodable {
    let code: String
    let verifier: String
    let account: String
}

private struct LinkTokenResponseBody: Decodable {
    let token: String
    let purpose: String
    let accountId: String
    let expiresAt: String
    let expiresIn: Int
    let syncUrl: String
}

private struct GatewayErrorBody: Decodable {
    let error: String
}
