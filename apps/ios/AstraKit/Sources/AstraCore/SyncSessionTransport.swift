import AstraFFI
import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

package final class SyncSessionTransport: SyncTransport {
    private let server: String

    init(server: String) {
        self.server = server
    }

    package static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    package func send(request: SyncRequest) throws -> SyncResponse {
        let base = String(server.reversed().drop(while: { $0 == "/" }).reversed())
        guard request.url.hasPrefix(base + "/v1/"),
              let url = URL(string: request.url, encodingInvalidCharacters: false),
              url.absoluteString == request.url, url.scheme == "https",
              url.host != nil, url.user == nil, url.password == nil, url.fragment == nil else {
            throw SyncTransportError.Failed
        }
        var outgoing = URLRequest(url: url)
        outgoing.httpMethod = switch request.method {
        case .get: "GET"
        case .post: "POST"
        case .delete: "DELETE"
        }
        outgoing.setValue("application/cbor", forHTTPHeaderField: "Accept")
        if request.method == .post {
            outgoing.httpBody = request.body
            outgoing.setValue("application/cbor", forHTTPHeaderField: "Content-Type")
        }
        if let proof = request.proof {
            outgoing.setValue(proof, forHTTPHeaderField: "Astra-Proof")
        }
        if let secret = request.mailboxReadSecret {
            outgoing.setValue("Bearer " + Self.base64URL(secret), forHTTPHeaderField: "Authorization")
        }

        let config = URLSessionConfiguration.ephemeral
        config.urlCache = nil
        config.httpCookieStorage = nil
        config.httpShouldSetCookies = false
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 15
        config.timeoutIntervalForResource = 30
        let receiver = SyncResponseReceiver()
        let session = URLSession(configuration: config, delegate: receiver, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        session.dataTask(with: outgoing).resume()
        guard receiver.completed.wait(timeout: .now() + 35) == .success,
              let response = receiver.response else {
            throw SyncTransportError.Failed
        }
        return response
    }
}

private final class SyncResponseReceiver: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private static let maxBytes = 2 * 1024 * 1024
    let completed = DispatchSemaphore(value: 0)
    private(set) var response: SyncResponse?
    private var status: UInt16?
    private var body = Data()

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest, completionHandler: @escaping @Sendable (URLRequest?) -> Void) {
        completionHandler(nil)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse,
                    completionHandler: @escaping @Sendable (URLSession.ResponseDisposition) -> Void) {
        guard let http = response as? HTTPURLResponse,
              let status = UInt16(exactly: http.statusCode),
              response.expectedContentLength <= Int64(Self.maxBytes) else {
            completionHandler(.cancel)
            return
        }
        self.status = status
        completionHandler(.allow)
    }

    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive data: Data) {
        guard data.count <= Self.maxBytes - body.count else {
            status = nil
            dataTask.cancel()
            return
        }
        body.append(data)
    }

    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if error == nil, let status {
            response = SyncResponse(status: status, body: body)
        }
        completed.signal()
    }
}
