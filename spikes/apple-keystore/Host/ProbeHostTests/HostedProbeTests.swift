import KeystoreProbe
import XCTest

final class HostedProbeTests: XCTestCase {
    func testHostedEnclaveAndKeychain() {
        for line in enclaveReport() + keychainReport() {
            print("PROBE hosted \(line)")
        }
    }
}
