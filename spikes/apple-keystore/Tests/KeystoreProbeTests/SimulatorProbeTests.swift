import Foundation
import KeystoreProbe
import XCTest

final class SimulatorProbeTests: XCTestCase {
    func testAgreementVectorMatchesInSoftware() throws {
        let url = try XCTUnwrap(Bundle.module.url(forResource: "device-agreement", withExtension: "json"))
        for (name, passed) in try AgreementVector.load(url).check().sorted(by: { $0.key < $1.key }) {
            print("PROBE \(name): \(passed)")
            XCTAssertTrue(passed, name)
        }
    }

    func testHostlessEnclaveAndKeychain() {
        for line in enclaveReport() + keychainReport() {
            print("PROBE hostless \(line)")
        }
    }
}
