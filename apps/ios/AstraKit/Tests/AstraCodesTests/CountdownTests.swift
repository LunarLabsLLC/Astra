import XCTest
@testable import AstraCodes
@testable import AstraCore

@MainActor
final class CountdownTests: XCTestCase {
    func testLeftSecondsAndFractionFollowTheWallClock() {
        let date = Date(timeIntervalSince1970: 1_000_000_034.25)
        XCTAssertEqual(Countdown.left(at: date, period: 30, stepped: false), 15.75, accuracy: 0.0001)
        XCTAssertEqual(Countdown.seconds(at: date, period: 30), 16)
        XCTAssertEqual(Countdown.fraction(at: date, period: 30), 0.525, accuracy: 0.0001)
        XCTAssertEqual(Countdown.steppedFraction(at: date, period: 30), 16.0 / 30, accuracy: 0.0001)
    }

    func testRolloverStartsANewCycleWithAFullBar() {
        let before = Date(timeIntervalSince1970: 1_000_000_019.999)
        let after = Date(timeIntervalSince1970: 1_000_000_020.001)
        XCTAssertEqual(Countdown.cycle(at: after, period: 30), Countdown.cycle(at: before, period: 30) + 1)
        XCTAssertEqual(Countdown.seconds(at: before, period: 30), 1)
        XCTAssertEqual(Countdown.seconds(at: after, period: 30), 30)
        XCTAssertGreaterThan(Countdown.fraction(at: after, period: 30), 0.999)
    }

    func testRowsWithTheSamePeriodShareOnePhase() {
        let date = Date(timeIntervalSince1970: 1_000_000_027.5)
        XCTAssertEqual(Countdown.fraction(at: date, period: 30), Countdown.fraction(at: date, period: 30))
        XCTAssertNotEqual(Countdown.seconds(at: date, period: 60), Countdown.seconds(at: date, period: 30))
        XCTAssertEqual(Countdown.seconds(at: date, period: 60), 53)
    }

    func testTheClockTicksOnWholeSeconds() {
        XCTAssertEqual(Countdown.untilNextSecond(after: Date(timeIntervalSince1970: 100.25)), 0.75, accuracy: 0.0001)
        XCTAssertEqual(Countdown.untilNextSecond(after: Date(timeIntervalSince1970: 100)), 1, accuracy: 0.0001)
    }

    func testTheLastFiveSecondsAreExpiring() {
        XCTAssertLessThanOrEqual(Countdown.seconds(at: Date(timeIntervalSince1970: 25.5), period: 30), CodeText.expiringSeconds)
        XCTAssertGreaterThan(Countdown.seconds(at: Date(timeIntervalSince1970: 24.5), period: 30), CodeText.expiringSeconds)
    }
}
