import AstraCore
import AstraDesign
import SwiftUI

@MainActor
public final class CodeClock: ObservableObject {
    @Published private(set) var now = Date()
    private var ticking: Task<Void, Never>?

    public init() {
        ticking = Task { [weak self] in
            while !Task.isCancelled {
                let wait = Countdown.untilNextSecond(after: Date())
                try? await Task.sleep(for: .seconds(wait))
                self?.now = Date()
            }
        }
    }

    deinit {
        ticking?.cancel()
    }
}

struct Countdown: View {
    let period: UInt32
    let now: Date
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.scenePhase) private var scenePhase
    @State private var fraction = 1.0

    var body: some View {
        let seconds = Self.seconds(at: now, period: period)
        let expiring = seconds <= CodeText.expiringSeconds
        HStack(spacing: Space.s2) {
            Text("\(seconds)")
                .textStyle(.labelSmall)
                .monospacedDigit()
                .foregroundStyle(expiring ? Palette.warning : Palette.textTertiary)
            TrackBar(fraction: fraction, tone: expiring ? Palette.warning : Palette.accent)
        }
        .animation(.linear(duration: Motion.fast), value: expiring)
        .accessibilityHidden(true)
        .onAppear { arm(refill: false) }
        .onChange(of: Self.cycle(at: now, period: period)) { arm(refill: true) }
        .onChange(of: scenePhase) { _, phase in
            if phase == .active { arm(refill: false) }
        }
        .onChange(of: now) {
            if reduceMotion { arm(refill: false) }
        }
    }

    private func arm(refill: Bool) {
        let date = Date()
        if reduceMotion {
            set(Self.steppedFraction(at: date, period: period))
            return
        }
        let current = Self.fraction(at: date, period: period)
        if refill {
            withAnimation(.timingCurve(0.2, 0, 0, 1, duration: Motion.slow)) {
                fraction = current
            } completion: {
                drain()
            }
        } else {
            set(current)
            drain()
        }
    }

    private func drain() {
        let left = Self.left(at: Date(), period: period, stepped: false)
        withAnimation(.linear(duration: left)) { fraction = 0 }
    }

    private func set(_ value: Double) {
        var instant = Transaction()
        instant.disablesAnimations = true
        withTransaction(instant) { fraction = value }
    }

    static func left(at date: Date, period: UInt32, stepped: Bool) -> Double {
        let value = Double(period) - date.timeIntervalSince1970.truncatingRemainder(dividingBy: Double(period))
        return stepped ? value.rounded(.up) : value
    }

    static func seconds(at date: Date, period: UInt32) -> UInt32 {
        UInt32(left(at: date, period: period, stepped: true))
    }

    static func fraction(at date: Date, period: UInt32) -> Double {
        left(at: date, period: period, stepped: false) / Double(period)
    }

    static func steppedFraction(at date: Date, period: UInt32) -> Double {
        left(at: date, period: period, stepped: true) / Double(period)
    }

    static func cycle(at date: Date, period: UInt32) -> Int64 {
        Int64((date.timeIntervalSince1970 / Double(period)).rounded(.down))
    }

    static func untilNextSecond(after date: Date) -> TimeInterval {
        let now = date.timeIntervalSince1970
        return now.rounded(.down) + 1 - now
    }
}
