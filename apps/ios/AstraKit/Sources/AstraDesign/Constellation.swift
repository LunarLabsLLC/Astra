import SwiftUI

package struct Constellation: View {
    var animating = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()
    @State private var stoppedAt: Date?
    @State private var settled = true

    package init(animating: Bool = false) {
        self.animating = animating
    }

    package var body: some View {
        TimelineView(.animation(paused: reduceMotion || settled)) { context in
            drawing(reduceMotion ? ConstellationFrame() : frame(at: context.date))
        }
        .frame(width: 190, height: 120)
        .accessibilityHidden(true)
        .onAppear { if animating { begin() } }
        .onChange(of: animating) { _, running in
            if running {
                begin()
            } else if !settled {
                stoppedAt = Date()
                Task {
                    try? await Task.sleep(for: .seconds(ConstellationFrame.liftDuration))
                    settled = true
                }
            }
        }
    }

    private func begin() {
        start = Date()
        stoppedAt = nil
        settled = false
    }

    private func frame(at date: Date) -> ConstellationFrame {
        if let stoppedAt {
            return ConstellationFrame(finale: date.timeIntervalSince(stoppedAt))
        }
        return settled ? ConstellationFrame() : ConstellationFrame(loop: date.timeIntervalSince(start))
    }

    private func drawing(_ frame: ConstellationFrame) -> some View {
        ZStack {
            Path { path in
                path.move(to: ConstellationFrame.leftNode)
                path.addLine(to: ConstellationFrame.leftEnd)
                path.move(to: ConstellationFrame.rightEnd)
                path.addLine(to: ConstellationFrame.rightNode)
            }
            .stroke(Palette.borderControl, style: StrokeStyle(lineWidth: 1, dash: [3, 4]))
            Circle().fill(frame.leftLit ? Palette.accent : Palette.borderControl).frame(width: 6, height: 6).position(ConstellationFrame.leftNode)
            Circle().fill(frame.rightLit ? Palette.accent : Palette.borderControl).frame(width: 6, height: 6).position(ConstellationFrame.rightNode)
            Mark(size: 48, lift: frame.lift).position(x: 95, y: 44)
            if let dot = frame.dot {
                Circle().fill(Palette.accent).frame(width: 6, height: 6).opacity(frame.dotOpacity).position(dot)
            }
        }
    }
}

package struct ConstellationFrame: Equatable {
    static let loop = 2.4
    static let travel = 0.8
    static let fade = 0.12
    static let rise = 0.12
    static let settle = 0.18
    package static let liftDuration = rise + settle
    static let leftNode = CGPoint(x: 30, y: 96)
    static let leftEnd = CGPoint(x: 78, y: 62)
    static let rightNode = CGPoint(x: 160, y: 96)
    static let rightEnd = CGPoint(x: 112, y: 62)

    var dot: CGPoint?
    var dotOpacity = 1.0
    var leftLit = false
    var rightLit = false
    var lift: CGFloat = 0

    init() {}

    init(loop elapsed: TimeInterval) {
        let time = elapsed.truncatingRemainder(dividingBy: Self.loop)
        let left = time < 1.2
        let local = left ? time : time - 1.2
        let from = left ? Self.leftNode : Self.rightNode
        let to = left ? Self.leftEnd : Self.rightEnd
        if local < Self.travel {
            let progress = UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.4, y: 0), endControlPoint: UnitPoint(x: 0.2, y: 1))
                .value(at: local / Self.travel)
            dot = CGPoint(x: from.x + (to.x - from.x) * progress, y: from.y + (to.y - from.y) * progress)
            leftLit = left
            rightLit = !left
        } else if local < Self.travel + Self.fade {
            dot = to
            dotOpacity = 1 - (local - Self.travel) / Self.fade
        }
        lift = Self.northLift(at: local - Self.travel)
    }

    init(finale elapsed: TimeInterval) {
        lift = Self.northLift(at: elapsed)
    }

    static func northLift(at time: TimeInterval) -> CGFloat {
        if time < 0 || time >= rise + settle { return 0 }
        if time < rise {
            return 2 * UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.2, y: 0), endControlPoint: UnitPoint(x: 0, y: 1))
                .value(at: time / rise)
        }
        return 2 * (1 - UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.3, y: 0), endControlPoint: UnitPoint(x: 0.2, y: 1))
            .value(at: (time - rise) / settle))
    }
}
