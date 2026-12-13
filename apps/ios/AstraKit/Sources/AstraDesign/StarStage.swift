import SwiftUI
import UIKit

extension EnvironmentValues {
    @Entry var placeStar: ((UUID, CGRect?, CGFloat) -> Void)? = nil
    @Entry var forwardAction = false
}

package struct StarSlot: View {
    let size: CGFloat
    let lift: CGFloat
    @Environment(\.placeStar) private var place
    @State private var id = UUID()

    package init(size: CGFloat, lift: CGFloat = 0) {
        self.size = size
        self.lift = lift
    }

    package var body: some View {
        Color.clear.frame(width: size, height: size)
            .onGeometryChange(for: CGRect.self) { $0.frame(in: .global) } action: { place?(id, $0, lift) }
            .onChange(of: lift) { place?(id, .zero, lift) }
            .onDisappear { place?(id, nil, 0) }
            .accessibilityHidden(true)
    }
}

package struct StarStage<Content: View>: View {
    let content: Content
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.colorScheme) private var scheme
    @State private var owner: UUID?
    @State private var frame = CGRect.zero
    @State private var lift: CGFloat = 0
    @State private var arrived = false
    private let stops: [UInt32] = [0x7CDDF6, 0x308DF1, 0x1D51CE, 0x0B237A]

    package init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    package var body: some View {
        content
            .environment(\.placeStar, place)
            .overlay {
                GeometryReader { proxy in
                    let origin = proxy.frame(in: .global).origin
                    let size = frame.width
                    ZStack {
                        MarkBody()
                            .fill(scheme == .dark ? AnyShapeStyle(Color.white) : AnyShapeStyle(LinearGradient(
                                colors: stops.map { Color(uiColor: UIColor(rgb: $0)) },
                                startPoint: UnitPoint(x: 0.35, y: 0.02), endPoint: UnitPoint(x: 0.65, y: 0.96)
                            )), style: FillStyle(eoFill: true))
                            .rotationEffect(.degrees(arrived ? 0 : 14))
                            .offset(x: arrived ? 0 : 20, y: arrived ? 0 : 28)
                        MarkPoint()
                            .fill(Color(light: 0x32D8BC, dark: 0x7CE0CE))
                            .rotationEffect(.degrees(arrived ? 0 : -16))
                            .offset(x: arrived ? 0 : -16, y: arrived ? -lift : -36)
                    }
                    .frame(width: 116, height: 116)
                    .scaleEffect(size / 116)
                    .position(x: frame.midX - origin.x, y: frame.midY - origin.y)
                    .opacity(owner == nil ? 0 : 1)
                }
                .allowsHitTesting(false)
                .accessibilityHidden(true)
            }
    }

    private func place(_ id: UUID, _ next: CGRect?, _ distance: CGFloat) {
        guard let next else {
            if owner == id { owner = nil }
            return
        }
        if next != .zero {
            let travel = owner != id && frame.width > 0 && !reduceMotion
            owner = id
            withAnimation(travel ? .spring(duration: 0.4, bounce: 0.06) : nil) { frame = next }
        }
        guard owner == id else { return }
        let first = !arrived && frame.width >= 100
        withAnimation(reduceMotion ? nil : .spring(duration: first ? 0.54 : 0.28, bounce: 0.15)) {
            arrived = true
            lift = distance
        }
    }
}

private struct Fold: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: .zero)
        path.addLine(to: CGPoint(x: rect.width, y: 0))
        path.addCurve(to: CGPoint(x: 0, y: rect.height),
                      control1: CGPoint(x: rect.width * 0.683, y: rect.height * 0.479),
                      control2: CGPoint(x: rect.width * 0.214, y: rect.height * 0.138))
        path.closeSubpath()
        return path
    }
}

package struct Folds: View {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var open = false
    private let shades: [UInt32] = [0xA8E8FC, 0x5EC2FA, 0x308DF1, 0x2055CE, 0x102F8C]

    package init() {}

    package var body: some View {
        GeometryReader { geometry in
            let height = min(geometry.size.height * 0.28, 240)
            ForEach(shades.indices, id: \.self) { i in
                Fold().fill(Color(uiColor: UIColor(rgb: shades[i])))
                    .frame(width: geometry.size.width * (1 - CGFloat(i) * 0.084),
                           height: height * (1 - CGFloat(i) * 0.12))
                    .offset(y: open || reduceMotion ? 0 : -height * 0.5)
                    .animation(reduceMotion ? nil : .spring(duration: 0.48, bounce: 0.04).delay(Double(i) * 0.028), value: open)
            }
        }
        .ignoresSafeArea()
        .allowsHitTesting(false)
        .accessibilityHidden(true)
        .onAppear { open = true }
    }
}

struct PointCut: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: .zero)
        path.addLine(to: CGPoint(x: rect.maxX, y: 0))
        path.addLine(to: CGPoint(x: rect.maxX, y: rect.maxY))
        path.addLine(to: CGPoint(x: 0, y: rect.maxY))
        path.addLine(to: CGPoint(x: 10, y: rect.midY))
        path.closeSubpath()
        return path
    }
}

extension View {
    package func forwardAction() -> some View { environment(\.forwardAction, true) }
}
