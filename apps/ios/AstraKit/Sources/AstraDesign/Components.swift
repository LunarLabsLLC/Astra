import AstraCore
import AstraFFI
import SwiftUI
import UIKit

private func markTransform(in rect: CGRect) -> CGAffineTransform {
    let s = min(rect.width, rect.height) / 100
    return CGAffineTransform(a: s, b: 0, c: 0, d: s, tx: rect.minX, ty: rect.minY)
}

struct MarkBody: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: 29, y: 28.5))
        path.addLine(to: CGPoint(x: 50, y: 37))
        path.addLine(to: CGPoint(x: 71, y: 28.5))
        path.addQuadCurve(to: CGPoint(x: 96, y: 48), control: CGPoint(x: 81, y: 41))
        path.addCurve(to: CGPoint(x: 50, y: 98), control1: CGPoint(x: 70, y: 57), control2: CGPoint(x: 60, y: 69))
        path.addCurve(to: CGPoint(x: 4, y: 48), control1: CGPoint(x: 40, y: 69), control2: CGPoint(x: 30, y: 57))
        path.addQuadCurve(to: CGPoint(x: 29, y: 28.5), control: CGPoint(x: 19, y: 41))
        path.closeSubpath()
        path.move(to: CGPoint(x: 46, y: 55))
        path.addLine(to: CGPoint(x: 43, y: 67))
        path.addLine(to: CGPoint(x: 57, y: 67))
        path.addLine(to: CGPoint(x: 54, y: 55))
        path.addRelativeArc(center: CGPoint(x: 50, y: 55 - 48.0.squareRoot()), radius: 8, startAngle: .degrees(60), delta: .degrees(-300))
        path.closeSubpath()
        return path.applying(markTransform(in: rect))
    }
}

struct MarkPoint: Shape {
    func path(in rect: CGRect) -> Path {
        var path = Path()
        path.move(to: CGPoint(x: 50, y: 2))
        path.addQuadCurve(to: CGPoint(x: 65.5, y: 23.5), control: CGPoint(x: 56, y: 14))
        path.addLine(to: CGPoint(x: 50, y: 30))
        path.addLine(to: CGPoint(x: 34.5, y: 23.5))
        path.addQuadCurve(to: CGPoint(x: 50, y: 2), control: CGPoint(x: 44, y: 14))
        path.closeSubpath()
        return path.applying(markTransform(in: rect))
    }
}

package struct Mark: View {
    var size: CGFloat = 24
    var fill: Color = Palette.markBody
    var point: Color = Palette.markPoint
    var lift: CGFloat = 0

    package init(size: CGFloat = 24, fill: Color = Palette.markBody, point: Color = Palette.markPoint, lift: CGFloat = 0) {
        self.size = size
        self.fill = fill
        self.point = point
        self.lift = lift
    }

    package var body: some View {
        ZStack {
            MarkBody().fill(fill, style: FillStyle(eoFill: true))
            MarkPoint().fill(point).offset(y: -lift)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

package enum ButtonKind {
    case primary, secondary, text, textDanger, danger
}

struct AstraButtonStyle: ButtonStyle {
    let kind: ButtonKind
    var busy = false
    var compact = false
    @Environment(\.isEnabled) private var enabled
    @Environment(\.forwardAction) private var advance
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Space.s2) {
            if busy && !reduceMotion {
                ProgressView().tint(foreground).controlSize(.small)
            }
            configuration.label
            if advance && kind == .primary {
                Spacer(minLength: Space.s2)
                Image(systemName: "arrow.right").frame(width: 28).accessibilityHidden(true)
            }
        }
        .textStyle(compact ? .label : .headline)
        .foregroundStyle(foreground)
        .frame(maxWidth: kind == .text || kind == .textDanger || compact ? nil : .infinity, minHeight: compact ? Size.touch : Size.control)
        .padding(.horizontal, kind == .text || kind == .textDanger ? Space.s2 : Space.s4)
        .background {
            ZStack(alignment: .trailing) {
                background(pressed: configuration.isPressed)
                if advance && kind == .primary {
                    PointCut().fill(Palette.canvas).frame(width: 64)
                    PointCut().fill(enabled ? Palette.accentPressed : Palette.borderStrong).frame(width: 62)
                }
            }
            .clipShape(RoundedRectangle(cornerRadius: Radius.md))
        }
        .overlay {
            if kind == .secondary {
                RoundedRectangle(cornerRadius: Radius.md).strokeBorder(enabled ? Palette.borderControl : Palette.borderSubtle, lineWidth: 1)
            }
        }
        .contentShape(Rectangle())
        .animation(reduceMotion ? nil : .easeOut(duration: Motion.fast), value: configuration.isPressed)
    }

    private var foreground: Color {
        guard enabled else { return Palette.textDisabled }
        switch kind {
        case .primary: return .white
        case .danger: return Palette.textOnAccent
        case .secondary: return Palette.textPrimary
        case .text: return Palette.accent
        case .textDanger: return Palette.danger
        }
    }

    private func background(pressed: Bool) -> Color {
        switch kind {
        case .primary: enabled ? (pressed ? Palette.accentPressed : Palette.primaryFill) : Palette.sunken
        case .danger: enabled ? Palette.danger : Palette.sunken
        case .secondary: pressed ? Palette.sunken : Palette.surface
        case .text: pressed ? Palette.accentSubtle : .clear
        case .textDanger: pressed ? Palette.dangerSubtle : .clear
        }
    }
}

extension View {
    package func astraButton(_ kind: ButtonKind, busy: Bool = false, compact: Bool = false) -> some View {
        buttonStyle(AstraButtonStyle(kind: kind, busy: busy, compact: compact))
            .disabled(busy)
    }
}

package struct FieldLabel: View {
    let text: String

    package init(text: String) {
        self.text = text
    }

    package var body: some View {
        Text(text).textStyle(.label).foregroundStyle(Palette.textPrimary)
    }
}

package struct FieldBox<Content: View>: View {
    var invalid = false
    var focused = false
    var search = false
    @ViewBuilder let content: Content

    package init(invalid: Bool = false, focused: Bool = false, search: Bool = false, @ViewBuilder content: () -> Content) {
        self.invalid = invalid
        self.focused = focused
        self.search = search
        self.content = content()
    }

    package var body: some View {
        HStack(spacing: Space.s3) { content }
            .padding(.horizontal, Space.s4)
            .frame(minHeight: Size.control)
            .background(search ? Palette.sunken : Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
            .overlay(
                RoundedRectangle(cornerRadius: Radius.md)
                    .strokeBorder(invalid ? Palette.danger : focused ? Palette.accent : search ? Palette.borderSubtle : Palette.borderControl, lineWidth: invalid || focused ? 2 : 1)
            )
    }
}

package struct TextInput: View {
    let label: String
    @Binding var text: String
    var placeholder = ""
    var mono = false
    var invalid = false
    var content: UITextContentType?
    @FocusState private var focused: Bool

    package init(label: String, text: Binding<String>, placeholder: String = "", mono: Bool = false, invalid: Bool = false, content: UITextContentType? = nil) {
        self.label = label
        _text = text
        self.placeholder = placeholder
        self.mono = mono
        self.invalid = invalid
        self.content = content
    }

    package var body: some View {
        VStack(alignment: .leading, spacing: Space.s1) {
            FieldLabel(text: label)
            FieldBox(invalid: invalid, focused: focused) {
                TextField("", text: $text, prompt: Text(placeholder).foregroundStyle(Palette.textTertiary))
                    .textStyle(mono ? .codeKey : .body)
                    .foregroundStyle(Palette.textPrimary)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                    .textContentType(content)
                    .focused($focused)
                    .accessibilityLabel(label)
            }
        }
    }
}

package struct SecureInput: View {
    let label: String
    @Binding var text: String
    var invalid = false
    var newPassword = false
    var mono = false
    var autofill = true
    var focus: FocusState<Bool>.Binding?
    @State private var revealed = false
    @FocusState private var focused: Bool

    package init(label: String, text: Binding<String>, invalid: Bool = false, newPassword: Bool = false, mono: Bool = false, autofill: Bool = true, focus: FocusState<Bool>.Binding? = nil) {
        self.label = label
        _text = text
        self.invalid = invalid
        self.newPassword = newPassword
        self.mono = mono
        self.autofill = autofill
        self.focus = focus
    }

    package var body: some View {
        VStack(alignment: .leading, spacing: Space.s1) {
            FieldLabel(text: label)
            FieldBox(invalid: invalid, focused: focus?.wrappedValue ?? focused) {
                Image(systemName: "lock").foregroundStyle(Palette.textSecondary).accessibilityHidden(true)
                Group {
                    if revealed {
                        TextField("", text: $text)
                    } else {
                        SecureField("", text: $text)
                    }
                }
                .textStyle(mono ? .codeKey : .body)
                .foregroundStyle(Palette.textPrimary)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .textContentType(!autofill || mono ? nil : newPassword ? .newPassword : .password)
                .focused(focus ?? $focused)
                .accessibilityLabel(label)
                Button {
                    revealed.toggle()
                } label: {
                    Image(systemName: revealed ? "eye.slash" : "eye").foregroundStyle(Palette.textSecondary)
                        .frame(width: Size.touch, height: Size.touch)
                }
                .accessibilityLabel(revealed ? "Hide \(mono ? label.lowercased() : "password")" : "Show \(mono ? label.lowercased() : "password")")
            }
        }
    }
}

package struct InlineError: View {
    let text: String

    package init(text: String) {
        self.text = text
    }

    package var body: some View {
        Label {
            Text(text).textStyle(.label)
        } icon: {
            Image(systemName: "exclamationmark.triangle")
        }
        .foregroundStyle(Palette.danger)
        .accessibilityElement(children: .combine)
        .onAppear { UIAccessibility.post(notification: .announcement, argument: text) }
    }
}

package struct StrengthMeter: View {
    let strength: PasswordStrength?

    package init(strength: PasswordStrength?) {
        self.strength = strength
    }

    package var body: some View {
        HStack(spacing: Space.s1) {
            ForEach(0..<4) { index in
                Capsule()
                    .fill(index < (strength.map(PasswordText.bars) ?? 0) ? barColor : Palette.borderStrong)
                    .frame(height: 4)
            }
            Text(strength.map(PasswordText.strength) ?? " ")
                .textStyle(.labelSmall)
                .foregroundStyle(Palette.textSecondary)
                .frame(minWidth: 72, alignment: .trailing)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(strength.map { "Strength: \(PasswordText.strength($0))" } ?? "")
    }

    private var barColor: Color {
        strength == .weak ? Palette.danger : Palette.accent
    }
}

package struct Monogram: View {
    let title: String
    var size: CGFloat = Size.monogram

    package init(title: String, size: CGFloat = Size.monogram) {
        self.title = title
        self.size = size
    }

    package var body: some View {
        let pair = Self.tones[title.lowercased().utf16.reduce(0) { ($0 * 31 + Int($1)) % Self.tones.count }]
        Text(AccountText.monogram(title))
            .textStyle(size > Size.monogram ? .monogram : .monogramSmall)
            .lineLimit(1)
            .minimumScaleFactor(0.5)
            .foregroundStyle(pair.0)
            .frame(width: size, height: size)
            .background(pair.1, in: RoundedRectangle(cornerRadius: Radius.md))
            .accessibilityHidden(true)
    }

    private static let tones: [(Color, Color)] = [
        (Palette.accent, Palette.accentSubtle),
        (Color(light: 0x177366, dark: 0x7CE0CE), Color(light: 0xDCF5EF, dark: 0x153B39)),
        (Color(light: 0x9B3E17, dark: 0xFFBF91), Color(light: 0xFDEAD9, dark: 0x46281C)),
        (Color(light: 0x7141B1, dark: 0xCBAFFF), Color(light: 0xEFE7FF, dark: 0x34264B)),
        (Color(light: 0xB42C57, dark: 0xFFA8C8), Color(light: 0xFDE1ED, dark: 0x4A2437)),
        (Color(light: 0x335B83, dark: 0xA4DFFF), Color(light: 0xE2F1FB, dark: 0x1C3C56))
    ]
}

package struct InfoBox: View {
    var systemImage = "info.circle"
    let title: String
    var text: String?
    var tone: Color = Palette.textSecondary

    package init(systemImage: String = "info.circle", title: String, text: String? = nil, tone: Color = Palette.textSecondary) {
        self.systemImage = systemImage
        self.title = title
        self.text = text
        self.tone = tone
    }

    package var body: some View {
        HStack(alignment: .top, spacing: Space.s3) {
            Image(systemName: systemImage).foregroundStyle(tone).accessibilityHidden(true)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).textStyle(.label).foregroundStyle(Palette.textPrimary)
                if let text {
                    Text(text).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(Space.s4)
        .background(Palette.sunken, in: RoundedRectangle(cornerRadius: Radius.lg))
        .overlay(RoundedRectangle(cornerRadius: Radius.lg).strokeBorder(Palette.borderSubtle, lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

package struct ToastView: View {
    let text: String
    var failure = false

    package init(text: String, failure: Bool = false) {
        self.text = text
        self.failure = failure
    }

    package var body: some View {
        HStack(alignment: .top, spacing: Space.s3) {
            Image(systemName: failure ? "exclamationmark.triangle" : "checkmark")
                .foregroundStyle(failure ? Palette.danger : Palette.success)
                .accessibilityHidden(true)
            Text(text).textStyle(.bodySmall).foregroundStyle(Palette.textPrimary)
            Spacer(minLength: 0)
        }
        .padding(Space.s4)
        .background(Palette.raised, in: RoundedRectangle(cornerRadius: Radius.lg))
        .overlay(RoundedRectangle(cornerRadius: Radius.lg).strokeBorder(Palette.borderSubtle, lineWidth: 1))
        .shadow(color: .black.opacity(0.12), radius: 12, y: 4)
        .padding(.horizontal, Space.s4)
        .accessibilityElement(children: .combine)
        .accessibilityIdentifier("toast")
    }
}

package struct SectionLabel: View {
    let text: String

    package init(text: String) {
        self.text = text
    }

    package var body: some View {
        Text(text)
            .textStyle(.caption)
            .foregroundStyle(Palette.textTertiary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
    }
}

package struct StepHeader: View {
    let step: Int?
    var back: (() -> Void)?
    var skip: (() -> Void)?

    package init(step: Int?, back: (() -> Void)? = nil, skip: (() -> Void)? = nil) {
        self.step = step
        self.back = back
        self.skip = skip
    }

    package var body: some View {
        HStack(spacing: Space.s2) {
            if let back {
                Button(action: back) {
                    Image(systemName: "chevron.left").frame(width: Size.touch, height: Size.touch)
                }
                .foregroundStyle(Palette.textPrimary)
                .accessibilityLabel("Back")
            }
            Spacer()
            if let skip {
                Button("Skip", action: skip).astraButton(.text, compact: true)
            }
        }
        .frame(minHeight: Size.touch)
        .overlay {
            if let step {
                HStack(spacing: Space.s2) {
                    ForEach(1...3, id: \.self) { index in
                        Capsule().fill(step == index ? Palette.accent : Palette.borderControl)
                            .frame(width: step == index ? 24 : 8, height: 8)
                    }
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Step \(step) of 3")
            }
        }
    }
}

package struct Screen<Content: View>: View {
    @ViewBuilder let content: Content

    package init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    package var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Palette.canvas.ignoresSafeArea())
    }
}

package struct ListRow: View {
    let systemImage: String?
    let title: String
    var detail: String?
    var tint: Color = Palette.textPrimary
    var iconTint: Color? = nil
    var chevron = true
    var verticalPadding: CGFloat = 0
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    package init(systemImage: String?, title: String, detail: String? = nil, tint: Color = Palette.textPrimary, iconTint: Color? = nil, chevron: Bool = true, verticalPadding: CGFloat = 0) {
        self.systemImage = systemImage
        self.title = title
        self.detail = detail
        self.tint = tint
        self.iconTint = iconTint
        self.chevron = chevron
        self.verticalPadding = verticalPadding
    }

    package var body: some View {
        HStack(alignment: dynamicTypeSize.isAccessibilitySize ? .top : .center, spacing: Space.s3) {
            if let systemImage {
                Image(systemName: systemImage).foregroundStyle(iconTint ?? (tint == Palette.textPrimary ? Palette.textSecondary : tint))
                    .frame(width: Size.iconLg).accessibilityHidden(true)
            }
            VStack(alignment: .leading, spacing: 2) {
                Text(title).textStyle(.body).foregroundStyle(tint)
                if let detail {
                    Text(detail).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
                }
            }
            .multilineTextAlignment(.leading)
            Spacer(minLength: Space.s2)
            if chevron {
                Image(systemName: "chevron.right").foregroundStyle(Palette.textTertiary).accessibilityHidden(true)
            }
        }
        .padding(.horizontal, Space.s4)
        .padding(.vertical, verticalPadding)
        .frame(minHeight: Size.setting)
        .contentShape(Rectangle())
    }
}

package struct Card<Content: View>: View {
    @ViewBuilder let content: Content

    package init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    package var body: some View {
        VStack(spacing: 0) { content }
            .overlay(alignment: .top) { RowDivider(inset: 0) }
            .overlay(alignment: .bottom) { RowDivider(inset: 0) }
    }
}

package struct RowDivider: View {
    var inset: CGFloat = Space.s4

    package init(inset: CGFloat = Space.s4) {
        self.inset = inset
    }

    package var body: some View {
        Rectangle().fill(Palette.borderSubtle).frame(height: 1).padding(.leading, inset)
    }
}

package struct TrackBar: View {
    let fraction: Double
    var tone: Color = Palette.accent

    package init(fraction: Double, tone: Color = Palette.accent) {
        self.fraction = fraction
        self.tone = tone
    }

    package var body: some View {
        Capsule()
            .fill(Palette.countdownTrack)
            .overlay(alignment: .leading) {
                GeometryReader { geometry in
                    Capsule()
                        .fill(tone)
                        .frame(width: geometry.size.width * min(max(fraction, 0), 1))
                }
            }
            .frame(height: Size.track)
    }
}

package struct TrackBarProgressStyle: ProgressViewStyle {
    package init() {}

    package func makeBody(configuration: Configuration) -> some View {
        TrackBar(fraction: configuration.fractionCompleted ?? 0)
    }
}

package struct CaptureHidden<Content: View>: View {
    @ViewBuilder let content: Content
    @State private var captured = UIScreen.main.isCaptured

    package init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    package var body: some View {
        if SecureCanvasProbe.available {
            SecureCanvas(content: content)
                .opacity(captured ? 0 : 1)
                .onReceive(NotificationCenter.default.publisher(for: UIScreen.capturedDidChangeNotification)) { _ in
                    captured = UIScreen.main.isCaptured
                }
        } else {
            InfoBox(title: "Recovery Key hidden", text: Messages.recoveryKeyNotShown)
        }
    }
}

@MainActor
enum SecureCanvasProbe {
    static let available = canvas(of: secureField()) != nil

    static func secureField() -> UITextField {
        let field = UITextField()
        field.isSecureTextEntry = true
        return field
    }

    static func canvas(of field: UITextField) -> UIView? {
        field.subviews.first { String(describing: type(of: $0)).contains("CanvasView") }
    }
}

private struct SecureCanvas<Content: View>: UIViewRepresentable {
    let content: Content

    func makeUIView(context: Context) -> UIView {
        let field = SecureCanvasProbe.secureField()
        field.isUserInteractionEnabled = false
        let host = UIHostingController(rootView: content)
        host.view.backgroundColor = .clear
        host.view.translatesAutoresizingMaskIntoConstraints = false
        context.coordinator.host = host
        guard let container = SecureCanvasProbe.canvas(of: field) else { return UIView() }
        container.isUserInteractionEnabled = true
        container.addSubview(host.view)
        NSLayoutConstraint.activate([
            host.view.leadingAnchor.constraint(equalTo: container.leadingAnchor),
            host.view.trailingAnchor.constraint(equalTo: container.trailingAnchor),
            host.view.topAnchor.constraint(equalTo: container.topAnchor),
            host.view.bottomAnchor.constraint(equalTo: container.bottomAnchor),
        ])
        let wrapper = UIView()
        wrapper.addSubview(field)
        field.translatesAutoresizingMaskIntoConstraints = false
        NSLayoutConstraint.activate([
            field.leadingAnchor.constraint(equalTo: wrapper.leadingAnchor),
            field.trailingAnchor.constraint(equalTo: wrapper.trailingAnchor),
            field.topAnchor.constraint(equalTo: wrapper.topAnchor),
            field.bottomAnchor.constraint(equalTo: wrapper.bottomAnchor),
        ])
        return wrapper
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.host?.rootView = content
    }

    func sizeThatFits(_ proposal: ProposedViewSize, uiView: UIView, context: Context) -> CGSize? {
        context.coordinator.host?.sizeThatFits(in: CGSize(width: proposal.width ?? UIView.layoutFittingExpandedSize.width, height: proposal.height ?? UIView.layoutFittingExpandedSize.height))
    }

    func makeCoordinator() -> Coordinator {
        Coordinator()
    }

    final class Coordinator {
        var host: UIHostingController<Content>?
    }
}

package struct Scaffold<Header: View, Content: View, Bottom: View>: View {
    let folds: Bool
    @ViewBuilder let header: Header
    @ViewBuilder let content: Content
    @ViewBuilder let bottom: Bottom

    package init(folds: Bool = false, @ViewBuilder header: () -> Header, @ViewBuilder content: () -> Content, @ViewBuilder bottom: () -> Bottom) {
        self.folds = folds
        self.header = header()
        self.content = content()
        self.bottom = bottom()
    }

    package var body: some View {
        VStack(spacing: 0) {
            header.padding(.horizontal, Space.s4)
            GeometryReader { geometry in
                ScrollView {
                    content
                        .padding(Space.s4)
                        .frame(maxWidth: .infinity, minHeight: geometry.size.height, alignment: .topLeading)
                }
                .scrollBounceBehavior(.basedOnSize)
            }
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: Space.s3) { bottom }
                .padding(Space.s4)
                .background(Palette.canvas)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { if folds { Folds() } }
        .background(Palette.canvas.ignoresSafeArea())
    }
}

package struct CloseButton: ToolbarContent {
    @Environment(\.dismiss) private var dismiss
    private let disabled: Bool

    package init(disabled: Bool = false) {
        self.disabled = disabled
    }

    package var body: some ToolbarContent {
        ToolbarItem(placement: .topBarLeading) {
            Button { dismiss() } label: { Image(systemName: "xmark") }
                .accessibilityLabel("Close")
                .disabled(disabled)
        }
    }
}

package struct CheckboxStyle: ToggleStyle {
    package init() {}

    package func makeBody(configuration: Configuration) -> some View {
        Button { configuration.isOn.toggle() } label: {
            HStack(spacing: Space.s3) {
                Image(systemName: configuration.isOn ? "checkmark.square.fill" : "square")
                    .font(.title3)
                    .foregroundStyle(configuration.isOn ? Palette.accent : Palette.borderControl)
                configuration.label
                Spacer(minLength: 0)
            }
            .frame(minHeight: Size.touch)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityAddTraits(.isToggle)
        .accessibilityValue(configuration.isOn ? "On" : "Off")
    }
}
