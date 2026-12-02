import SwiftUI
import UIKit

struct MarkBody: Shape {
    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 24
        var path = Path()
        let points: [(CGFloat, CGFloat)] = [(15.2, 8.6), (21, 12), (15.2, 15.4), (12, 22.5), (8.8, 15.4), (3, 12), (8.8, 8.6), (12, 12)]
        path.move(to: CGPoint(x: rect.minX + points[0].0 * s, y: rect.minY + points[0].1 * s))
        points.dropFirst().forEach { path.addLine(to: CGPoint(x: rect.minX + $0.0 * s, y: rect.minY + $0.1 * s)) }
        path.closeSubpath()
        return path
    }
}

struct MarkPoint: Shape {
    func path(in rect: CGRect) -> Path {
        let s = min(rect.width, rect.height) / 24
        var path = Path()
        let points: [(CGFloat, CGFloat)] = [(12, 1.5), (14.44, 6.92), (12, 9.52), (9.56, 6.92)]
        path.move(to: CGPoint(x: rect.minX + points[0].0 * s, y: rect.minY + points[0].1 * s))
        points.dropFirst().forEach { path.addLine(to: CGPoint(x: rect.minX + $0.0 * s, y: rect.minY + $0.1 * s)) }
        path.closeSubpath()
        return path
    }
}

struct Mark: View {
    var size: CGFloat = 24
    var fill: Color = Palette.markBody
    var point: Color = Palette.markPoint
    var lift: CGFloat = 0

    var body: some View {
        ZStack {
            MarkBody().fill(fill)
            MarkPoint().fill(point).offset(y: -lift)
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
    }
}

enum ButtonKind {
    case primary, secondary, text, textDanger, danger
}

struct AstraButtonStyle: ButtonStyle {
    let kind: ButtonKind
    var busy = false
    var compact = false
    @Environment(\.isEnabled) private var enabled
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: Space.s2) {
            if busy && !reduceMotion {
                ProgressView().tint(foreground).controlSize(.small)
            }
            configuration.label
        }
        .textStyle(compact ? .label : .headline)
        .foregroundStyle(foreground)
        .frame(maxWidth: kind == .text || kind == .textDanger || compact ? nil : .infinity, minHeight: compact ? Size.touch : Size.control)
        .padding(.horizontal, kind == .text || kind == .textDanger ? Space.s2 : Space.s4)
        .background(background(pressed: configuration.isPressed), in: RoundedRectangle(cornerRadius: Radius.md))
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
        case .primary, .danger: return Palette.textOnAccent
        case .secondary: return Palette.textPrimary
        case .text: return Palette.accent
        case .textDanger: return Palette.danger
        }
    }

    private func background(pressed: Bool) -> Color {
        switch kind {
        case .primary: enabled ? (pressed ? Palette.accentPressed : Palette.accent) : Palette.sunken
        case .danger: enabled ? Palette.danger : Palette.sunken
        case .secondary: pressed ? Palette.sunken : Palette.surface
        case .text: pressed ? Palette.accentSubtle : .clear
        case .textDanger: pressed ? Palette.dangerSubtle : .clear
        }
    }
}

extension View {
    func astraButton(_ kind: ButtonKind, busy: Bool = false, compact: Bool = false) -> some View {
        buttonStyle(AstraButtonStyle(kind: kind, busy: busy, compact: compact))
            .disabled(busy)
    }
}

struct FieldLabel: View {
    let text: String

    var body: some View {
        Text(text).textStyle(.label).foregroundStyle(Palette.textPrimary)
    }
}

struct FieldBox<Content: View>: View {
    var invalid = false
    var focused = false
    @ViewBuilder let content: Content

    var body: some View {
        HStack(spacing: Space.s3) { content }
            .padding(.horizontal, Space.s4)
            .frame(minHeight: Size.control)
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
            .overlay(
                RoundedRectangle(cornerRadius: Radius.md)
                    .strokeBorder(invalid ? Palette.danger : focused ? Palette.accent : Palette.borderControl, lineWidth: invalid || focused ? 2 : 1)
            )
    }
}

struct TextInput: View {
    let label: String
    @Binding var text: String
    var placeholder = ""
    var mono = false
    var invalid = false
    var content: UITextContentType?
    @FocusState private var focused: Bool

    var body: some View {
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

struct SecureInput: View {
    let label: String
    @Binding var text: String
    var invalid = false
    var newPassword = false
    var mono = false
    var autofill = true
    @State private var revealed = false
    @FocusState private var focused: Bool

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s1) {
            FieldLabel(text: label)
            FieldBox(invalid: invalid, focused: focused) {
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
                .focused($focused)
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

struct InlineError: View {
    let text: String

    var body: some View {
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

struct StrengthMeter: View {
    let strength: PasswordStrength?

    var body: some View {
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

struct Monogram: View {
    let title: String
    var size: CGFloat = Size.monogram

    var body: some View {
        Text(AccountText.monogram(title))
            .textStyle(size > Size.monogram ? .monogram : .monogramSmall)
            .foregroundStyle(Palette.textSecondary)
            .frame(width: size, height: size)
            .background(Palette.surface, in: Circle())
            .overlay(Circle().strokeBorder(Palette.borderSubtle, lineWidth: 1))
            .accessibilityHidden(true)
    }
}

struct InfoBox: View {
    var systemImage = "info.circle"
    let title: String
    var text: String?
    var tone: Color = Palette.textSecondary

    var body: some View {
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

struct ToastView: View {
    let text: String
    var failure = false

    var body: some View {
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

struct SectionLabel: View {
    let text: String

    var body: some View {
        Text(text)
            .textStyle(.caption)
            .foregroundStyle(Palette.textTertiary)
            .frame(maxWidth: .infinity, alignment: .leading)
            .accessibilityAddTraits(.isHeader)
    }
}

struct StepHeader: View {
    let step: String
    var back: (() -> Void)?
    var skip: (() -> Void)?

    var body: some View {
        HStack(spacing: Space.s2) {
            if let back {
                Button(action: back) {
                    Image(systemName: "chevron.left").frame(width: Size.touch, height: Size.touch)
                }
                .foregroundStyle(Palette.textPrimary)
                .accessibilityLabel("Back")
            }
            Text(step).textStyle(.caption).foregroundStyle(Palette.textSecondary)
            Spacer()
            if let skip {
                Button("Skip", action: skip).astraButton(.text, compact: true)
            }
        }
        .frame(minHeight: Size.touch)
    }
}

struct Screen<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        content
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            .background(Palette.canvas.ignoresSafeArea())
    }
}

struct ListRow: View {
    let systemImage: String?
    let title: String
    var detail: String?
    var tint: Color = Palette.textPrimary
    var iconTint: Color? = nil
    var chevron = true
    var verticalPadding: CGFloat = 0
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    var body: some View {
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

struct Card<Content: View>: View {
    @ViewBuilder let content: Content

    var body: some View {
        VStack(spacing: 0) { content }
            .background(Palette.surface, in: RoundedRectangle(cornerRadius: Radius.md))
            .overlay(RoundedRectangle(cornerRadius: Radius.md).strokeBorder(Palette.borderSubtle, lineWidth: 1))
    }
}

struct RowDivider: View {
    var inset: CGFloat = Space.s4

    var body: some View {
        Rectangle().fill(Palette.borderSubtle).frame(height: 1).padding(.leading, inset)
    }
}

struct TrackBar: View {
    let fraction: Double
    var tone: Color = Palette.accent

    var body: some View {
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

struct TrackBarProgressStyle: ProgressViewStyle {
    func makeBody(configuration: Configuration) -> some View {
        TrackBar(fraction: configuration.fractionCompleted ?? 0)
    }
}

struct CaptureHidden<Content: View>: View {
    @ViewBuilder let content: Content
    @State private var captured = UIScreen.main.isCaptured

    var body: some View {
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

struct Scaffold<Header: View, Content: View, Bottom: View>: View {
    @ViewBuilder let header: Header
    @ViewBuilder let content: Content
    @ViewBuilder let bottom: Bottom

    var body: some View {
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
        .background(Palette.canvas.ignoresSafeArea())
    }
}
