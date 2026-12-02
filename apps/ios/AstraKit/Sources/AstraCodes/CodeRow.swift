import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI

struct HiddenCode: View {
    var body: some View {
        HStack(spacing: 2) {
            ForEach(0..<6) { index in
                Mark(size: 12, fill: Palette.textSecondary, point: Palette.textSecondary)
                    .padding(.leading, index == 3 ? Space.s2 : 0)
            }
        }
        .accessibilityHidden(true)
    }
}

struct CodeRow: View {
    static let dividerInset = Size.touch + Space.s3

    let entry: EntryView
    var place: String?
    var sameAccount = false
    var actions: [RowAction] = []
    let open: () -> Void
    @EnvironmentObject private var model: AppModel
    @EnvironmentObject private var clock: CodeClock
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let now = clock.now
        let code = model.code(for: entry)
        let layout = typeSize.isAccessibilitySize
            ? AnyLayout(VStackLayout(alignment: .trailing, spacing: 0))
            : AnyLayout(HStackLayout(spacing: Space.s2))
        layout {
            Button(action: open) {
                content(code: code, now: now)
                    .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(spoken(code: code, now: now))
            .accessibilityHint("Opens account details")
            .accessibilityActions {
                ForEach(actions) { action in
                    Button(action.id, action: action.perform)
                }
            }
            .contextMenu {
                ForEach(actions) { action in
                    Button(role: action.destructive ? .destructive : nil, action: action.perform) {
                        Label(action.id, systemImage: action.systemImage)
                    }
                }
            }
            .accessibilityIdentifier("code-row-\(AccountText.title(entry))")

            HStack(spacing: Space.s2) {
                if case .hotp = entry.kind {
                    Button { model.nextCode(for: entry) } label: {
                        Image(systemName: "arrow.clockwise")
                            .frame(width: Size.touch, height: Size.touch)
                            .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .foregroundStyle(Palette.accent)
                    .accessibilityLabel("Next code")
                    .accessibilityIdentifier("next-code")
                }

                Button { model.copy(entry) } label: {
                    Image(systemName: "doc.on.doc")
                        .frame(width: Size.touch, height: Size.touch)
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .foregroundStyle(Palette.accent)
                .accessibilityLabel("Copy code")
                .accessibilityIdentifier("quick-copy-\(AccountText.title(entry))")
            }
        }
    }

    private var avatar: some View {
        ServiceIcon(entry: entry)
            .frame(width: Size.touch, height: Size.touch, alignment: .leading)
    }

    @ViewBuilder
    private func content(code: CurrentCode?, now: Date) -> some View {
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: Space.s1) {
                avatar
                title
                if let subtitle = AccountText.subtitle(entry) {
                    subtitleText(subtitle)
                }
                placeLine
                Grid(alignment: .leading, verticalSpacing: Space.s1) {
                    GridRow { codeText(code: code, now: now) }
                    GridRow { secondLine(now: now).gridCellUnsizedAxes(.horizontal) }
                }
            }
            .padding(.vertical, Space.s3)
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            HStack(alignment: .center, spacing: Space.s3) {
                avatar
                Grid(alignment: .leading, horizontalSpacing: Space.s2, verticalSpacing: 2) {
                    GridRow(alignment: .firstTextBaseline) {
                        title
                            .lineLimit(1)
                            .frame(maxWidth: .infinity, alignment: .leading)
                        codeText(code: code, now: now)
                            .gridColumnAlignment(.trailing)
                    }
                    GridRow(alignment: .center) {
                        Group {
                            if let subtitle = AccountText.subtitle(entry) {
                                subtitleText(subtitle).lineLimit(1)
                            } else {
                                Color.clear.frame(height: 0)
                            }
                        }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        secondLine(now: now).gridCellUnsizedAxes(.horizontal)
                    }
                    if sameAccount || place != nil {
                        GridRow {
                            placeLine.lineLimit(1)
                            Color.clear.gridCellUnsizedAxes([.horizontal, .vertical])
                        }
                    }
                }
            }
            .padding(.vertical, Space.s3)
            .frame(minHeight: place == nil ? Size.row : Size.rowWithLocation)
        }
    }

    private var title: some View {
        Text(AccountText.title(entry)).textStyle(.headline).foregroundStyle(Palette.textPrimary)
    }

    private func subtitleText(_ subtitle: String) -> some View {
        Text(subtitle).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
    }

    @ViewBuilder
    private var placeLine: some View {
        if sameAccount {
            Label(place.map { "Different key · \($0)" } ?? "Same account, different key", systemImage: "exclamationmark.triangle")
                .textStyle(.caption)
                .foregroundStyle(Palette.warning)
        } else if let place {
            Label(place, systemImage: "person")
                .textStyle(.caption)
                .foregroundStyle(Palette.textSecondary)
        }
    }

    @ViewBuilder
    private func codeText(code: CurrentCode?, now: Date) -> some View {
        switch entry.kind {
        case .totp(let period):
            CodeDigits(code: code?.code, expiring: Countdown.seconds(at: now, period: period) <= CodeText.expiringSeconds, style: .codeList)
        case .hotp:
            if let code {
                Text(CodeText.grouped(code.code)).textStyle(.codeList).foregroundStyle(Palette.textPrimary).fixedSize()
            } else {
                HiddenCode().frame(height: 28)
            }
        }
    }

    @ViewBuilder
    private func secondLine(now: Date) -> some View {
        if case .totp(let period) = entry.kind {
            Countdown(period: period, now: now)
        }
    }

    private func spoken(code: CurrentCode?, now: Date) -> String {
        var parts = [AccountText.title(entry)]
        if let subtitle = AccountText.subtitle(entry) { parts.append(subtitle) }
        if sameAccount { parts.append("Same account, different key") }
        if let place { parts.append(place.replacingOccurrences(of: " › ", with: ", ")) }
        switch entry.kind {
        case .totp(let period):
            if let code { parts.append("Code \(CodeText.spoken(code.code))") }
            parts.append("\(Countdown.seconds(at: now, period: period)) seconds left")
        case .hotp:
            parts.append("Counter-based")
            parts.append(code.map { "Code \(CodeText.spoken($0.code))" } ?? "Code hidden")
        }
        return parts.joined(separator: ". ")
    }
}

struct CodeDigits: View {
    let code: String?
    let expiring: Bool
    let style: TypeStyle
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        Text(code.map(CodeText.grouped) ?? "")
            .textStyle(style)
            .foregroundStyle(expiring ? Palette.warning : Palette.textPrimary)
            .contentTransition(reduceMotion ? .opacity : .numericText())
            .animation(reduceMotion ? Motion.reduced : .timingCurve(0.2, 0, 0, 1, duration: Motion.base), value: code)
            .animation(.linear(duration: Motion.fast), value: expiring)
            .fixedSize()
    }
}
