import SwiftUI

struct Countdown: View {
    let period: UInt32
    var width: CGFloat = 52
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        TimelineView(reduceMotion ? AnyTimelineSchedule(.periodic(from: .now, by: 1)) : AnyTimelineSchedule(.animation)) { context in
            let left = Self.left(at: context.date, period: period, stepped: reduceMotion)
            let seconds = UInt32(left.rounded(.up))
            let tone = seconds <= CodeText.expiringSeconds ? Palette.warning : Palette.accent
            HStack(spacing: Space.s2) {
                ZStack(alignment: .leading) {
                    Capsule().fill(Palette.countdownTrack).frame(height: 2)
                    Capsule().fill(tone).frame(width: width * left / Double(period), height: 2)
                    Mark(size: 12, fill: tone, point: tone)
                        .offset(x: max(0, width * left / Double(period) - 6))
                }
                .frame(width: width, height: 16)
                Text("\(seconds) s")
                    .textStyle(.labelSmall)
                    .monospacedDigit()
                    .foregroundStyle(seconds <= CodeText.expiringSeconds ? Palette.warning : Palette.textSecondary)
                    .frame(minWidth: 28, alignment: .trailing)
            }
        }
        .accessibilityHidden(true)
    }

    static func left(at date: Date, period: UInt32, stepped: Bool) -> Double {
        let now = date.timeIntervalSince1970
        let value = Double(period) - now.truncatingRemainder(dividingBy: Double(period))
        return stepped ? value.rounded(.up) : value
    }
}

private struct AnyTimelineSchedule: TimelineSchedule {
    private let makeEntries: (Date, TimelineScheduleMode) -> AnyIterator<Date>

    init<S: TimelineSchedule>(_ schedule: S) {
        makeEntries = { start, mode in
            var iterator = schedule.entries(from: start, mode: mode).makeIterator()
            return AnyIterator { iterator.next() }
        }
    }

    func entries(from startDate: Date, mode: TimelineScheduleMode) -> AnyIterator<Date> {
        makeEntries(startDate, mode)
    }
}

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
    let entry: EntryView
    var place: String?
    var sameAccount = false
    var actions: [RowAction] = []
    let open: () -> Void
    @EnvironmentObject private var model: AppModel
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        TimelineView(.periodic(from: Date(timeIntervalSince1970: Date().timeIntervalSince1970.rounded(.down)), by: 1)) { context in
            let code = model.code(for: entry)
            content(code: code, now: context.date)
                .contentShape(Rectangle())
                .onTapGesture { model.copy(entry) }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(spoken(code: code, now: context.date))
                .accessibilityHint("Copies the code")
                .accessibilityAddTraits(.isButton)
                .accessibilityAction { model.copy(entry) }
                .accessibilityAction(named: "Open details", open)
                .accessibilityActions {
                    ForEach(actions.filter { $0.id == "Next code" } + actions.filter { $0.id != "Next code" }) { action in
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
        }
    }

    @ViewBuilder
    private func content(code: CurrentCode?, now: Date) -> some View {
        if typeSize.isAccessibilitySize {
            VStack(alignment: .leading, spacing: Space.s1) {
                Button(action: open) { Monogram(title: AccountText.title(entry)) }
                    .buttonStyle(.plain)
                    .frame(width: Size.touch, height: Size.touch)
                names
                codeBlock(code: code, now: now)
            }
            .padding(.vertical, Space.s3)
            .frame(maxWidth: .infinity, alignment: .leading)
        } else {
            HStack(alignment: .center, spacing: Space.s3) {
                Button(action: open) { Monogram(title: AccountText.title(entry)) }
                    .buttonStyle(.plain)
                    .frame(width: Size.touch, height: Size.touch)
                names
                Spacer(minLength: Space.s2)
                codeBlock(code: code, now: now)
            }
            .padding(.vertical, Space.s3)
            .frame(minHeight: place == nil ? Size.row : Size.rowWithLocation)
        }
    }

    private var names: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(AccountText.title(entry)).textStyle(.headline).foregroundStyle(Palette.textPrimary)
            if let subtitle = AccountText.subtitle(entry) {
                Text(subtitle).textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
            }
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
    }

    @ViewBuilder
    private func codeBlock(code: CurrentCode?, now: Date) -> some View {
        switch entry.kind {
        case .totp(let period):
            let seconds = UInt32(Countdown.left(at: now, period: period, stepped: true))
            VStack(alignment: .trailing, spacing: Space.s1) {
                Text(code.map { CodeText.grouped($0.code) } ?? "")
                    .textStyle(.codeList)
                    .foregroundStyle(seconds <= CodeText.expiringSeconds ? Palette.warning : Palette.textPrimary)
                    .fixedSize()
                Countdown(period: period)
            }
        case .hotp:
            VStack(alignment: .trailing, spacing: Space.s1) {
                if let code {
                    Text(CodeText.grouped(code.code)).textStyle(.codeList).foregroundStyle(Palette.textPrimary).fixedSize()
                } else {
                    HiddenCode().frame(height: 28)
                }
                Button("Next code") { model.nextCode(for: entry) }
                    .textStyle(.labelSmall)
                    .foregroundStyle(Palette.accent)
                    .frame(minHeight: Size.touch)
                    .contentShape(Rectangle())
                    .accessibilityIdentifier("next-code")
            }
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
            parts.append("\(UInt32(Countdown.left(at: now, period: period, stepped: true))) seconds left")
        case .hotp:
            parts.append("Counter-based")
            parts.append(code.map { "Code \(CodeText.spoken($0.code))" } ?? "Code hidden")
        }
        return parts.joined(separator: ". ")
    }
}
