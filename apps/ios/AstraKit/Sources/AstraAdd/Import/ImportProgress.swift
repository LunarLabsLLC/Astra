import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI
import os

struct ImportProgressModel: Equatable {
    static var minimumOnScreen: TimeInterval {
        #if DEBUG
        if DemoImport.enabled { return 4 }
        #endif
        return 1
    }
    static let announcementGap: TimeInterval = 3

    let total: Int
    let started: Date
    private(set) var done = 0
    private var quarter = 0
    private var lastAnnouncement: Date?

    init(total: Int, started: Date) {
        self.total = total
        self.started = started
    }

    var fraction: Double {
        total > 0 ? Double(done) / Double(total) : 0
    }

    var count: String {
        ImportText.progressCount(done: done, total: total)
    }

    func remainingMinimum(at now: Date) -> TimeInterval {
        max(0, Self.minimumOnScreen - now.timeIntervalSince(started))
    }

    mutating func advance(to value: Int, at now: Date) -> String? {
        done = min(max(value, done), total)
        guard total > 0 else { return nil }
        let reached = min(done * 4 / total, 3)
        guard reached > quarter else { return nil }
        quarter = reached
        guard now.timeIntervalSince(started) >= Self.announcementGap,
              lastAnnouncement.map({ now.timeIntervalSince($0) >= Self.announcementGap }) ?? true else { return nil }
        lastAnnouncement = now
        return ImportText.progressAnnouncement(done: done, total: total)
    }

    mutating func finish() {
        done = total
    }
}

final class ImportProgressRelay: ImportProgress, @unchecked Sendable {
    private let latest = OSAllocatedUnfairLock<(value: Int, scheduled: Bool)>(initialState: (0, false))
    private let deliver: @MainActor (Int) -> Void

    init(deliver: @escaping @MainActor (Int) -> Void) {
        self.deliver = deliver
    }

    func advanced(done: UInt32, total: UInt32) {
        let schedule = latest.withLock { state -> Bool in
            state.value = Int(done)
            defer { state.scheduled = true }
            return !state.scheduled
        }
        guard schedule else { return }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.1) { [self] in
            let value = latest.withLock { state -> Int in
                state.scheduled = false
                return state.value
            }
            MainActor.assumeIsolated { deliver(value) }
        }
    }
}

struct ImportProgressView: View {
    let progress: ImportProgressModel
    let animating: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.dynamicTypeSize) private var typeSize
    @AccessibilityFocusState private var titleFocused: Bool

    var body: some View {
        GeometryReader { geometry in
            ScrollView {
                VStack(spacing: 0) {
                    Constellation(animating: animating)
                    Text(ImportText.importingTitle(progress.total))
                        .textStyle(.title2)
                        .foregroundStyle(Palette.textPrimary)
                        .multilineTextAlignment(.center)
                        .accessibilityAddTraits(.isHeader)
                        .accessibilityFocused($titleFocused)
                        .padding(.top, Space.s8)
                    ProgressView(value: progress.fraction)
                        .progressViewStyle(TrackBarProgressStyle())
                        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: progress.done)
                        .accessibilityLabel(ImportText.progressLabel)
                        .accessibilityValue(progress.count)
                        .padding(.top, Space.s4)
                    Text(progress.count)
                        .textStyle(.caption)
                        .monospacedDigit()
                        .foregroundStyle(Palette.textSecondary)
                        .accessibilityHidden(true)
                        .padding(.top, Space.s2)
                    Group {
                        Text(ImportText.keepOpen)
                            .padding(.top, Space.s6)
                        Text(ImportText.closesFirst)
                            .padding(.top, Space.s2)
                    }
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
                    .multilineTextAlignment(.center)
                    .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: 320)
                .padding(.horizontal, Space.s4)
                .padding(.top, typeSize.isAccessibilitySize ? Space.s12 : 0)
                .frame(
                    maxWidth: .infinity,
                    minHeight: geometry.size.height,
                    alignment: typeSize.isAccessibilitySize ? .top : .center
                )
            }
            .scrollBounceBehavior(.basedOnSize)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .accessibilityIdentifier("import-progress")
        .onAppear { titleFocused = true }
    }
}
