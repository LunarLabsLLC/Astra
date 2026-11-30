import Combine
import SwiftUI
import UIKit
import UIKit.UIGestureRecognizerSubclass

@main
struct AstraApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .preferredColorScheme(model.appearance.scheme)
                .tint(Palette.accent)
        }
    }
}

struct RootView: View {
    @EnvironmentObject private var model: AppModel
    @Environment(\.scenePhase) private var scenePhase
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    private let clock = Timer.publish(every: 1, on: .main, in: .common).autoconnect()

    var body: some View {
        ZStack {
            switch model.phase {
            case .welcome: WelcomeView()
            case .creating: CreateVaultView()
            case .locked: UnlockView()
            case .keyMissing: KeyMissingView()
            case .open: MainTabs()
            }
            if scenePhase != .active {
                PrivacyCover()
            }
        }
        .overlay(alignment: .bottom) {
            if let toast = model.toast {
                ToastView(text: toast.text)
                    .padding(.bottom, 72)
                    .transition(reduceMotion ? .opacity : .move(edge: .bottom).combined(with: .opacity))
                    .task(id: toast.id) {
                        try? await Task.sleep(for: .seconds(4))
                        if model.toast?.id == toast.id { model.toast = nil }
                    }
            }
        }
        .animation(reduceMotion ? Motion.reduced : Motion.standard, value: model.toast)
        .background(ActivityTracker { model.touched() })
        .onChange(of: scenePhase) { _, phase in model.sceneChanged(to: phase) }
        .onReceive(clock) { model.tick(now: $0) }
        .sheet(isPresented: $model.setNewPasswordAfterRecovery) { NewPasswordSheet() }
    }
}

struct MainTabs: View {
    var body: some View {
        TabView {
            CodesView()
                .tabItem { Label { Text("Codes") } icon: { Image("Mark") } }
            SettingsView()
                .tabItem { Label("Settings", systemImage: "slider.horizontal.3") }
        }
    }
}

struct PrivacyCover: View {
    var body: some View {
        ZStack {
            Palette.night.ignoresSafeArea()
            Mark(size: 64, fill: Palette.starlight, point: Color(uiColor: UIColor(rgb: 0x7CE0CE)))
        }
        .accessibilityHidden(true)
    }
}

struct ActivityTracker: UIViewRepresentable {
    let touched: () -> Void

    func makeUIView(context: Context) -> TrackerView {
        TrackerView(touched: touched)
    }

    func updateUIView(_ uiView: TrackerView, context: Context) {}

    final class TrackerView: UIView, UIGestureRecognizerDelegate {
        private let touched: () -> Void
        private var recogniser: UIGestureRecognizer?

        init(touched: @escaping () -> Void) {
            self.touched = touched
            super.init(frame: .zero)
            isUserInteractionEnabled = false
        }

        required init?(coder: NSCoder) {
            nil
        }

        override func didMoveToWindow() {
            super.didMoveToWindow()
            guard let window, recogniser == nil else { return }
            let recogniser = TouchRecogniser { [weak self] in self?.touched() }
            recogniser.cancelsTouchesInView = false
            recogniser.delaysTouchesBegan = false
            recogniser.delegate = self
            window.addGestureRecognizer(recogniser)
            self.recogniser = recogniser
        }

        func gestureRecognizer(_ gestureRecognizer: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool {
            true
        }
    }

    final class TouchRecogniser: UIGestureRecognizer {
        private let touched: () -> Void

        init(touched: @escaping () -> Void) {
            self.touched = touched
            super.init(target: nil, action: nil)
        }

        override func touchesBegan(_ touches: Set<UITouch>, with event: UIEvent) {
            touched()
            state = .failed
        }
    }
}
