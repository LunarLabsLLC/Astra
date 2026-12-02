import AstraCodes
import AstraCore
import AstraDesign
import AstraRoot
import SwiftUI

@main
struct AstraApp: App {
    @StateObject private var model = AppModel()
    @StateObject private var clock = CodeClock()

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .environmentObject(clock)
                .preferredColorScheme(model.appearance.scheme)
                .tint(Palette.accent)
        }
    }
}
