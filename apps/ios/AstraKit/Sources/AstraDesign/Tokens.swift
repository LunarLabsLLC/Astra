import SwiftUI
import UIKit

extension Color {
    init(light: UInt32, dark: UInt32, lightAlpha: Double = 1, darkAlpha: Double = 1) {
        self.init(uiColor: UIColor { traits in
            traits.userInterfaceStyle == .dark
                ? UIColor(rgb: dark, alpha: darkAlpha)
                : UIColor(rgb: light, alpha: lightAlpha)
        })
    }
}

extension UIColor {
    package convenience init(rgb: UInt32, alpha: Double = 1) {
        self.init(
            red: CGFloat((rgb >> 16) & 0xFF) / 255,
            green: CGFloat((rgb >> 8) & 0xFF) / 255,
            blue: CGFloat(rgb & 0xFF) / 255,
            alpha: alpha
        )
    }
}

public enum Palette {
    package static let canvas = Color(light: 0xF3F5FA, dark: 0x0A1128)
    package static let surface = Color(light: 0xFFFFFF, dark: 0x101936)
    package static let raised = Color(light: 0xFFFFFF, dark: 0x172244)
    package static let sunken = Color(light: 0xE8ECF5, dark: 0x070C1E)
    package static let selected = Color(light: 0x08695F, dark: 0x7CE0CE, lightAlpha: 0x1F / 255, darkAlpha: 0x29 / 255)

    package static let textPrimary = Color(light: 0x0A1128, dark: 0xEEF1F8)
    package static let textSecondary = Color(light: 0x3F4868, dark: 0xB7C0DC)
    package static let textTertiary = Color(light: 0x556080, dark: 0x9AA6CB)
    package static let textDisabled = Color(light: 0xA0A9C4, dark: 0x56628C)
    static let textOnAccent = Color(light: 0xFFFFFF, dark: 0x0A1128)

    package static let borderSubtle = Color(light: 0xDDE2EE, dark: 0x1E2A50)
    package static let borderStrong = Color(light: 0xC3CADD, dark: 0x33416F)
    package static let borderControl = Color(light: 0x747E9E, dark: 0x6C7AAB)

    public static let accent = Color(light: 0x08695F, dark: 0x7CE0CE)
    static let accentPressed = Color(light: 0x054840, dark: 0x63CDB9)
    static let accentSubtle = Color(light: 0x08695F, dark: 0x7CE0CE, lightAlpha: 0x14 / 255, darkAlpha: 0x1F / 255)

    package static let success = Color(light: 0x256F2B, dark: 0x8BDB8F)
    package static let warning = Color(light: 0x8A5300, dark: 0xF0BC6E)
    static let warningSubtle = Color(light: 0x8A5300, dark: 0xF0BC6E, lightAlpha: 0x14 / 255, darkAlpha: 0x1F / 255)
    package static let danger = Color(light: 0xB5223A, dark: 0xFF8F8F)
    static let dangerSubtle = Color(light: 0xB5223A, dark: 0xFF8F8F, lightAlpha: 0x14 / 255, darkAlpha: 0x1F / 255)

    static let countdownTrack = Color(light: 0xC3CADD, dark: 0x33416F)

    package static let night = Color(light: 0x0A1128, dark: 0x0A1128)
    package static let starlight = Color(light: 0xEEF1F8, dark: 0xEEF1F8)
    static let markBody = Color(light: 0x0A1128, dark: 0xEEF1F8)
    static let markPoint = Color(light: 0x08695F, dark: 0x7CE0CE)
}

package enum Space {
    package static let s1: CGFloat = 4
    package static let s2: CGFloat = 8
    package static let s3: CGFloat = 12
    package static let s4: CGFloat = 16
    static let s5: CGFloat = 20
    package static let s6: CGFloat = 24
    package static let s8: CGFloat = 32
    static let s10: CGFloat = 40
    package static let s12: CGFloat = 48
    package static let s16: CGFloat = 64
}

package enum Radius {
    static let xs: CGFloat = 4
    package static let md: CGFloat = 12
    package static let lg: CGFloat = 16
    static let xl: CGFloat = 24
}

package enum Size {
    package static let touch: CGFloat = 44
    package static let control: CGFloat = 48
    package static let row: CGFloat = 72
    package static let rowWithLocation: CGFloat = 84
    package static let folderHeader: CGFloat = 44
    package static let vaultHeader: CGFloat = 40
    package static let setting: CGFloat = 56
    static let iconSm: CGFloat = 16
    static let iconMd: CGFloat = 20
    package static let iconLg: CGFloat = 24
    static let monogram: CGFloat = 40
    package static let monogramDetail: CGFloat = 48
    static let track: CGFloat = 4
}

package enum Motion {
    package static let fast = 0.12
    package static let base = 0.2
    package static let slow = 0.32
    package static let standard = Animation.timingCurve(0.2, 0, 0, 1, duration: base)
    package static let reduced = Animation.linear(duration: fast)
}
