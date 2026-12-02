import AstraCore
import AstraFFI
import SwiftUI

struct ServiceGlyph: Shape {
    let commands: [Double]

    func path(in rect: CGRect) -> Path {
        let scale = min(rect.width, rect.height) / 24
        func point(_ index: Int) -> CGPoint {
            CGPoint(x: rect.minX + commands[index] * scale, y: rect.minY + commands[index + 1] * scale)
        }
        var path = Path()
        var index = 0
        while index < commands.count {
            switch Int(commands[index]) {
            case 0:
                path.move(to: point(index + 1))
                index += 3
            case 1:
                path.addLine(to: point(index + 1))
                index += 3
            case 2:
                path.addQuadCurve(to: point(index + 3), control: point(index + 1))
                index += 5
            case 3:
                path.addCurve(to: point(index + 5), control1: point(index + 1), control2: point(index + 3))
                index += 7
            default:
                path.closeSubpath()
                index += 1
            }
        }
        return path
    }
}

package struct ServiceIcon: View {
    let entry: EntryView
    var size: CGFloat = Size.monogram
    @Environment(\.colorScheme) private var scheme

    package init(entry: EntryView, size: CGFloat = Size.monogram) {
        self.entry = entry
        self.size = size
    }

    package var body: some View {
        if let catalog = ServiceIcons.bundled,
           let slug = catalog.slug(issuer: entry.issuer, customName: entry.customName),
           let icon = catalog.icons[slug] {
            ServiceGlyph(commands: icon.path)
                .fill(tint(icon))
                .frame(width: glyph, height: glyph)
                .frame(width: size, height: size)
                .background(Palette.surface, in: Circle())
                .overlay(Circle().strokeBorder(Palette.borderSubtle, lineWidth: 1))
                .accessibilityHidden(true)
        } else {
            Monogram(title: AccountText.title(entry), size: size)
        }
    }

    private var glyph: CGFloat {
        size > Size.monogram ? Size.iconLg : Size.iconMd
    }

    private func tint(_ icon: ServiceIcons.Icon) -> Color {
        guard let hex = scheme == .dark ? icon.dark : icon.light, let value = UInt32(hex, radix: 16) else {
            return Palette.textPrimary
        }
        return Color(uiColor: UIColor(rgb: value))
    }
}
