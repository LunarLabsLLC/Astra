import CoreText
import SwiftUI
import UIKit

package enum TypeStyle {
    case brand, display, title1, title2, monogram, monogramSmall, numeral
    case headline, body, bodySmall, label, control, labelSmall, caption, captionRegular
    case codeHero, codeList, codeCompact, codeKey

    private enum Family { case heading, body, mono }

    private var spec: (family: Family, weight: CGFloat, size: CGFloat, line: CGFloat, tracking: CGFloat) {
        switch self {
        case .brand: (.heading, 800, 56, 60, -0.04)
        case .display: (.heading, 700, 32, 36, -0.03)
        case .title1: (.heading, 700, 28, 32, -0.03)
        case .title2: (.heading, 700, 22, 28, -0.02)
        case .monogram: (.heading, 600, 16, 24, 0)
        case .monogramSmall: (.heading, 600, 14, 20, 0)
        case .numeral: (.heading, 600, 28, 32, 0)
        case .headline: (.body, 600, 16, 24, 0)
        case .body: (.body, 400, 16, 24, 0)
        case .bodySmall: (.body, 400, 14, 20, 0)
        case .label: (.body, 600, 14, 20, 0)
        case .control: (.body, 500, 14, 20, 0)
        case .labelSmall: (.body, 600, 12, 16, 0.01)
        case .caption: (.body, 500, 12, 16, 0.01)
        case .captionRegular: (.body, 400, 12, 16, 0.01)
        case .codeHero: (.mono, 500, 40, 48, 0.02)
        case .codeList: (.mono, 500, 22, 28, 0.02)
        case .codeCompact: (.mono, 500, 18, 24, 0.02)
        case .codeKey: (.mono, 400, 14, 20, 0)
        }
    }

    private var textStyle: UIFont.TextStyle {
        switch self {
        case .brand, .display, .numeral, .codeHero: .largeTitle
        case .title1: .title1
        case .title2: .title2
        case .headline, .monogram: .headline
        case .body, .codeList, .codeCompact: .body
        case .bodySmall, .label, .control, .monogramSmall, .codeKey: .subheadline
        case .labelSmall, .caption, .captionRegular: .caption1
        }
    }

    private static let weightAxis = 0x7767_6874

    private static let variableFonts: [String: CTFontDescriptor] = {
        var fonts: [String: CTFontDescriptor] = [:]
        for name in ["Outfit", "DMSans"] {
            guard let url = Bundle.main.url(forResource: name, withExtension: "ttf"),
                  let descriptors = CTFontManagerCreateFontDescriptorsFromURL(url as CFURL) as? [CTFontDescriptor],
                  let first = descriptors.first else { continue }
            fonts[name] = first
        }
        return fonts
    }()

    func font(for category: UIContentSizeCategory) -> UIFont {
        let spec = spec
        let base: UIFont?
        switch spec.family {
        case .mono:
            base = UIFont(name: spec.weight >= 500 ? "DMMono-Medium" : "DMMono-Regular", size: spec.size)
        case .heading, .body:
            let file = spec.family == .heading ? "Outfit" : "DMSans"
            if let source = Self.variableFonts[file] {
                let descriptor = CTFontDescriptorCreateCopyWithVariation(source, NSNumber(value: Self.weightAxis), spec.weight)
                base = CTFontCreateWithFontDescriptor(descriptor, spec.size, nil) as UIFont
            } else {
                base = nil
            }
        }
        let font = base ?? .systemFont(ofSize: spec.size, weight: spec.weight >= 600 ? .semibold : spec.weight >= 500 ? .medium : .regular)
        return UIFontMetrics(forTextStyle: textStyle).scaledFont(
            for: font,
            compatibleWith: UITraitCollection(preferredContentSizeCategory: category)
        )
    }

    func lineSpacing(for font: UIFont) -> CGFloat {
        max(0, spec.line * font.pointSize / spec.size - font.lineHeight)
    }

    func tracking(for font: UIFont) -> CGFloat {
        spec.tracking * font.pointSize
    }
}

private struct Typography: ViewModifier {
    let style: TypeStyle
    @Environment(\.dynamicTypeSize) private var dynamicTypeSize

    func body(content: Content) -> some View {
        let font = style.font(for: UIContentSizeCategory(dynamicTypeSize))
        content
            .font(Font(font))
            .lineSpacing(style.lineSpacing(for: font))
            .tracking(style.tracking(for: font))
    }
}

extension View {
    package func textStyle(_ style: TypeStyle) -> some View {
        modifier(Typography(style: style))
    }
}
