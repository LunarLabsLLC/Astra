import Foundation

package struct ServiceIcons: Decodable {
    package struct Icon: Decodable {
        let title: String
        package let light: String?
        package let dark: String?
        package let path: [Double]
    }

    let simpleIcons: String
    package let icons: [String: Icon]
    let names: [String: String]
    let domains: [String: String]

    package static let bundled: ServiceIcons? = Bundle.main.url(forResource: "service-icons", withExtension: "json")
        .flatMap { try? Data(contentsOf: $0) }
        .flatMap { try? JSONDecoder().decode(ServiceIcons.self, from: $0) }

    package func slug(issuer: String?, customName: String?) -> String? {
        for name in [issuer, customName].compactMap({ $0 }) {
            if let slug = names[Self.normalise(name)] { return slug }
        }
        return issuer.flatMap(slug(domainIn:))
    }

    package func slug(domainIn issuer: String) -> String? {
        let separators = CharacterSet.whitespacesAndNewlines.union(CharacterSet(charactersIn: "()[]<>,;|"))
        for token in issuer.lowercased().components(separatedBy: separators) where !token.contains("@") {
            guard let host = Self.host(in: token) else { continue }
            var labels = host.split(separator: ".")
            while labels.count >= 2 {
                if let slug = domains[labels.joined(separator: ".")] { return slug }
                labels.removeFirst()
            }
        }
        return nil
    }

    static func host(in token: String) -> String? {
        var text = Substring(token)
        if let scheme = text.range(of: "://") { text = text[scheme.upperBound...] }
        if let end = text.firstIndex(where: { $0 == "/" || $0 == ":" || $0 == "?" || $0 == "#" }) { text = text[..<end] }
        let host = text.trimmingCharacters(in: CharacterSet(charactersIn: "."))
        let allowed = CharacterSet(charactersIn: "abcdefghijklmnopqrstuvwxyz0123456789.-")
        guard host.contains("."), host.unicodeScalars.allSatisfy(allowed.contains) else { return nil }
        return host
    }

    static func normalise(_ text: String) -> String {
        let folded = text.precomposedStringWithCompatibilityMapping
            .folding(options: [.diacriticInsensitive, .caseInsensitive, .widthInsensitive], locale: nil)
        return String(folded.unicodeScalars.filter { ("a"..."z").contains($0) || ("0"..."9").contains($0) })
    }
}
