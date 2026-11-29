import Foundation

public enum Hex {
    public static func decode(_ text: String) -> Data {
        var data = Data(capacity: text.count / 2)
        var index = text.startIndex
        while index < text.endIndex {
            let next = text.index(index, offsetBy: 2)
            data.append(UInt8(text[index..<next], radix: 16)!)
            index = next
        }
        return data
    }

    public static func encode<Bytes: Sequence>(_ bytes: Bytes) -> String where Bytes.Element == UInt8 {
        bytes.map { String(format: "%02x", $0) }.joined()
    }
}

public func describe(_ error: Error) -> String {
    let ns = error as NSError
    return "\(ns.domain) \(ns.code) \(ns.localizedDescription)"
}
