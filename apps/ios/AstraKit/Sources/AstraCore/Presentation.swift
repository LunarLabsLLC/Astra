import AstraFFI
import Foundation

package enum AccountText {
    package static func title(_ entry: EntryView) -> String {
        entry.customName ?? entry.issuer ?? entry.label
    }

    package static func subtitle(_ entry: EntryView) -> String? {
        let title = title(entry)
        let fields = [entry.issuer, entry.label].compactMap { $0 }.filter { $0 != title }
        return fields.isEmpty ? nil : fields.joined(separator: " · ")
    }

    package static func place(vault: String, folder: String?) -> String {
        [vault, folder].compactMap { $0 }.joined(separator: " › ")
    }

    package static func service(_ entry: EntryView) -> String {
        entry.issuer ?? entry.label
    }

    static func named(_ entry: EntryView) -> String {
        [entry.issuer, entry.label].compactMap { $0 }.joined(separator: " · ")
    }

    package static func monogram(_ title: String) -> String {
        let initials = title.split(whereSeparator: { $0.isWhitespace }).prefix(2).compactMap(\.first)
        return initials.isEmpty ? "?" : String(String(initials).uppercased().prefix(2))
    }

    package static func codeSettings(_ entry: EntryView) -> String {
        switch entry.kind {
        case .totp(let period): "Time-based, \(entry.digits) digits, \(period) seconds"
        case .hotp: "Counter-based, \(entry.digits) digits"
        }
    }

    package static func newCode(_ kind: EntryKind) -> String {
        switch kind {
        case .totp(let period): "Every \(period) seconds"
        case .hotp: "When you ask for one"
        }
    }
}

package enum CodeText {
    package static func grouped(_ code: String) -> String {
        guard code.count > 4 else { return code }
        let split = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<split]) \(code[split...])"
    }

    package static func spoken(_ code: String) -> String {
        let grouped = grouped(code).split(separator: " ")
        return grouped.map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", ")
    }

    package static let expiringSeconds: UInt32 = 5
}

package enum RecoveryKeyText {
    package static func groups(_ grouped: String) -> [String] {
        grouped.split(separator: "-").map(String.init)
    }
}

package enum LockDelay {
    package static let choices = [0, 30, 60, 300, 900]
    static let standard = 60

    package static func label(_ seconds: Int) -> String {
        switch seconds {
        case 0: "Immediately"
        case 30: "30 seconds"
        case 60: "1 minute"
        default: "\(seconds / 60) minutes"
        }
    }

    static let shortestIdle = 30

    static func expired(lastActivity: Date, now: Date, delay: Int) -> Bool {
        now.timeIntervalSince(lastActivity) >= Double(max(delay, shortestIdle))
    }
}

package enum PasswordText {
    package static func strength(_ strength: PasswordStrength) -> String {
        switch strength {
        case .weak: "Weak"
        case .fair: "Fair"
        case .strong: "Strong"
        case .veryStrong: "Very strong"
        }
    }

    package static func bars(_ strength: PasswordStrength) -> Int {
        switch strength {
        case .weak: 1
        case .fair: 2
        case .strong: 3
        case .veryStrong: 4
        }
    }

    package static let tooWeak = "Use at least 8 characters with 5 different characters."
    package static let mismatch = "These don't match. Type the same password in both fields."
}

package enum Messages {
    static let copied = "Copied. Astra clears it after 30 seconds and keeps it off your other devices."
    package static let clipboardSeconds = 30
    package static let wrongPassword = "That isn't your master password. The vault is still locked."
    static let wrongRecoveryKey = "That Recovery Key doesn't open this vault. The vault is still locked."
    static let mistypedRecoveryKey = "That Recovery Key is mistyped. Check each group against your copy. The vault is still locked."
    static let unlockFailed = "Astra couldn't unlock the vault. It is still locked."
    package static let invalidKey = "This isn't a valid setup key. Keys use the letters A to Z and the digits 2 to 7, so look for a 0, 1, 8 or 9. Nothing has been added."
    package static let noAccount = "Add the account, such as your email address or username on the site."
    package static let notSetupLink = "That isn't a setup link. Setup links start with otpauth://."
    package static let notSetupCode = "That QR code isn't a sign-in setup code. Nothing was added."
    package static let badName = "Astra can't keep this name. It is too long, or pasted text brought characters that don't show. Type the name again."
    package static let noFolderName = "Give the folder a name."
    package static let folderFailed = "Astra couldn't save the folder. Nothing was changed."
    package static let keyUpdateHeld = "Astra is still updating your encryption keys, so nothing was changed. Tap Resume above your codes to finish, then try again."

    package static func failure(_ error: Error, otherwise: String) -> String {
        if case AstraError.RotationRequired = error { return keyUpdateHeld }
        if case AstraError.Busy = error { return syncBusy }
        return otherwise
    }

    package static let syncBusy = "Astra is syncing. Wait a moment, then try again."
    package static let vaultsWhileSynced = "With sync on, vaults can't be added or deleted on this iPhone. Nothing was changed."

    package static let badAccountText = "Astra can't keep that service or account. It is too long, or pasted text brought characters that don't show. Type it again."
    package static let noRecoveryKeyWayBack = "Without your Recovery Key, Astra can't open this vault. Scala Studios can't either."
    package static let noSecretWayBack = "Without your master password or your Recovery Key, Astra can't open this vault. Scala Studios can't either."
    static let passwordChanged = "Master password changed. The old one no longer opens Astra. Your Recovery Key stays the same."
    package static let recoveryKeyNotShown = "Astra can't keep it out of screenshots on this iPhone, so it isn't shown. Use Copy or Save as a file."
    package static let passwordNotChanged = "Your master password wasn't changed. To set a new one, lock Astra and use your Recovery Key again."

    package static func added(_ service: String, to place: String) -> String {
        "\(service) added to \(place)."
    }

    package static func duplicate(_ name: String, place: String) -> String {
        "\(name) is already in \(place). Nothing was added."
    }

    package static func duplicateInTrash(_ name: String) -> String {
        "\(name) is already in Astra, in Trash. Nothing was added."
    }

    static func moved(_ title: String, vault: String, folder: String?) -> String {
        folder.map { "\(title) moved to \(vault) › \($0)." } ?? "\(title) moved to \(vault) with no folder."
    }

    static func moveFailed(_ title: String) -> String {
        "Astra couldn't move \(title). Nothing was moved."
    }

    static func position(_ index: Int, of count: Int, in place: String) -> String {
        "Position \(index) of \(count) in \(place)."
    }

    package static func folderAdded(_ folder: String, place: String) -> String {
        "\(folder) added to \(place)."
    }

    package static func folderRenamed(_ old: String, to new: String) -> String {
        "\(old) renamed to \(new)."
    }

    package static func folderDeleted(_ folder: String, accounts: Int, vault: String) -> String {
        guard accounts > 0 else { return "\(folder) deleted." }
        let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
        return "\(folder) deleted. \(count) in \(vault) with no folder."
    }

    package static let recoveryKeyStep = "It opens this vault if this iPhone loses its key. Astra keeps a copy in this vault and shows it each time you unlock, until you confirm you've saved it or skip. Then Astra deletes its copy and can't show the key again."
    package static let newPasswordWindow = "Set it before Astra locks, and within 5 minutes. If you cancel, your old master password stays, and changing it takes your Recovery Key again."

    package static func vaultDeleted(_ vault: String, accounts: Int, toTrash: Bool) -> String {
        guard accounts > 0 else { return "\(vault) deleted." }
        if toTrash {
            let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
            return "\(vault) deleted. \(count) in Trash and restore to Personal."
        }
        let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
        return "\(vault) deleted. \(count) in Personal."
    }

    package static func vaultDeleteFailed(_ vault: String) -> String {
        "Astra couldn't delete \(vault). Nothing was deleted."
    }

    package static func vaultCreated(_ vault: String) -> String {
        "\(vault) created."
    }

    package static func searchCount(_ found: Int, of total: Int, in place: String?) -> String {
        "\(found) of \(accounts(total)) · \(place ?? "all vaults")"
    }

    package static func recoveryFile(_ grouped: String, date: String, hasPassword: Bool, synced: Bool = false) -> String {
        let groups = RecoveryKeyText.groups(grouped)
        let lines = stride(from: 0, to: groups.count, by: 4).map { groups[$0..<min($0 + 4, groups.count)].joined(separator: " ") }
        var text = ["Astra Recovery Key", ""] + lines + ["", "Made on \(date).", synced ? "It recovers your Astra vault and replaces your previous Recovery Key." : "It opens your Astra vault on this iPhone if the iPhone loses its key."]
        if hasPassword { text.append("It also opens the vault if you forget your master password.") }
        text += ["Capitals, spaces and hyphens don't matter when you type it.", "Keep it private.", ""]
        return text.joined(separator: "\n")
    }

    static func deletedForever(_ title: String) -> String {
        "\(title) deleted forever."
    }

    package static func accounts(_ count: Int) -> String {
        count == 1 ? "1 account" : "\(count) accounts"
    }

    static func notSetUpAgainWhileSynced(check: String, hasPassword: Bool) -> (String, String) {
        ("\(check.prefix(1).uppercased())\(check.dropFirst()) can't be set up again", hasPassword
            ? "This iPhone's device key is gone, and Astra can't set up a new one while sync is on. Astra will ask for your master password."
            : "This iPhone's device key is gone, and Astra can't set up a new one while sync is on. Astra will ask for your Recovery Key.")
    }

    static func notSetUpAgain(check: String, hasPassword: Bool) -> (String, String) {
        ("\(check.prefix(1).uppercased())\(check.dropFirst()) couldn't be set up again", hasPassword
            ? "Astra will ask for your master password next time."
            : "Astra will ask for your Recovery Key next time.")
    }
}
