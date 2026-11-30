import Foundation

enum AccountText {
    static func title(_ entry: EntryView) -> String {
        entry.customName ?? entry.issuer ?? entry.label
    }

    static func subtitle(_ entry: EntryView) -> String? {
        if entry.customName != nil {
            return [entry.issuer, entry.label].compactMap { $0 }.joined(separator: " · ")
        }
        return entry.issuer == nil ? nil : entry.label
    }

    static func place(vault: String, folder: String?) -> String {
        [vault, folder].compactMap { $0 }.joined(separator: " › ")
    }

    static func service(_ entry: EntryView) -> String {
        entry.issuer ?? entry.label
    }

    static func named(_ entry: EntryView) -> String {
        [entry.issuer, entry.label].compactMap { $0 }.joined(separator: " · ")
    }

    static func monogram(_ title: String) -> String {
        title.first.map { String($0).uppercased() } ?? "?"
    }

    static func codeSettings(_ entry: EntryView) -> String {
        switch entry.kind {
        case .totp(let period): "Time-based, \(entry.digits) digits, \(period) seconds"
        case .hotp: "Counter-based, \(entry.digits) digits"
        }
    }

    static func newCode(_ kind: EntryKind) -> String {
        switch kind {
        case .totp(let period): "Every \(period) seconds"
        case .hotp: "When you ask for one"
        }
    }
}

enum CodeText {
    static func grouped(_ code: String) -> String {
        guard code.count > 4 else { return code }
        let split = code.index(code.startIndex, offsetBy: code.count / 2)
        return "\(code[..<split]) \(code[split...])"
    }

    static func spoken(_ code: String) -> String {
        let grouped = grouped(code).split(separator: " ")
        return grouped.map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", ")
    }

    static let expiringSeconds: UInt32 = 5
}

enum RecoveryKeyText {
    static func groups(_ grouped: String) -> [String] {
        grouped.split(separator: "-").map(String.init)
    }
}

enum LockDelay {
    static let choices = [0, 30, 60, 300, 900]
    static let standard = 60

    static func label(_ seconds: Int) -> String {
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

enum PasswordText {
    static func strength(_ strength: PasswordStrength) -> String {
        switch strength {
        case .weak: "Weak"
        case .fair: "Fair"
        case .strong: "Strong"
        case .veryStrong: "Very strong"
        }
    }

    static func bars(_ strength: PasswordStrength) -> Int {
        switch strength {
        case .weak: 1
        case .fair: 2
        case .strong: 3
        case .veryStrong: 4
        }
    }

    static let tooWeak = "Too weak to protect your vault. Make it longer, or use a few unrelated words."
    static let mismatch = "These don't match. Type the same password in both fields."
}

enum Messages {
    static let copied = "Copied. Astra clears it after 30 seconds and keeps it off your other devices."
    static let clipboardSeconds = 30
    static let wrongPassword = "That isn't your master password. The vault is still locked."
    static let wrongRecoveryKey = "That Recovery Key doesn't open this vault. The vault is still locked."
    static let mistypedRecoveryKey = "That Recovery Key is mistyped. Check each group against your copy. The vault is still locked."
    static let unlockFailed = "Astra couldn't unlock the vault. It is still locked."
    static let invalidKey = "This isn't a valid setup key. Keys use the letters A to Z and the digits 2 to 7, so look for a 0, 1, 8 or 9. Nothing has been added."
    static let noAccount = "Add the account, such as your email address or username on the site."
    static let notSetupLink = "That isn't a setup link. Setup links start with otpauth://."
    static let notSetupCode = "That QR code isn't a sign-in setup code. Nothing was added."
    static let badName = "Astra can't keep this name. It is too long, or pasted text brought characters that don't show. Type the name again."
    static let noFolderName = "Give the folder a name."
    static let folderFailed = "Astra couldn't save the folder. Nothing was changed."
    static let badAccountText = "Astra can't keep that service or account. It is too long, or pasted text brought characters that don't show. Type it again."
    static let noRecoveryKeyWayBack = "Without your Recovery Key, Astra can't open this vault. Scala Studios can't either."
    static let noSecretWayBack = "Without your master password or your Recovery Key, Astra can't open this vault. Scala Studios can't either."
    static let passwordChanged = "Master password changed. The old one no longer opens Astra. Your Recovery Key stays the same."
    static let recoveryKeyNotShown = "Astra can't keep it out of screenshots on this iPhone, so it isn't shown. Use Copy or Save as a file."
    static let passwordNotChanged = "Your master password wasn't changed. To set a new one, lock Astra and use your Recovery Key again."

    static func added(_ service: String, to place: String) -> String {
        "\(service) added to \(place)."
    }

    static func duplicate(_ name: String, place: String) -> String {
        "\(name) is already in \(place). Nothing was added."
    }

    static func duplicateInTrash(_ name: String) -> String {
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

    static func folderAdded(_ folder: String, place: String) -> String {
        "\(folder) added to \(place)."
    }

    static func folderRenamed(_ old: String, to new: String) -> String {
        "\(old) renamed to \(new)."
    }

    static func folderDeleted(_ folder: String, accounts: Int, vault: String) -> String {
        guard accounts > 0 else { return "\(folder) deleted." }
        let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
        return "\(folder) deleted. \(count) in \(vault) with no folder."
    }

    static let recoveryKeyStep = "It opens this vault if this iPhone loses its key. Astra keeps a copy in this vault and shows it each time you unlock, until you confirm you've saved it or skip. Then Astra deletes its copy and can't show the key again."
    static let newPasswordWindow = "Set it before Astra locks, and within 5 minutes. If you cancel, your old master password stays, and changing it takes your Recovery Key again."

    static func vaultDeleted(_ vault: String, accounts: Int, toTrash: Bool) -> String {
        guard accounts > 0 else { return "\(vault) deleted." }
        if toTrash {
            let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
            return "\(vault) deleted. \(count) in Trash and restore to Personal."
        }
        let count = accounts == 1 ? "Its account is" : "Its \(accounts) accounts are"
        return "\(vault) deleted. \(count) in Personal."
    }

    static func vaultDeleteFailed(_ vault: String) -> String {
        "Astra couldn't delete \(vault). Nothing was deleted."
    }

    static func vaultCreated(_ vault: String) -> String {
        "\(vault) created."
    }

    static func searchCount(_ found: Int, of total: Int, in place: String?) -> String {
        "\(found) of \(accounts(total)) · \(place ?? "all vaults")"
    }

    static func recoveryFile(_ grouped: String, date: String, hasPassword: Bool) -> String {
        let groups = RecoveryKeyText.groups(grouped)
        let lines = stride(from: 0, to: groups.count, by: 4).map { groups[$0..<min($0 + 4, groups.count)].joined(separator: " ") }
        var text = ["Astra Recovery Key", ""] + lines + ["", "Made on \(date).", "It opens your Astra vault on this iPhone if the iPhone loses its key."]
        if hasPassword { text.append("It also opens the vault if you forget your master password.") }
        text += ["Capitals, spaces and hyphens don't matter when you type it.", "Keep it private.", ""]
        return text.joined(separator: "\n")
    }

    static func deletedForever(_ title: String) -> String {
        "\(title) deleted forever."
    }

    static func accounts(_ count: Int) -> String {
        count == 1 ? "1 account" : "\(count) accounts"
    }

    static func notSetUpAgain(check: String, hasPassword: Bool) -> (String, String) {
        ("\(check.prefix(1).uppercased())\(check.dropFirst()) couldn't be set up again", hasPassword
            ? "Astra will ask for your master password next time."
            : "Astra will ask for your Recovery Key next time.")
    }
}
