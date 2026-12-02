import AstraCore
import AstraFFI
import Foundation

struct ImportStepSection: Equatable, Identifiable {
    let id: String
    let heading: String?
    let steps: [String]
}

enum ImportApp: String, CaseIterable, Identifiable, Hashable {
    case protonAuthenticator
    case bitwarden
    case protonPass
    case authy

    var id: String { rawValue }

    var name: String {
        switch self {
        case .protonAuthenticator: "Proton Authenticator"
        case .bitwarden: "Bitwarden"
        case .protonPass: "Proton Pass"
        case .authy: "Authy"
        }
    }

    var navigationTitle: String {
        "From \(name)"
    }

    var listDetail: String {
        switch self {
        case .protonAuthenticator, .bitwarden, .protonPass:
            "Export file"
        case .authy:
            "Authy has no export. Re-add each account"
        }
    }

    var supportsFileImport: Bool {
        self != .authy
    }

    var showsPasswordWarning: Bool {
        self == .bitwarden || self == .protonPass
    }

    var stepSections: [ImportStepSection] {
        switch self {
        case .protonAuthenticator:
            [
                ImportStepSection(
                    id: "proton-auth",
                    heading: "In Proton Authenticator",
                    steps: [
                        "Open Proton Authenticator.",
                        "Go to Settings, then Export.",
                        "Save the file.",
                    ]
                ),
            ]
        case .bitwarden:
            [
                ImportStepSection(
                    id: "bw-auth",
                    heading: "In Bitwarden Authenticator",
                    steps: [
                        "Open Bitwarden Authenticator.",
                        "Go to Settings, then Export.",
                        "Choose .json or .csv and tap Export items.",
                    ]
                ),
                ImportStepSection(
                    id: "bw-pm",
                    heading: "In the Bitwarden password manager",
                    steps: [
                        "Open Bitwarden and go to Settings, then Vault, then Export vault.",
                        "Choose .json, .csv, or .json (Password protected).",
                        "Confirm with your Bitwarden password and tap Export.",
                    ]
                ),
            ]
        case .protonPass:
            [
                ImportStepSection(
                    id: "proton-pass",
                    heading: "In Proton Pass",
                    steps: [
                        "Open Proton Pass on the web, in a browser extension, or on Windows, and go to Settings, then Export.",
                        "Choose ZIP, JSON, or CSV, and leave PGP encryption off.",
                        "Export and save the file to this iPhone.",
                    ]
                ),
            ]
        case .authy:
            [
                ImportStepSection(
                    id: "authy",
                    heading: nil,
                    steps: [
                        "Sign in to the site and open its two-step settings.",
                        "Set up an authenticator app again. The site shows a new QR code.",
                        "Scan it in Astra.",
                        "Enter Astra's code on the site to finish.",
                        "Once the site accepts it, remove that account from Authy.",
                    ]
                ),
            ]
        }
    }
}

enum ImportLimits {
    static let maxFileBytes = 32 * 1024 * 1024
}

struct ImportNotImportedRow: Equatable, Identifiable {
    let id: String
    let title: String
    let account: String?
    let reason: String

    var detailText: String {
        account.map { "\($0)\n\(reason)" } ?? reason
    }

    var accessibilityLabel: String {
        [title, account, reason].compactMap { $0 }.joined(separator: ", ")
    }
}

enum ImportText {
    static let sourceLead = "Choose the app your accounts are in. Astra shows what it found before anything is added."
    static let thenBody = "Save the file to this iPhone, come back to Astra and choose it below."
    static let passwordWarningTitle = "This export holds your passwords too"
    static let passwordWarningBody = "Save it on this iPhone, not in a shared folder. Astra tells you when to delete it."
    static let lockedTitle = "This file is locked"
    static let wrongPassword = "That password doesn't open this file. Nothing was imported."
    static let noCodesInFile = "This file has no two-step codes in it. Nothing was imported."
    static let fileTooLarge = "This file is larger than Astra can import. Nothing was imported."
    static let fileUnreadable = "Astra couldn't open this file. Nothing was imported."
    static let accountEncrypted = "This export only opens in Bitwarden. Export again and choose .json or Password protected. Nothing was imported."
    static let authyLead = "Authy doesn't let you export your accounts, so they can't be moved in one go. Re-add each one in Astra:"
    static let authyKeepTitle = "Keep Authy until you're done"
    static let authyKeepBody = "The site may stop accepting Authy's code once you set up the new one. Do one account at a time."
    static let differentKeyNote = "Ticking one adds a second account. It never replaces the one you have."
    static let selectionTooLarge = "This vault can’t save that many accounts at once. Choose fewer accounts or try another vault."
    static let commitFailed = "Astra couldn’t confirm the import. Review the updated list before trying again."
    static let reviewAgain = "Astra couldn’t refresh the review. Go back and choose the export file again."
    static let destinationFailed = "Astra couldn’t check the selected vault. Try choosing it again."
    static let allAlreadyInAstraBanner = "Every account in this file is already in Astra. Nothing was added."
    static let noneImportableBanner = "None of the accounts in this file can be imported. Nothing was added."
    static let nothingToImportTitle = "Nothing to import"
    static let nothingToImportDuplicates = "Every account in this file is already in Astra."
    static let nothingToImportUnusable = "None of the accounts in this file could be imported."
    static let deleteBoxTitle = "Delete the export file"
    static let deleteCopiesSentence = "Delete any other copies too, such as one you emailed or sent with AirDrop."

    static func lockedPrompt(for app: ImportApp) -> String {
        "Enter the password you set when you exported it from \(app.name)."
    }

    static func wholeFileError(_ error: Error, app: ImportApp) -> String {
        guard let astra = error as? AstraError else {
            return fileUnreadable
        }
        guard case .Import(let reason) = astra else {
            return fileUnreadable
        }
        switch reason {
        case .tooLarge, .tooManyItems:
            return fileTooLarge
        case .accountEncrypted:
            return accountEncrypted
        case .encryptedUnsupported, .unsupportedKdf:
            return "Astra can't open an encrypted \(app.name) export. Export again without encryption. Nothing was imported."
        case .unknownFormat, .malformed:
            return "Astra can't read this file as a \(app.name) export. Check it's the file from the steps above. Nothing was imported."
        case .wrongPassword:
            return wrongPassword
        case .passwordRequired:
            return lockedPrompt(for: app)
        }
    }

    static func isPasswordRequired(_ error: Error) -> Bool {
        if case AstraError.Import(reason: .passwordRequired) = error {
            return true
        }
        return false
    }

    static func isWrongPassword(_ error: Error) -> Bool {
        if case AstraError.Import(reason: .wrongPassword) = error {
            return true
        }
        return false
    }

    static func accountsFound(_ count: Int) -> String {
        "\(Messages.accounts(count)) found"
    }

    static func accountsImported(_ count: Int) -> String {
        "\(Messages.accounts(count)) imported"
    }

    static let keepOpen = "Keep Astra open until this finishes."
    static let closesFirst = "If Astra closes, check Codes after unlocking before you import again."
    static let progressLabel = "Import progress"

    static func importingTitle(_ count: Int) -> String {
        "Importing \(Messages.accounts(count))"
    }

    static func progressCount(done: Int, total: Int) -> String {
        "\(done) of \(total)"
    }

    static func progressAnnouncement(done: Int, total: Int) -> String {
        "\(done) of \(total) imported"
    }

    static func importButtonTitle(selected: Int) -> String {
        guard selected > 0 else { return "Choose accounts to import" }
        return "Import \(Messages.accounts(selected))"
    }

    static func withoutOtpLine(_ count: UInt32) -> String? {
        guard count > 0 else { return nil }
        if count == 1 {
            return "1 other item in this file has no two-step code."
        }
        return "\(count) other items in this file have no two-step code."
    }

    static func placeSentence(vault: String, folder: String?) -> String {
        if let folder, !folder.isEmpty {
            return "Into \(vault) › \(folder)."
        }
        return "Into \(vault), with no folder."
    }

    static func candidateTitle(_ candidate: ImportCandidate) -> String {
        let issuer = candidate.issuer?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let label = candidate.label.trimmingCharacters(in: .whitespacesAndNewlines)
        if !issuer.isEmpty { return issuer }
        if !label.isEmpty { return label }
        let source = candidate.sourceName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !source.isEmpty { return source }
        return "Entry \(candidate.index + 1)"
    }

    static func candidateAccount(_ candidate: ImportCandidate) -> String? {
        let issuer = candidate.issuer?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let label = candidate.label.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !issuer.isEmpty, !label.isEmpty else { return nil }
        return label
    }

    static func candidateDetail(_ candidate: ImportCandidate) -> String? {
        var parts: [String] = []
        if let account = candidateAccount(candidate) {
            parts.append(account)
        }
        if candidate.digits != 6 {
            parts.append("\(candidate.digits) digits")
        }
        switch candidate.kind {
        case .hotp:
            parts.append("counter-based")
        case .totp(let periodSeconds):
            if periodSeconds != 30 {
                parts.append("every \(periodSeconds) seconds")
            }
        }
        return parts.isEmpty ? nil : parts.joined(separator: " · ")
    }

    static func matchReason(_ match: ImportMatch) -> String? {
        switch match {
        case .new, .possibleSeedSwap:
            nil
        case .duplicate(let existing):
            existing.inTrash ? "Already in Astra, in Trash" : "Already in Astra"
        case .duplicateInFile:
            "Listed twice in this file"
        }
    }

    static func skipReason(_ reason: ImportSkipReason) -> String {
        switch reason {
        case .steamUnsupported: "A kind of code Astra doesn't make"
        case .invalidOtp: "Its setup key isn't valid"
        case .missingName: "No account name in the file"
        case .inTrash: "In Trash in the export file"
        }
    }

    static func skippedTitle(_ item: ImportSkipped, position: Int) -> String {
        let name = item.sourceName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return name.isEmpty ? "Entry \(position)" : name
    }

    static func leftOutReason(seedSwap: Bool) -> String {
        seedSwap ? "Same account, different key. You left it out." : "You left it out"
    }

    static func formatIsEncrypted(_ format: ImportFormat) -> Bool {
        switch format {
        case .bitwardenPasswordProtectedJson, .protonAuthenticatorEncryptedJson:
            true
        default:
            false
        }
    }

    static func formatHoldsPasswords(_ format: ImportFormat) -> Bool {
        switch format {
        case .bitwardenJson, .bitwardenPasswordProtectedJson, .bitwardenCsv,
             .protonPassZip, .protonPassJson, .protonPassCsv:
            true
        case .bitwardenAuthenticatorJson, .bitwardenAuthenticatorCsv,
             .protonAuthenticatorJson, .protonAuthenticatorEncryptedJson:
            false
        }
    }

    static func deleteWarningText(fileName: String, format: ImportFormat) -> String {
        let first: String
        if formatIsEncrypted(format) {
            first = "It's locked, but anyone who learns its password can make your codes. Delete it in Files, then from Recently Deleted."
        } else if formatHoldsPasswords(format) {
            first = "\(fileName) holds your passwords and setup keys without protection. Anyone who gets it can make your codes. Delete it in Files, then delete it again from Recently Deleted."
        } else {
            first = "\(fileName) holds your setup keys without protection. Anyone who gets it can make your codes. Delete it in Files, then delete it again from Recently Deleted."
        }
        return "\(first)\n\n\(deleteCopiesSentence)"
    }

    static func oldAppNote(_ app: ImportApp) -> String {
        "Your accounts are still in \(app.name). Remove them there once these codes work."
    }
}

struct ImportReviewPlan: Equatable {
    let newCandidates: [ImportCandidate]
    let seedSwapCandidates: [ImportCandidate]
    let notImportedRows: [ImportNotImportedRow]
    let totalFound: Int
    let allAlreadyInAstra: Bool

    var hasImportable: Bool {
        !newCandidates.isEmpty || !seedSwapCandidates.isEmpty
    }

    var defaultSelection: Set<UInt32> {
        Set(newCandidates.map(\.index))
    }

    init(preview: ImportPreview) {
        var newList: [ImportCandidate] = []
        var swapList: [ImportCandidate] = []
        var blocked: [ImportNotImportedRow] = []
        var duplicateCount = 0

        for candidate in preview.candidates {
            switch candidate.matched {
            case .new:
                newList.append(candidate)
            case .possibleSeedSwap:
                swapList.append(candidate)
            case .duplicate:
                duplicateCount += 1
                blocked.append(
                    ImportNotImportedRow(
                        id: "cand-\(candidate.index)",
                        title: ImportText.candidateTitle(candidate),
                        account: ImportText.candidateAccount(candidate),
                        reason: ImportText.matchReason(candidate.matched) ?? "Already in Astra"
                    )
                )
            case .duplicateInFile:
                blocked.append(
                    ImportNotImportedRow(
                        id: "cand-\(candidate.index)",
                        title: ImportText.candidateTitle(candidate),
                        account: ImportText.candidateAccount(candidate),
                        reason: ImportText.matchReason(candidate.matched) ?? "Listed twice in this file"
                    )
                )
            }
        }

        for (offset, item) in preview.skipped.enumerated() {
            blocked.append(
                ImportNotImportedRow(
                    id: "skip-\(offset)",
                    title: ImportText.skippedTitle(item, position: preview.candidates.count + offset + 1),
                    account: nil,
                    reason: ImportText.skipReason(item.reason)
                )
            )
        }

        newCandidates = newList
        seedSwapCandidates = swapList
        notImportedRows = blocked
        totalFound = preview.candidates.count + preview.skipped.count
        allAlreadyInAstra = newList.isEmpty && swapList.isEmpty && duplicateCount > 0 && preview.skipped.isEmpty
    }

    func orderedSelection(_ selected: Set<UInt32>) -> [UInt32] {
        let all = (newCandidates + seedSwapCandidates).sorted { $0.index < $1.index }
        return all.map(\.index).filter { selected.contains($0) }
    }

    func notImportedAfterApply(selected: Set<UInt32>) -> [ImportNotImportedRow] {
        var rows: [ImportNotImportedRow] = []
        for candidate in newCandidates where !selected.contains(candidate.index) {
            rows.append(
                ImportNotImportedRow(
                    id: "left-new-\(candidate.index)",
                    title: ImportText.candidateTitle(candidate),
                    account: ImportText.candidateAccount(candidate),
                    reason: ImportText.leftOutReason(seedSwap: false)
                )
            )
        }
        for candidate in seedSwapCandidates where !selected.contains(candidate.index) {
            rows.append(
                ImportNotImportedRow(
                    id: "left-swap-\(candidate.index)",
                    title: ImportText.candidateTitle(candidate),
                    account: ImportText.candidateAccount(candidate),
                    reason: ImportText.leftOutReason(seedSwap: true)
                )
            )
        }
        rows.append(contentsOf: notImportedRows)
        return rows
    }
}

enum ImportFileReader {
    static func readInPlace(url: URL, maxBytes: Int = ImportLimits.maxFileBytes) throws -> Data {
        let accessed = url.startAccessingSecurityScopedResource()
        defer {
            if accessed { url.stopAccessingSecurityScopedResource() }
        }
        var coordinationError: NSError?
        var readResult: Result<Data, Error>?
        let coordinator = NSFileCoordinator()
        coordinator.coordinate(readingItemAt: url, options: .withoutChanges, error: &coordinationError) { coordinatedURL in
            readResult = Result {
                if let size = try? coordinatedURL.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > maxBytes {
                    throw AstraError.Import(reason: .tooLarge)
                }
                let handle = try FileHandle(forReadingFrom: coordinatedURL)
                defer { try? handle.close() }
                let data = try handle.read(upToCount: maxBytes + 1) ?? Data()
                if data.count > maxBytes {
                    throw AstraError.Import(reason: .tooLarge)
                }
                return data
            }
        }
        if let coordinationError {
            throw coordinationError
        }
        return try (readResult ?? .failure(AstraError.InvalidData)).get()
    }
}

struct ParsedImportSession {
    var preview: ImportPreview
    var fileName: String
    var fileData: Data
    var passwordData: Data?

    mutating func dropSource() {
        fileData = Data()
        passwordData = nil
    }
}
