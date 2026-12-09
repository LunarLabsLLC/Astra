import AstraCore
import AstraDesign
import AstraFFI
import SwiftUI
import UIKit
import UniformTypeIdentifiers

private func discardImport(_ ticket: String, in store: AstraStore) {
    Task.detached {
        while !store.isLocked() {
            do {
                try store.discardImport(ticket: ticket)
                return
            } catch AstraError.Busy {
                try await Task.sleep(for: .milliseconds(100))
            } catch {
                return
            }
        }
    }
}

package struct ImportSourceView: View {
    let vaultId: String?
    let inSheet: Bool
    let onScanQR: () -> Void
    let onClose: () -> Void
    let onFinishToCodes: () -> Void

    package init(vaultId: String?, inSheet: Bool, onScanQR: @escaping () -> Void, onClose: @escaping () -> Void, onFinishToCodes: @escaping () -> Void) {
        self.vaultId = vaultId
        self.inSheet = inSheet
        self.onScanQR = onScanQR
        self.onClose = onClose
        self.onFinishToCodes = onFinishToCodes
    }

    package var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: Space.s4) {
                Text(ImportText.sourceLead)
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
                Card {
                    ForEach(Array(ImportApp.allCases.enumerated()), id: \.element.id) { index, app in
                        if index > 0 { RowDivider() }
                        NavigationLink {
                            ImportAppView(
                                app: app,
                                vaultId: vaultId,
                                onScanQR: onScanQR,
                                onClose: onClose,
                                onFinishToCodes: onFinishToCodes
                            )
                        } label: {
                            ListRow(systemImage: nil, title: app.name, detail: app.listDetail)
                        }
                        .accessibilityIdentifier("import-source-\(app.rawValue)")
                    }
                }
                .buttonStyle(.plain)
            }
            .padding(Space.s4)
        }
        .background(Palette.canvas.ignoresSafeArea())
        .navigationTitle("Import")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            if inSheet {
                CloseButton()
            }
        }
    }
}

private struct ImportResultPayload {
    let app: ImportApp
    let fileName: String
    let format: ImportFormat
    let added: Int
    let allAlreadyInAstra: Bool
    let vaultName: String
    let folderName: String?
    let notImported: [ImportNotImportedRow]
}

private struct ImportAppView: View {
    let app: ImportApp
    let vaultId: String?
    let onScanQR: () -> Void
    let onClose: () -> Void
    let onFinishToCodes: () -> Void

    @EnvironmentObject private var model: AppModel
    @State private var picking = false
    @State private var reading = false
    @State private var sourceVisible = false
    @State private var readGeneration = 0
    @State private var fileName: String?
    @State private var lockedFileData: Data?
    @State private var filePassword = ""
    @State private var lockedError: String?
    @State private var wholeFileError: String?
    @State private var session: ParsedImportSession?
    @State private var showingReview = false
    @AccessibilityFocusState private var passwordA11yFocused: Bool

    private var isLockedPrompt: Bool {
        lockedFileData != nil
    }

    var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            if app.supportsFileImport {
                if isLockedPrompt {
                    lockedContent
                } else {
                    instructionsContent
                }
            } else {
                authyContent
            }
        } bottom: {
            if app.supportsFileImport {
                if isLockedPrompt {
                    Button("Open file") { unlockLockedFile() }
                        .astraButton(.primary, busy: reading)
                        .disabled(filePassword.isEmpty)
                        .accessibilityIdentifier("import-open-file")
                    Button("Choose another file") { picking = true }
                        .astraButton(.text)
                        .disabled(reading)
                        .frame(minWidth: Size.touch, minHeight: Size.touch)
                        .accessibilityIdentifier("import-choose-another")
                } else {
                    if let wholeFileError {
                        InlineError(text: wholeFileError)
                    }
                    Button(wholeFileError == nil ? "Choose the export file" : "Choose another file") {
                        #if DEBUG
                        if DemoImport.enabled {
                            handlePickedFile(Result { [try DemoImport.file()] })
                            return
                        }
                        #endif
                        picking = true
                    }
                    .astraButton(.primary, busy: reading)
                    .accessibilityIdentifier("import-choose-file")
                }
            } else {
                Button("Scan a QR code", action: onScanQR)
                    .astraButton(.primary)
                    .accessibilityIdentifier("import-authy-scan")
                Button("Done", action: onClose)
                    .astraButton(.text)
                    .frame(minWidth: Size.touch, minHeight: Size.touch)
                    .accessibilityIdentifier("import-authy-done")
            }
        }
        .allowsHitTesting(!reading)
        .navigationTitle(app.navigationTitle)
        .navigationBarTitleDisplayMode(.inline)
        .fileImporter(
            isPresented: $picking,
            allowedContentTypes: [.json, .commaSeparatedText, .zip, .plainText, .data],
            allowsMultipleSelection: false
        ) { result in
            handlePickedFile(result)
        }
        .navigationDestination(isPresented: $showingReview) {
            if let session {
                ImportReviewView(
                    app: app,
                    initialSession: session,
                    defaultVaultId: vaultId,
                    onClearSource: { self.session?.dropSource() },
                    onFinishToCodes: onFinishToCodes
                )
            }
        }
        .onAppear { sourceVisible = true }
        .onChange(of: model.sessionGeneration) { clearSensitiveState() }
        .onChange(of: showingReview) {
            if !showingReview { clearSensitiveState() }
        }
        .onDisappear {
            sourceVisible = false
            if !showingReview {
                clearSensitiveState()
            }
        }
    }

    private var instructionsContent: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            ForEach(app.stepSections) { section in
                VStack(alignment: .leading, spacing: Space.s2) {
                    if let heading = section.heading {
                        SectionLabel(text: heading)
                    }
                    NumberedStepsView(steps: section.steps)
                }
            }
            VStack(alignment: .leading, spacing: Space.s2) {
                SectionLabel(text: "Then")
                Text(ImportText.thenBody)
                    .textStyle(.body)
                    .foregroundStyle(Palette.textPrimary)
            }
            if app.showsPasswordWarning {
                InfoBox(
                    systemImage: "exclamationmark.triangle",
                    title: ImportText.passwordWarningTitle,
                    text: ImportText.passwordWarningBody,
                    tone: Palette.warning
                )
            }
            if reading, let fileName {
                Text(fileName)
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
            }
        }
    }

    private var lockedContent: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            if let fileName {
                Text(fileName)
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
            }
            Text(ImportText.lockedTitle)
                .textStyle(.headline)
                .foregroundStyle(Palette.textPrimary)
                .accessibilityAddTraits(.isHeader)
            Text(ImportText.lockedPrompt(for: app))
                .textStyle(.bodySmall)
                .foregroundStyle(Palette.textSecondary)
            SecureInput(
                label: "File password",
                text: $filePassword,
                invalid: lockedError != nil,
                autofill: false
            )
            .accessibilityFocused($passwordA11yFocused)
            .accessibilityIdentifier("import-file-password")
            .submitLabel(.go)
            .onSubmit {
                if !filePassword.isEmpty && !reading {
                    unlockLockedFile()
                }
            }
            if let lockedError {
                InlineError(text: lockedError)
            }
        }
    }

    private var authyContent: some View {
        VStack(alignment: .leading, spacing: Space.s4) {
            Text(ImportText.authyLead)
                .textStyle(.body)
                .foregroundStyle(Palette.textPrimary)
            ForEach(app.stepSections) { section in
                NumberedStepsView(steps: section.steps)
            }
            InfoBox(
                systemImage: "info.circle",
                title: ImportText.authyKeepTitle,
                text: ImportText.authyKeepBody
            )
        }
    }

    private func defaultTargetVaultId() -> String? {
        let data = VaultData.load(model.store)
        return vaultId.flatMap(data.vault)?.id ?? data.personal?.id ?? data.vaults.first?.id
    }

    private func canFinishRead(_ read: Int, in generation: Int) -> Bool {
        sourceVisible && readGeneration == read && model.sessionGeneration == generation
            && model.phase == .open && !model.store.isLocked()
    }

    private func handlePickedFile(_ result: Result<[URL], Error>) {
        guard sourceVisible, model.phase == .open, !reading else { return }
        switch result {
        case .failure:
            wholeFileError = ImportText.fileUnreadable
        case .success(let urls):
            guard let url = urls.first else { return }
            let pickedName = url.lastPathComponent
            fileName = pickedName
            wholeFileError = nil
            lockedError = nil
            lockedFileData = nil
            filePassword = ""
            reading = true
            UIAccessibility.post(notification: .announcement, argument: "Reading \(pickedName)")
            guard let targetVault = defaultTargetVaultId() else {
                reading = false
                wholeFileError = ImportText.fileUnreadable
                return
            }
            let store = model.store
            let generation = model.sessionGeneration
            readGeneration &+= 1
            let read = readGeneration
            Task {
                do {
                    let data = try await Task.detached(priority: .userInitiated) {
                        try ImportFileReader.readInPlace(url: url)
                    }.value
                    guard canFinishRead(read, in: generation) else { return }
                    do {
                        let preview = try await Task.detached(priority: .userInitiated) {
                            try store.previewImport(vaultId: targetVault, file: data, password: nil)
                        }.value
                        guard canFinishRead(read, in: generation) else {
                            discardImport(preview.ticket, in: store)
                            return
                        }
                        reading = false
                        finishPreview(preview, fileName: pickedName, fileData: data, passwordData: nil)
                    } catch {
                        guard canFinishRead(read, in: generation) else { return }
                        reading = false
                        if ImportText.isPasswordRequired(error) {
                            lockedFileData = data
                            lockedError = nil
                            passwordA11yFocused = true
                        } else {
                            wholeFileError = ImportText.wholeFileError(error, app: app)
                        }
                    }
                } catch {
                    guard canFinishRead(read, in: generation) else { return }
                    reading = false
                    wholeFileError = ImportText.wholeFileError(error, app: app)
                }
            }
        }
    }

    private func unlockLockedFile() {
        guard sourceVisible, model.phase == .open, !reading,
              let data = lockedFileData, let pickedName = fileName, !filePassword.isEmpty else { return }
        guard let targetVault = defaultTargetVaultId() else {
            wholeFileError = ImportText.fileUnreadable
            return
        }
        lockedError = nil
        reading = true
        let passwordBytes = Data(filePassword.utf8)
        let store = model.store
        let generation = model.sessionGeneration
        readGeneration &+= 1
        let read = readGeneration
        Task {
            do {
                let preview = try await Task.detached(priority: .userInitiated) {
                    try store.previewImport(vaultId: targetVault, file: data, password: passwordBytes)
                }.value
                guard canFinishRead(read, in: generation) else {
                    discardImport(preview.ticket, in: store)
                    return
                }
                reading = false
                filePassword = ""
                lockedFileData = nil
                lockedError = nil
                finishPreview(preview, fileName: pickedName, fileData: data, passwordData: passwordBytes)
            } catch {
                guard canFinishRead(read, in: generation) else { return }
                reading = false
                if ImportText.isWrongPassword(error) {
                    lockedError = ImportText.wrongPassword
                    passwordA11yFocused = true
                } else {
                    filePassword = ""
                    lockedFileData = nil
                    lockedError = nil
                    wholeFileError = ImportText.wholeFileError(error, app: app)
                }
            }
        }
    }

    private func finishPreview(_ preview: ImportPreview, fileName: String, fileData: Data, passwordData: Data?) {
        if preview.candidates.isEmpty && preview.skipped.isEmpty {
            discardImport(preview.ticket, in: model.store)
            wholeFileError = ImportText.noCodesInFile
            return
        }
        session = ParsedImportSession(
            preview: preview,
            fileName: fileName,
            fileData: fileData,
            passwordData: passwordData
        )
        showingReview = true
    }

    private func clearSensitiveState() {
        readGeneration &+= 1
        reading = false
        fileName = nil
        lockedError = nil
        wholeFileError = nil
        filePassword = ""
        lockedFileData = nil
        session = nil
    }
}

private struct NumberedStepsView: View {
    let steps: [String]

    var body: some View {
        VStack(alignment: .leading, spacing: Space.s2) {
            ForEach(Array(steps.enumerated()), id: \.offset) { index, step in
                HStack(alignment: .firstTextBaseline, spacing: 0) {
                    Text("\(index + 1).")
                        .textStyle(.label)
                        .foregroundStyle(Palette.textSecondary)
                        .frame(width: 24, alignment: .leading)
                    Text(step)
                        .textStyle(.body)
                        .foregroundStyle(Palette.textPrimary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel("Step \(index + 1) of \(steps.count). \(step)")
            }
        }
    }
}

private struct ImportReviewView: View {
    let app: ImportApp
    let defaultVaultId: String?
    let onClearSource: () -> Void
    let onFinishToCodes: () -> Void

    @EnvironmentObject private var model: AppModel
    @State private var session: ParsedImportSession
    @State private var selected: Set<UInt32>
    @State private var vault: VaultView?
    @State private var folder: FolderView?
    @State private var choosingPlace = false
    @State private var updatingVault = false
    @State private var committing = false
    @State private var invalidated = false
    @State private var requiresNewFile = false
    @State private var commitError: String?
    @State private var result: ImportResultPayload?
    @State private var importing: ImportProgressModel?
    @State private var importAnimating = false
    @AccessibilityFocusState private var errorFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    init(
        app: ImportApp,
        initialSession: ParsedImportSession,
        defaultVaultId: String?,
        onClearSource: @escaping () -> Void,
        onFinishToCodes: @escaping () -> Void
    ) {
        self.app = app
        self.defaultVaultId = defaultVaultId
        self.onClearSource = onClearSource
        self.onFinishToCodes = onFinishToCodes
        _session = State(initialValue: initialSession)
        _selected = State(initialValue: ImportReviewPlan(preview: initialSession.preview).defaultSelection)
    }

    var body: some View {
        ZStack {
            if let result {
                ImportResultView(result: result, onDone: onFinishToCodes)
                    .transition(.opacity)
            } else if let importing {
                ImportProgressView(progress: importing, animating: importAnimating)
                    .navigationTitle("")
                    .navigationBarBackButtonHidden(true)
                    .interactiveDismissDisabled(true)
                    .toolbar(.hidden, for: .tabBar)
                    .transition(.opacity)
            } else {
                reviewBody
                    .transition(.opacity)
            }
        }
        .onChange(of: model.sessionGeneration) { invalidate() }
        .onDisappear { invalidate() }
    }

    private func invalidate() {
        guard !invalidated else { return }
        invalidated = true
        requiresNewFile = true
        if result == nil { commitError = ImportText.reviewAgain }
        session.dropSource()
        onClearSource()
        discardImport(session.preview.ticket, in: model.store)
    }

    private func canFinish(in generation: Int) -> Bool {
        !invalidated && model.phase == .open && model.sessionGeneration == generation && !model.store.isLocked()
    }

    private var crossFade: Animation {
        reduceMotion ? Motion.reduced : .timingCurve(0.2, 0, 0, 1, duration: Motion.slow)
    }

    private var reviewBody: some View {
        let data = VaultData.load(model.store)
        let plan = ImportReviewPlan(preview: session.preview)
        let allNewSelected = !plan.newCandidates.isEmpty && plan.newCandidates.allSatisfy { selected.contains($0.index) }

        return Scaffold {
            EmptyView()
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                VStack(alignment: .leading, spacing: Space.s1) {
                    Text(ImportText.accountsFound(plan.totalFound))
                        .textStyle(.title2)
                        .foregroundStyle(Palette.textPrimary)
                        .accessibilityAddTraits(.isHeader)
                    Text("From \(session.fileName).")
                        .textStyle(.bodySmall)
                        .foregroundStyle(Palette.textSecondary)
                }

                if !plan.hasImportable {
                    InfoBox(
                        title: plan.allAlreadyInAstra
                            ? ImportText.allAlreadyInAstraBanner
                            : ImportText.noneImportableBanner
                    )
                } else {
                    VStack(alignment: .leading, spacing: Space.s1) {
                        SectionLabel(text: "Save to")
                        Card {
                            Button { choosingPlace = true } label: {
                                ListRow(
                                    systemImage: "person",
                                    title: vault?.name ?? data.vault(session.preview.vaultId)?.name ?? "",
                                    detail: folder?.name
                                )
                            }
                            .buttonStyle(.plain)
                            .disabled(committing || updatingVault || requiresNewFile)
                            .accessibilityIdentifier("import-save-to")
                        }
                    }
                }

                if !plan.newCandidates.isEmpty {
                    VStack(alignment: .leading, spacing: Space.s1) {
                        HStack {
                            SectionLabel(text: "New · \(plan.newCandidates.count)")
                                .accessibilityLabel("New, \(plan.newCandidates.count)")
                            Spacer(minLength: Space.s2)
                            Button(allNewSelected ? "Select none" : "Select all") {
                                if allNewSelected {
                                    for item in plan.newCandidates {
                                        selected.remove(item.index)
                                    }
                                    UIAccessibility.post(notification: .announcement, argument: "0 selected")
                                } else {
                                    for item in plan.newCandidates {
                                        selected.insert(item.index)
                                    }
                                    UIAccessibility.post(notification: .announcement, argument: "\(plan.newCandidates.count) selected")
                                }
                            }
                            .astraButton(.text, compact: true)
                            .frame(minWidth: Size.touch, minHeight: Size.touch)
                            .disabled(committing || updatingVault || requiresNewFile)
                            .accessibilityIdentifier("import-select-toggle")
                        }
                        Card {
                            ForEach(Array(plan.newCandidates.enumerated()), id: \.element.index) { offset, candidate in
                                if offset > 0 { RowDivider() }
                                selectableRow(candidate, seedSwap: false)
                            }
                        }
                        .buttonStyle(.plain)
                    }
                }

                if !plan.seedSwapCandidates.isEmpty {
                    VStack(alignment: .leading, spacing: Space.s2) {
                        SectionLabel(text: "Same account, different key")
                        Card {
                            ForEach(Array(plan.seedSwapCandidates.enumerated()), id: \.element.index) { offset, candidate in
                                if offset > 0 { RowDivider() }
                                selectableRow(candidate, seedSwap: true)
                            }
                        }
                        .buttonStyle(.plain)
                        Text(ImportText.differentKeyNote)
                            .textStyle(.bodySmall)
                            .foregroundStyle(Palette.textSecondary)
                    }
                }

                if !plan.notImportedRows.isEmpty {
                    VStack(alignment: .leading, spacing: Space.s1) {
                        SectionLabel(text: "Won't be imported · \(plan.notImportedRows.count)")
                            .accessibilityLabel("Won't be imported, \(plan.notImportedRows.count)")
                        Card {
                            ForEach(Array(plan.notImportedRows.enumerated()), id: \.element.id) { offset, row in
                                if offset > 0 { RowDivider() }
                                notImportedRow(row)
                            }
                        }
                    }
                }

                if let withoutOtp = ImportText.withoutOtpLine(session.preview.withoutOtp) {
                    Text(withoutOtp)
                        .textStyle(.bodySmall)
                        .foregroundStyle(Palette.textSecondary)
                }
            }
        } bottom: {
            if let commitError {
                InlineError(text: commitError)
                    .accessibilityFocused($errorFocused)
            }
            if !plan.hasImportable {
                Button("Done") {
                    finishWithoutAdding(plan: plan, data: data)
                }
                .astraButton(.primary)
                .accessibilityIdentifier("import-review-done")
            } else {
                Button(ImportText.importButtonTitle(selected: selected.count)) {
                    commit(plan: plan, data: data)
                }
                .astraButton(.primary, busy: committing || updatingVault)
                .disabled(selected.isEmpty || requiresNewFile)
                .accessibilityIdentifier("import-commit")
            }
        }
        .navigationTitle("Review import")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(committing)
        .interactiveDismissDisabled(committing)
        .sheet(isPresented: $choosingPlace) {
            PlaceSheet(data: data, vault: $vault, folder: $folder)
        }
        .onAppear {
            if vault == nil {
                vault = data.vault(session.preview.vaultId)
                    ?? defaultVaultId.flatMap(data.vault)
                    ?? data.personal
            }
        }
        .onChange(of: vault?.id) { _, nextVaultId in
            guard let nextVaultId, nextVaultId != session.preview.vaultId else { return }
            repreview(for: nextVaultId)
        }
    }

    private func selectableRow(_ candidate: ImportCandidate, seedSwap: Bool) -> some View {
        let ticked = selected.contains(candidate.index)
        let title = ImportText.candidateTitle(candidate)
        let detail = ImportText.candidateDetail(candidate)
        var labelParts = [title]
        if let detail { labelParts.append(detail) }
        if seedSwap { labelParts.append("same account, different key") }

        return Button {
            if ticked {
                selected.remove(candidate.index)
            } else {
                selected.insert(candidate.index)
            }
        } label: {
            ListRow(
                systemImage: ticked ? "checkmark.circle.fill" : "circle",
                title: title,
                detail: detail,
                iconTint: ticked ? Palette.accent : Palette.borderControl,
                chevron: false,
                verticalPadding: Space.s2
            )
        }
        .disabled(committing || updatingVault || requiresNewFile)
        .accessibilityLabel(labelParts.joined(separator: ", "))
        .accessibilityAddTraits(ticked ? .isSelected : [])
        .accessibilityHint(ticked ? "Double-tap to leave it out." : "Double-tap to import it.")
    }

    private func notImportedRow(_ row: ImportNotImportedRow) -> some View {
        ListRow(
            systemImage: "minus.circle",
            title: row.title,
            detail: row.detailText,
            iconTint: Palette.textTertiary,
            chevron: false,
            verticalPadding: Space.s2
        )
        .accessibilityElement(children: .ignore)
        .accessibilityLabel(row.accessibilityLabel)
    }

    private func refreshPreview(for vaultId: String, in generation: Int) async throws -> ImportPreview? {
        let store = model.store
        let fileData = session.fileData
        let passwordData = session.passwordData
        let preview = try await Task.detached(priority: .userInitiated) {
            try store.previewImport(vaultId: vaultId, file: fileData, password: passwordData)
        }.value
        guard canFinish(in: generation) else {
            discardImport(preview.ticket, in: store)
            return nil
        }
        return preview
    }

    private func repreview(for nextVaultId: String) {
        guard !updatingVault, !requiresNewFile, canFinish(in: model.sessionGeneration) else { return }
        updatingVault = true
        commitError = nil
        let generation = model.sessionGeneration
        Task {
            do {
                guard let updated = try await refreshPreview(for: nextVaultId, in: generation) else { return }
                session.preview = updated
                selected = ImportReviewPlan(preview: updated).defaultSelection
            } catch {
                guard canFinish(in: generation) else { return }
                vault = VaultData.load(model.store).vault(session.preview.vaultId)
                folder = nil
                commitError = ImportText.destinationFailed
            }
            updatingVault = false
        }
    }

    private func commit(plan: ImportReviewPlan, data: VaultData) {
        guard !committing, !updatingVault, !requiresNewFile,
              canFinish(in: model.sessionGeneration) else { return }
        let ordered = plan.orderedSelection(selected)
        guard !ordered.isEmpty else { return }
        committing = true
        commitError = nil
        let ticket = session.preview.ticket
        let targetVault = session.preview.vaultId
        let generation = model.sessionGeneration
        let folderId = folder?.id
        let store = model.store
        let vaultName = vault?.name ?? data.vault(session.preview.vaultId)?.name ?? ""
        let folderName = folder?.name
        let fileName = session.fileName
        let format = session.preview.format
        let leftOut = plan.notImportedAfterApply(selected: selected)

        importing = ImportProgressModel(total: ordered.count, started: Date())
        importAnimating = true
        let relay = ImportProgressRelay { value in
            guard canFinish(in: generation), let line = importing?.advance(to: value, at: Date()) else { return }
            var announcement = AttributedString(line)
            announcement.accessibilitySpeechAnnouncementPriority = .low
            AccessibilityNotification.Announcement(announcement).post()
        }

        Task {
            do {
                let summary = try await Task.detached(priority: .userInitiated) {
                    try store.applyImport(ticket: ticket, selected: ordered, folderId: folderId, progress: relay)
                }.value
                guard canFinish(in: generation) else { return }
                model.wrote()
                session.dropSource()
                onClearSource()
                importing?.finish()
                guard await settleProgress(in: generation) else { return }
                withAnimation(crossFade) {
                    importing = nil
                    result = ImportResultPayload(
                        app: app,
                        fileName: fileName,
                        format: format,
                        added: Int(summary.added),
                        allAlreadyInAstra: plan.allAlreadyInAstra,
                        vaultName: vaultName,
                        folderName: folderName,
                        notImported: leftOut
                    )
                }
                committing = false
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch {
                guard canFinish(in: generation) else { return }
                if case AstraError.NotFound = error {
                    folder = nil
                }
                do {
                    guard let updated = try await refreshPreview(for: targetVault, in: generation) else { return }
                    session.preview = updated
                    selected = Set(ImportReviewPlan(preview: updated).orderedSelection(Set(ordered)))
                    if case AstraError.Import(reason: .tooLarge) = error {
                        commitError = ImportText.selectionTooLarge
                    } else {
                        commitError = Messages.failure(error, otherwise: ImportText.commitFailed)
                    }
                } catch {
                    guard canFinish(in: generation) else { return }
                    requiresNewFile = true
                    session.dropSource()
                    onClearSource()
                    discardImport(ticket, in: store)
                    commitError = ImportText.reviewAgain
                }
                guard await settleProgress(in: generation) else { return }
                withAnimation(crossFade) {
                    importing = nil
                }
                committing = false
                UINotificationFeedbackGenerator().notificationOccurred(.error)
                errorFocused = true
            }
        }
    }

    private func settleProgress(in generation: Int) async -> Bool {
        if let floor = importing?.remainingMinimum(at: Date()), floor > 0 {
            try? await Task.sleep(for: .seconds(floor))
        }
        guard canFinish(in: generation) else { return false }
        importAnimating = false
        try? await Task.sleep(for: .seconds(ConstellationFrame.liftDuration))
        return canFinish(in: generation)
    }

    private func finishWithoutAdding(plan: ImportReviewPlan, data: VaultData) {
        let vaultName = vault?.name ?? data.vault(session.preview.vaultId)?.name ?? ""
        session.dropSource()
        onClearSource()
        discardImport(session.preview.ticket, in: model.store)
        result = ImportResultPayload(
            app: app,
            fileName: session.fileName,
            format: session.preview.format,
            added: 0,
            allAlreadyInAstra: plan.allAlreadyInAstra,
            vaultName: vaultName,
            folderName: nil,
            notImported: plan.notImportedRows
        )
    }
}

private struct ImportResultView: View {
    let result: ImportResultPayload
    let onDone: () -> Void
    @AccessibilityFocusState private var headerFocused: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var arrived = false

    var body: some View {
        Scaffold {
            EmptyView()
        } content: {
            VStack(alignment: .leading, spacing: Space.s4) {
                header
                InfoBox(
                    systemImage: "exclamationmark.triangle",
                    title: ImportText.deleteBoxTitle,
                    text: ImportText.deleteWarningText(fileName: result.fileName, format: result.format),
                    tone: Palette.warning
                )
                if result.added > 0 && !result.notImported.isEmpty {
                    VStack(alignment: .leading, spacing: Space.s1) {
                        SectionLabel(text: "Not imported · \(result.notImported.count)")
                            .accessibilityLabel("Not imported, \(result.notImported.count)")
                        Card {
                            ForEach(Array(result.notImported.enumerated()), id: \.element.id) { offset, row in
                                if offset > 0 { RowDivider() }
                                ListRow(
                                    systemImage: "minus.circle",
                                    title: row.title,
                                    detail: row.detailText,
                                    iconTint: Palette.textTertiary,
                                    chevron: false,
                                    verticalPadding: Space.s2
                                )
                                .accessibilityElement(children: .ignore)
                                .accessibilityLabel(row.accessibilityLabel)
                            }
                        }
                    }
                }
                Text(ImportText.oldAppNote(result.app))
                    .textStyle(.bodySmall)
                    .foregroundStyle(Palette.textSecondary)
            }
        } bottom: {
            Button("Done", action: onDone)
                .astraButton(.primary)
                .accessibilityIdentifier("import-done")
        }
        .navigationTitle("")
        .navigationBarBackButtonHidden(true)
        .onAppear {
            headerFocused = true
        }
        .task {
            if !reduceMotion { arrived = true }
        }
    }

    private var header: some View {
        let place = ImportText.placeSentence(vault: result.vaultName, folder: result.folderName)
        let title = result.added > 0
            ? ImportText.accountsImported(result.added)
            : ImportText.nothingToImportTitle
        let subtitle = result.added > 0
            ? place
            : (result.allAlreadyInAstra ? ImportText.nothingToImportDuplicates : ImportText.nothingToImportUnusable)

        return VStack(spacing: Space.s3) {
            if result.added > 0 {
                Image(systemName: "checkmark.circle")
                    .font(.system(size: 48))
                    .foregroundStyle(Palette.success)
                    .symbolEffect(.bounce, value: arrived)
                    .accessibilityHidden(true)
            }
            Text(title)
                .textStyle(.title2)
                .foregroundStyle(Palette.textPrimary)
                .multilineTextAlignment(.center)
            Text(subtitle)
                .textStyle(.bodySmall)
                .foregroundStyle(Palette.textSecondary)
                .multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, Space.s2)
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("\(title), \(subtitle)")
        .accessibilityAddTraits(.isHeader)
        .accessibilityFocused($headerFocused)
    }
}
