import SwiftUI

enum AddRoute: Identifiable {
    case menu, scan, manual, review(String), importFlow

    var id: String {
        switch self {
        case .menu: "menu"
        case .scan: "scan"
        case .manual: "manual"
        case .review: "review"
        case .importFlow: "import"
        }
    }
}

struct CodesView: View {
    @EnvironmentObject private var model: AppModel
    @State private var query = ""
    @State private var filter: String?
    @State private var collapsed: Set<String> = []
    @State private var adding: AddRoute?
    @State private var detail: EntryView?
    @State private var editing: EntryView?
    @State private var moving: EntryView?
    @State private var trashing: EntryView?
    @State private var showingSync = false
    @FocusState private var searching: Bool

    var body: some View {
        let data = VaultData.load(model.store)
        NavigationStack {
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 0) {
                    if model.syncStopped {
                        SyncSecurityBanner().padding(.bottom, Space.s3)
                    } else if model.syncStatus?.registered == true, model.syncError != nil, !model.syncOffline {
                        VStack(alignment: .leading, spacing: Space.s2) {
                            InfoBox(systemImage: "exclamationmark.triangle", title: "Couldn’t sync",
                                    text: "Astra couldn’t sync your latest changes. Your codes still work offline.", tone: Palette.warning)
                            Button("Open Sync") { showingSync = true }.astraButton(.secondary)
                        }
                        .padding(.bottom, Space.s3)
                    } else if let notice = model.notice {
                        InfoBox(systemImage: "faceid", title: notice.title, text: notice.body)
                            .padding(.bottom, Space.s3)
                    }
                    if data.count == 0 && query.isEmpty {
                        EmptyCodes(adding: $adding)
                    } else {
                        searchField(data)
                        if query.isEmpty {
                            if data.vaults.count > 1 { chips(data) }
                            list(data)
                        } else {
                            results(data)
                        }
                    }
                }
                .padding(.horizontal, Space.s4)
                .padding(.bottom, Space.s16)
            }
            .scrollDismissesKeyboard(.interactively)
            .background(Palette.canvas.ignoresSafeArea())
            .navigationTitle("Codes")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button { adding = .menu } label: { Image(systemName: "plus") }
                        .accessibilityLabel("Add account")
                        .accessibilityIdentifier("add-account")
                }
            }
            .navigationDestination(item: $detail) { entry in
                AccountDetailView(entryId: entry.id, vaultId: entry.vaultId)
            }
        }
        .sheet(item: $adding) { route in
            AddFlow(route: route, vaultId: filter)
        }
        .sheet(item: $editing) { entry in EditAccountView(entry: entry) }
        .sheet(item: $moving) { entry in MoveSheet(entry: entry) }
        .sheet(isPresented: $showingSync) {
            NavigationStack { SyncView().toolbar { CloseButton() } }
        }
        .confirmTrash($trashing)
    }

    private func searchField(_ data: VaultData) -> some View {
        FieldBox(focused: searching) {
            Image(systemName: "magnifyingglass").foregroundStyle(Palette.textSecondary).accessibilityHidden(true)
            TextField("", text: $query, prompt: Text(filter.flatMap { data.vault($0)?.name }.map { "Search \($0)" } ?? "Search all vaults").foregroundStyle(Palette.textTertiary))
                .textStyle(.body)
                .foregroundStyle(Palette.textPrimary)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .focused($searching)
                .submitLabel(.search)
                .accessibilityIdentifier("search")
            if !query.isEmpty {
                Button { query = "" } label: { Image(systemName: "xmark").foregroundStyle(Palette.textSecondary) }
                    .frame(width: Size.touch, height: Size.touch)
                    .accessibilityLabel("Clear search")
            }
        }
        .padding(.top, Space.s2)
        .padding(.bottom, Space.s3)
    }

    private func chips(_ data: VaultData) -> some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: Space.s2) {
                chip("All", systemImage: "square.stack.3d.up", selected: filter == nil) { filter = nil }
                ForEach(data.vaults, id: \.id) { vault in
                    chip(vault.name, systemImage: "person", selected: filter == vault.id) { filter = vault.id }
                }
            }
            .padding(.vertical, 6)
        }
        .padding(.bottom, Space.s2)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Vault filter")
    }

    private func chip(_ title: String, systemImage: String, selected: Bool, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label(title, systemImage: systemImage)
                .textStyle(.control)
                .foregroundStyle(Palette.textPrimary)
                .padding(.horizontal, Space.s3)
                .frame(minHeight: 36)
                .background(selected ? Palette.selected : Palette.surface, in: Capsule())
                .overlay(Capsule().strokeBorder(selected ? Palette.accent : Palette.borderStrong, lineWidth: selected ? 2 : 1))
        }
        .buttonStyle(.plain)
        .frame(minHeight: 48)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    @ViewBuilder
    private func list(_ data: VaultData) -> some View {
        if let filter, let vault = data.vault(filter) {
            InfoBox(systemImage: "person", title: "Your vault · \(Messages.accounts((data.entries[vault.id] ?? []).count))", text: "Only you can open it. Naming it after a company doesn't share it with them.")
                .padding(.bottom, Space.s3)
            vaultContent(vault, data: data)
        } else {
            if !data.favourites.isEmpty {
                SectionLabel(text: "Favourites").padding(.top, Space.s2)
                ForEach(data.favourites, id: \.id) { entry in
                    row(entry, data: data, place: data.place(of: entry), favourites: true)
                    RowDivider(inset: CodeRow.dividerInset)
                }
            }
            ForEach(data.vaults, id: \.id) { vault in
                HStack(spacing: Space.s2) {
                    Image(systemName: "person").accessibilityHidden(true)
                    Text(vault.name).textStyle(.label)
                    Spacer()
                    Text(Messages.accounts((data.entries[vault.id] ?? []).count)).textStyle(.caption).foregroundStyle(Palette.textSecondary)
                }
                .foregroundStyle(Palette.textPrimary)
                .padding(.horizontal, Space.s4)
                .frame(minHeight: Size.vaultHeader)
                .background(Palette.sunken)
                .padding(.horizontal, -Space.s4)
                .accessibilityElement(children: .combine)
                .accessibilityAddTraits(.isHeader)
                vaultContent(vault, data: data)
            }
        }
    }

    @ViewBuilder
    private func vaultContent(_ vault: VaultView, data: VaultData) -> some View {
        let loose = data.entries(in: vault.id, folder: nil)
        let pairs = data.sameAccountPairs(in: vault.id)
        if loose.isEmpty && data.topFolders(in: vault.id).isEmpty {
            VStack(alignment: .leading, spacing: Space.s3) {
                Text("Nothing in \(vault.name) yet.").textStyle(.body).foregroundStyle(Palette.textSecondary)
                Button("Add account") { adding = .menu }.astraButton(.secondary)
            }
            .padding(.vertical, Space.s4)
        }
        ForEach(loose, id: \.id) { entry in
            row(entry, data: data, sameAccount: pairs.contains(entry.id))
            RowDivider(inset: CodeRow.dividerInset)
        }
        ForEach(data.topFolders(in: vault.id), id: \.id) { folder in
            folderSection(folder, data: data, pairs: pairs, depth: 0)
        }
    }

    private func folderSection(_ folder: FolderView, data: VaultData, pairs: Set<String>, depth: Int) -> AnyView {
        let open = !collapsed.contains(folder.id)
        return AnyView(VStack(alignment: .leading, spacing: 0) {
            Button {
                if open { collapsed.insert(folder.id) } else { collapsed.remove(folder.id) }
            } label: {
                HStack(spacing: Space.s2) {
                    Image(systemName: open ? "chevron.down" : "chevron.right").font(.caption).accessibilityHidden(true)
                    Text(folder.name).textStyle(.control)
                    Spacer()
                    Text("\(data.count(in: folder))").textStyle(.caption).foregroundStyle(Palette.textSecondary)
                }
                .foregroundStyle(Palette.textPrimary)
                .padding(.leading, CGFloat(depth) * Space.s4)
                .frame(minHeight: Size.folderHeader)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("\(folder.name), folder, \(Messages.accounts(data.count(in: folder)))")
            .accessibilityValue(open ? "Expanded" : "Collapsed")
            if open {
                ForEach(data.entries(in: folder.vaultId, folder: folder.id), id: \.id) { entry in
                    row(entry, data: data, sameAccount: pairs.contains(entry.id))
                        .padding(.leading, CGFloat(depth) * Space.s4)
                    RowDivider(inset: CodeRow.dividerInset + CGFloat(depth) * Space.s4)
                }
                ForEach(data.children(of: folder), id: \.id) { child in
                    folderSection(child, data: data, pairs: pairs, depth: depth + 1)
                }
            }
        })
    }

    @ViewBuilder
    private func results(_ data: VaultData) -> some View {
        let found = data.search(model.store, query: query, vault: filter)
        let total = filter.map { (data.entries[$0] ?? []).count } ?? data.count
        Text(Messages.searchCount(found.count, of: total, in: filter.flatMap { data.vault($0)?.name }))
            .textStyle(.caption)
            .foregroundStyle(Palette.textSecondary)
            .padding(.bottom, Space.s2)
        if found.isEmpty {
            VStack(alignment: .leading, spacing: Space.s1) {
                Text("No accounts match “\(query)”.").textStyle(.headline).foregroundStyle(Palette.textPrimary)
                Text("Search looks at names, services and accounts in every vault.").textStyle(.bodySmall).foregroundStyle(Palette.textSecondary)
            }
            .padding(.vertical, Space.s4)
        }
        ForEach(found, id: \.id) { entry in
            row(entry, data: data, place: data.place(of: entry), sameAccount: data.sameAccountPairs(in: entry.vaultId).contains(entry.id))
            RowDivider(inset: CodeRow.dividerInset)
        }
    }

    private func row(_ entry: EntryView, data: VaultData, place: String? = nil, sameAccount: Bool = false, favourites: Bool = false) -> some View {
        var actions = [RowAction("Copy code", "doc.on.doc") { model.copy(entry) }]
        if case .hotp = entry.kind {
            actions.append(RowAction("Next code", "arrow.clockwise") { model.nextCode(for: entry) })
        }
        return CodeRow(entry: entry, place: place, sameAccount: sameAccount, actions: actions + [
            RowAction(entry.favourite ? "Remove from Favourites" : "Add to Favourites", entry.favourite ? "bookmark.slash" : "bookmark") {
                model.setFavourite(entry, !entry.favourite)
            },
            RowAction("Move to a folder or vault", "folder") { moving = entry },
            RowAction("Move up", "arrow.up") { model.move(entry, by: -1, in: data, favourites: favourites) },
            RowAction("Move down", "arrow.down") { model.move(entry, by: 1, in: data, favourites: favourites) },
            RowAction("Edit", "pencil") { editing = entry },
            RowAction("Move to Trash", "trash", destructive: true) { trashing = entry },
        ]) {
            detail = entry
        }
    }
}

struct EmptyCodes: View {
    @Binding var adding: AddRoute?

    var body: some View {
        VStack(spacing: Space.s4) {
            Constellation().frame(height: 120).padding(.top, Space.s12)
            Text("No accounts yet").textStyle(.title2).foregroundStyle(Palette.textPrimary)
            Text("When a site offers two-step sign-in, it shows a QR code. Scan it and Astra starts making codes for that account.")
                .textStyle(.body)
                .foregroundStyle(Palette.textSecondary)
                .multilineTextAlignment(.center)
            VStack(spacing: Space.s3) {
                Button { adding = .scan } label: { Label("Scan a QR code", systemImage: "qrcode.viewfinder") }
                    .astraButton(.primary)
                Button("Enter a setup key") { adding = .manual }
                    .astraButton(.secondary)
                    .accessibilityIdentifier("enter-setup-key")
            }
            .padding(.top, Space.s8)
        }
        .frame(maxWidth: .infinity)
    }
}

struct Constellation: View {
    var animating = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var start = Date()
    @State private var stoppedAt: Date?
    @State private var settled = true

    var body: some View {
        TimelineView(.animation(paused: reduceMotion || settled)) { context in
            drawing(reduceMotion ? ConstellationFrame() : frame(at: context.date))
        }
        .frame(width: 190, height: 120)
        .accessibilityHidden(true)
        .onAppear { if animating { begin() } }
        .onChange(of: animating) { _, running in
            if running {
                begin()
            } else if !settled {
                stoppedAt = Date()
                Task {
                    try? await Task.sleep(for: .seconds(ConstellationFrame.liftDuration))
                    settled = true
                }
            }
        }
    }

    private func begin() {
        start = Date()
        stoppedAt = nil
        settled = false
    }

    private func frame(at date: Date) -> ConstellationFrame {
        if let stoppedAt {
            return ConstellationFrame(finale: date.timeIntervalSince(stoppedAt))
        }
        return settled ? ConstellationFrame() : ConstellationFrame(loop: date.timeIntervalSince(start))
    }

    private func drawing(_ frame: ConstellationFrame) -> some View {
        ZStack {
            Path { path in
                path.move(to: ConstellationFrame.leftNode)
                path.addLine(to: ConstellationFrame.leftEnd)
                path.move(to: ConstellationFrame.rightEnd)
                path.addLine(to: ConstellationFrame.rightNode)
            }
            .stroke(Palette.borderControl, style: StrokeStyle(lineWidth: 1, dash: [3, 4]))
            Circle().fill(frame.leftLit ? Palette.accent : Palette.borderControl).frame(width: 6, height: 6).position(ConstellationFrame.leftNode)
            Circle().fill(frame.rightLit ? Palette.accent : Palette.borderControl).frame(width: 6, height: 6).position(ConstellationFrame.rightNode)
            Mark(size: 48, lift: frame.lift).position(x: 95, y: 44)
            if let dot = frame.dot {
                Circle().fill(Palette.accent).frame(width: 6, height: 6).opacity(frame.dotOpacity).position(dot)
            }
        }
    }
}

struct ConstellationFrame: Equatable {
    static let loop = 2.4
    static let travel = 0.8
    static let fade = 0.12
    static let rise = 0.12
    static let settle = 0.18
    static let liftDuration = rise + settle
    static let leftNode = CGPoint(x: 30, y: 96)
    static let leftEnd = CGPoint(x: 78, y: 62)
    static let rightNode = CGPoint(x: 160, y: 96)
    static let rightEnd = CGPoint(x: 112, y: 62)

    var dot: CGPoint?
    var dotOpacity = 1.0
    var leftLit = false
    var rightLit = false
    var lift: CGFloat = 0

    init() {}

    init(loop elapsed: TimeInterval) {
        let time = elapsed.truncatingRemainder(dividingBy: Self.loop)
        let left = time < 1.2
        let local = left ? time : time - 1.2
        let from = left ? Self.leftNode : Self.rightNode
        let to = left ? Self.leftEnd : Self.rightEnd
        if local < Self.travel {
            let progress = UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.4, y: 0), endControlPoint: UnitPoint(x: 0.2, y: 1))
                .value(at: local / Self.travel)
            dot = CGPoint(x: from.x + (to.x - from.x) * progress, y: from.y + (to.y - from.y) * progress)
            leftLit = left
            rightLit = !left
        } else if local < Self.travel + Self.fade {
            dot = to
            dotOpacity = 1 - (local - Self.travel) / Self.fade
        }
        lift = Self.northLift(at: local - Self.travel)
    }

    init(finale elapsed: TimeInterval) {
        lift = Self.northLift(at: elapsed)
    }

    static func northLift(at time: TimeInterval) -> CGFloat {
        if time < 0 || time >= rise + settle { return 0 }
        if time < rise {
            return 2 * UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.2, y: 0), endControlPoint: UnitPoint(x: 0, y: 1))
                .value(at: time / rise)
        }
        return 2 * (1 - UnitCurve.bezier(startControlPoint: UnitPoint(x: 0.3, y: 0), endControlPoint: UnitPoint(x: 0.2, y: 1))
            .value(at: (time - rise) / settle))
    }
}

extension View {
    func confirmTrash(_ entry: Binding<EntryView?>) -> some View {
        modifier(ConfirmTrash(entry: entry))
    }
}

private struct ConfirmTrash: ViewModifier {
    @Binding var entry: EntryView?
    @EnvironmentObject private var model: AppModel

    func body(content: Content) -> some View {
        content.alert(
            entry.map { "Move \(AccountText.title($0)) to Trash?" } ?? "",
            isPresented: Binding(get: { entry != nil }, set: { if !$0 { entry = nil } }),
            presenting: entry
        ) { entry in
            Button("Cancel", role: .cancel) {}
            Button("Move to Trash", role: .destructive) { model.trash(entry) }
        } message: { entry in
            let service = AccountText.service(entry)
            Text("Astra stops making codes for \(entry.label). If \(service) still asks for a code when you sign in, you could be locked out.\n\nTurn off two-step sign-in on \(service) first, or keep this account.")
        }
    }
}
