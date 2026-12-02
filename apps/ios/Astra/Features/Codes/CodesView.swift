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
                    RowDivider()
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
            RowDivider()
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
                    RowDivider()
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
            RowDivider()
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
    var body: some View {
        ZStack {
            Path { path in
                path.move(to: CGPoint(x: 30, y: 96))
                path.addLine(to: CGPoint(x: 78, y: 62))
                path.move(to: CGPoint(x: 112, y: 62))
                path.addLine(to: CGPoint(x: 160, y: 96))
            }
            .stroke(Palette.borderControl, style: StrokeStyle(lineWidth: 1, dash: [3, 4]))
            Circle().fill(Palette.borderControl).frame(width: 6, height: 6).position(x: 30, y: 96)
            Circle().fill(Palette.borderControl).frame(width: 6, height: 6).position(x: 160, y: 96)
            Mark(size: 48).position(x: 95, y: 44)
        }
        .frame(width: 190, height: 120)
        .accessibilityHidden(true)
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
