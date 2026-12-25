import AppKit
import HedgerowCore
import SwiftUI
import UniformTypeIdentifiers

struct PopoverView: View {
    @Bindable var state: AppState
    @Environment(\.openSettings) private var openSettings

    var body: some View {
        ZStack(alignment: .bottom) {
            VStack(spacing: 0) {
                headerSection
                dividerLine

                if let targetItem = state.allowlistTargetItem {
                    AllowlistSheetView(state: state, item: targetItem)
                } else if let verdict = state.activeScanVerdict {
                    ScanVerdictCard(state: state, verdict: verdict)
                } else if let selected = state.selectedBlockItem {
                    BlockInspectorView(state: state, item: selected)
                } else {
                    mainBodyContent
                }

                dividerLine
                footerSection
            }
            .frame(width: 340)
            .frame(maxHeight: 520)
            .background(BrandTheme.background)
            .foregroundStyle(BrandTheme.primaryInk)

            if let toast = state.toastMessage {
                Text(toast)
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(BrandTheme.background)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 6)
                    .background(Capsule().fill(BrandTheme.primaryInk))
                    .padding(.bottom, 48)
                    .transition(.opacity.combined(with: .move(edge: .bottom)))
            }
        }
        .animation(.easeOut(duration: 0.16), value: state.toastMessage)
        .onAppear {
            state.openSettingsHandler = {
                NSApp.activate(ignoringOtherApps: true)
                openSettings()
            }
            state.onPopoverOpened()
        }
        .onDisappear {
            state.onPopoverClosed()
        }
        .confirmationDialog(
            "Keep Hedgerow protection running?",
            isPresented: $state.showQuitPrompt,
            titleVisibility: .visible
        ) {
            Button("Keep Running in Background") {
                state.performQuit(keepDaemon: true)
            }
            Button("Keep & Remember") {
                state.performQuit(keepDaemon: true, remember: true)
            }
            Button("Stop Daemon and Quit", role: .destructive) {
                state.performQuit(keepDaemon: false)
            }
            Button("Stop & Remember", role: .destructive) {
                state.performQuit(keepDaemon: false, remember: true)
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("Keeping the proxy daemon active continues protecting pip, uv, and npm installs after quitting.")
        }
        .sheet(isPresented: $state.showBypassDetails) {
            bypassDetailSheet
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Circle()
                    .fill(statusDotColor)
                    .frame(width: 8, height: 8)

                Text(state.statusLabel)
                    .font(.system(size: 13.5, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(BrandTheme.primaryInk)

                Spacer(minLength: 4)

                if state.isDaemonRunning {
                    Menu {
                        if state.isPaused {
                            Button("Resume Protection") {
                                Task { await state.resumeProtection() }
                            }
                            Divider()
                        }
                        Button("Pause 15 minutes") {
                            Task { await state.pause(duration: "15m", label: "15 minutes") }
                        }
                        Button("Pause 1 hour") {
                            Task { await state.pause(duration: "1h", label: "1 hour") }
                        }
                        Button("Pause until 09:00") {
                            Task { await state.pause(duration: "until 09:00", label: "until 09:00") }
                        }
                        Divider()
                        Button("Stop until resumed", role: .destructive) {
                            Task { await state.toggleDaemon() }
                        }
                    } label: {
                        Text(state.isPaused ? "Paused" : "Pause")
                            .font(.system(size: 11.5, weight: .medium))
                            .foregroundStyle(BrandTheme.primaryInk)
                    }
                    .menuStyle(.borderlessButton)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .fill(BrandTheme.subtleSurface)
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .stroke(BrandTheme.border, lineWidth: 0.75)
                            )
                    )
                    .fixedSize()
                }

                if state.isBusy {
                    ProgressView()
                        .controlSize(.small)
                        .frame(width: 34)
                } else {
                    Toggle("", isOn: Binding(
                        get: { state.isDaemonRunning },
                        set: { _ in Task { await state.toggleDaemon() } }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.small)
                    .tint(BrandTheme.protected)
                    .disabled(!state.engineFound)
                    .accessibilityLabel("Protection daemon")
                }
            }

            HStack(spacing: 6) {
                Text(state.daemonAddressLabel)
                    .font(.system(size: 11, design: .monospaced))
                    .monospacedDigit()
                Text("|")
                    .foregroundStyle(BrandTheme.border)
                Text(state.osvShortLabel)
                    .font(.system(size: 11))
                    .monospacedDigit()
                Spacer()
                if let version = state.status?.version {
                    Text("v\(version)")
                        .font(.system(size: 10.5, design: .monospaced))
                        .foregroundStyle(BrandTheme.mutedInk.opacity(0.85))
                }
            }
            .foregroundStyle(BrandTheme.mutedInk)
        }
        .padding(.horizontal, 14)
        .padding(.vertical, 11)
        .background(BrandTheme.card)
    }

    private var statusDotColor: Color {
        if !state.engineFound || !state.isDaemonRunning { return BrandTheme.mutedInk }
        if state.isPaused { return BrandTheme.warningDot }
        if !state.attentionItems.isEmpty { return BrandTheme.warningDot }
        return BrandTheme.protected
    }

    // MARK: - Main Body

    private var mainBodyContent: some View {
        VStack(spacing: 0) {
            countersStrip
            dividerLine

            if !state.attentionItems.isEmpty {
                attentionSection
                dividerLine
            }

            activitySection
            dividerLine
            dropZoneSection
        }
    }

    // MARK: - Counter Filter Tiles (3 + 1)

    private var countersStrip: some View {
        let scanned = state.health?.totalScanned ?? 0
        let cached = state.health?.totalCached ?? 0
        let blocked = state.health?.totalBlocked ?? 0
        let held = state.health?.filteredMinAge ?? 0

        return VStack(spacing: 6) {
            HStack(spacing: 6) {
                counterTile(
                    title: "Scanned",
                    value: scanned,
                    filter: .scanned,
                    accent: BrandTheme.primaryInk
                )
                counterTile(
                    title: "Cached",
                    value: cached,
                    filter: .cached,
                    accent: BrandTheme.sageText
                )
                counterTile(
                    title: "Blocked",
                    value: blocked,
                    filter: .blocked,
                    accent: blocked > 0 ? BrandTheme.blocked : BrandTheme.mutedInk
                )
            }

            if held > 0 {
                HStack {
                    HStack(spacing: 5) {
                        Circle()
                            .fill(BrandTheme.warningDot)
                            .frame(width: 6, height: 6)
                        Text("Held (<min-age): \(held)")
                            .font(.system(size: 11, weight: .medium))
                            .monospacedDigit()
                            .foregroundStyle(BrandTheme.warningText)
                    }
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(
                        Capsule()
                            .fill(BrandTheme.warningDot.opacity(0.14))
                    )
                    Spacer()
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(BrandTheme.subtleSurface)
    }

    private func counterTile(title: String, value: Int, filter: ActivityFilter, accent: Color) -> some View {
        let isSelected = (state.activityFilter == filter)
        return Button {
            state.activityFilter = isSelected ? .all : filter
        } label: {
            VStack(spacing: 1) {
                Text("\(value)")
                    .font(.system(size: 15, weight: .semibold))
                    .monospacedDigit()
                    .foregroundStyle(accent)
                Text(title)
                    .font(.system(size: 10.5, weight: .medium))
                    .foregroundStyle(BrandTheme.mutedInk)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 7, style: .continuous)
                    .fill(isSelected ? BrandTheme.highlight : BrandTheme.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 7, style: .continuous)
                            .stroke(isSelected ? BrandTheme.herb.opacity(0.6) : BrandTheme.border, lineWidth: 0.75)
                    )
            )
        }
        .buttonStyle(.plain)
    }

    // MARK: - Conditional Attention Banner

    private var attentionSection: some View {
        VStack(spacing: 6) {
            ForEach(Array(state.attentionItems.prefix(2).enumerated()), id: \.offset) { _, item in
                HStack(spacing: 8) {
                    Circle()
                        .fill(BrandTheme.warningDot)
                        .frame(width: 7, height: 7)

                    Text(item.title)
                        .font(.system(size: 11.5, weight: .medium))
                        .foregroundStyle(BrandTheme.warningText)
                        .lineLimit(2)

                    Spacer(minLength: 4)

                    if item.kind == .staleOSV && state.isRefreshingOSV {
                        ProgressView().controlSize(.small)
                    } else {
                        Button(item.actionLabel) {
                            handleAttentionAction(item.kind)
                        }
                        .font(.system(size: 11, weight: .semibold))
                        .buttonStyle(.bordered)
                        .controlSize(.mini)
                    }
                }
            }
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 8)
        .background(BrandTheme.warningDot.opacity(0.11))
    }

    private func handleAttentionAction(_ kind: AppState.AttentionKind) {
        switch kind {
        case .staleOSV:
            Task { await state.refreshOSV() }
        case .bypassEnv:
            state.showBypassDetails = true
        case .daemonError:
            NSWorkspace.shared.open(HedgerowCLI.logFolderURL())
        }
    }

    // MARK: - Recent Activity Feed

    private var activitySection: some View {
        let items = Array(state.filteredActivity.prefix(10))
        return VStack(alignment: .leading, spacing: 0) {
            HStack {
                Text(state.activityFilter == .all ? "RECENT ACTIVITY" : "FILTERED: \(state.activityFilter.rawValue.uppercased())")
                    .font(.system(size: 10, weight: .semibold))
                    .tracking(0.6)
                    .foregroundStyle(BrandTheme.mutedInk)

                Spacer()

                if state.activityFilter != .all {
                    Button("Show All") {
                        state.activityFilter = .all
                    }
                    .font(.system(size: 10.5))
                    .buttonStyle(.plain)
                    .foregroundStyle(BrandTheme.sageText)
                }

                if !state.mergedActivity.isEmpty {
                    Button("Clear") {
                        state.clearActivityFeed()
                    }
                    .font(.system(size: 10.5))
                    .buttonStyle(.plain)
                    .foregroundStyle(BrandTheme.mutedInk)
                }
            }
            .padding(.horizontal, 14)
            .padding(.top, 9)
            .padding(.bottom, 5)

            if items.isEmpty {
                VStack(spacing: 6) {
                    Text(state.engineFound
                         ? "No installs yet. Run pip, uv, or npm in your terminal and activity will show up here."
                         : "hedgerow CLI is not installed yet. Open Settings or Setup Wizard to install it.")
                        .font(.system(size: 11.5))
                        .foregroundStyle(BrandTheme.mutedInk)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal, 20)
                        .padding(.vertical, 22)
                }
                .frame(maxWidth: .infinity)
            } else {
                ScrollView {
                    LazyVStack(spacing: 3) {
                        ForEach(items) { item in
                            activityRow(item)
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.bottom, 8)
                }
                .frame(maxHeight: 205)
            }
        }
    }

    private func activityRow(_ item: ActivityItem) -> some View {
        Button {
            if item.verdict.isBlocked {
                state.selectedBlockItem = item
            }
        } label: {
            HStack(spacing: 7) {
                Text(item.verdict.glyph)
                    .font(.system(size: 11, weight: .bold, design: .monospaced))
                    .foregroundStyle(colorForVerdict(item.verdict))
                    .frame(width: 14, height: 14)
                    .background(
                        RoundedRectangle(cornerRadius: 3.5, style: .continuous)
                            .fill(colorForVerdict(item.verdict).opacity(0.14))
                    )

                Text(item.artifact)
                    .font(.system(size: 11.5, design: .monospaced))
                    .foregroundStyle(BrandTheme.primaryInk)
                    .lineLimit(1)
                    .truncationMode(.middle)

                Spacer(minLength: 4)

                Text(item.ecosystemLabel)
                    .font(.system(size: 10, weight: .medium))
                    .foregroundStyle(BrandTheme.mutedInk)
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1.5)
                    .background(
                        RoundedRectangle(cornerRadius: 4, style: .continuous)
                            .fill(BrandTheme.subtleSurface)
                    )

                Text(TimestampHelper.relativeString(from: item.date, now: state.nowTick))
                    .font(.system(size: 10.5))
                    .monospacedDigit()
                    .foregroundStyle(BrandTheme.mutedInk)
                    .frame(minWidth: 40, alignment: .trailing)

                if item.verdict.isBlocked {
                    Image(systemName: "chevron.right")
                        .font(.system(size: 9, weight: .semibold))
                        .foregroundStyle(BrandTheme.mutedInk)
                } else {
                    Color.clear.frame(width: 7)
                }
            }
            .padding(.horizontal, 8)
            .padding(.vertical, 6)
            .background(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .fill(BrandTheme.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                            .stroke(BrandTheme.border.opacity(0.8), lineWidth: 0.5)
                    )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!item.verdict.isBlocked)
    }

    private func colorForVerdict(_ verdict: VerdictKind) -> Color {
        switch verdict {
        case .clean: return BrandTheme.protected
        case .cached: return BrandTheme.sageText
        case .flagged, .osv: return BrandTheme.blocked
        case .notVerified, .sizeCap, .disallowedUrl, .upstreamError: return BrandTheme.warningText
        case .run: return BrandTheme.mutedInk
        }
    }

    // MARK: - Drag and Drop Zone

    private var dropZoneSection: some View {
        HStack(spacing: 8) {
            if state.isScanningDrop {
                ProgressView().controlSize(.small)
                Text("Scanning dropped item...")
                    .font(.system(size: 11.5, weight: .medium))
                    .foregroundStyle(BrandTheme.primaryInk)
            } else {
                Image(systemName: "arrow.down.doc")
                    .font(.system(size: 12))
                    .foregroundStyle(state.ui.isDropTargeted ? BrandTheme.sageText : BrandTheme.mutedInk)
                Text("Drop a model, package, or folder here to scan")
                    .font(.system(size: 11))
                    .foregroundStyle(state.ui.isDropTargeted ? BrandTheme.primaryInk : BrandTheme.mutedInk)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .background(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(
                    state.ui.isDropTargeted ? BrandTheme.sageText : BrandTheme.border,
                    style: StrokeStyle(lineWidth: state.ui.isDropTargeted ? 1.5 : 1, dash: [4, 3])
                )
                .background(
                    RoundedRectangle(cornerRadius: 8, style: .continuous)
                        .fill(state.ui.isDropTargeted ? BrandTheme.highlight.opacity(0.6) : BrandTheme.subtleSurface.opacity(0.75))
                )
        )
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .onDrop(of: [.fileURL], isTargeted: $state.ui.isDropTargeted) { providers in
            guard let provider = providers.first else { return false }
            provider.loadItem(forTypeIdentifier: UTType.fileURL.identifier, options: nil) { item, _ in
                guard let data = item as? Data,
                      let url = URL(dataRepresentation: data, relativeTo: nil) else { return }
                Task { @MainActor in
                    state.handleDroppedURLs([url])
                }
            }
            return true
        }
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack(spacing: 6) {
            Button {
                state.pickAndAuditFolder()
            } label: {
                Label("Audit Folder", systemImage: "folder.badge.questionmark")
                    .font(.system(size: 11))
                    .labelStyle(.titleOnly)
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!state.engineFound)

            Button {
                Task { await state.refreshOSV() }
            } label: {
                if state.isRefreshingOSV {
                    ProgressView().controlSize(.mini)
                } else {
                    Text("Refresh OSV")
                        .font(.system(size: 11))
                }
            }
            .buttonStyle(.bordered)
            .controlSize(.small)
            .disabled(!state.engineFound || state.isRefreshingOSV)
            .help(state.osvShortLabel)

            Spacer()

            Button {
                NSApp.activate(ignoringOtherApps: true)
                openSettings()
            } label: {
                Image(systemName: "gearshape")
                    .font(.system(size: 12))
            }
            .buttonStyle(.plain)
            .foregroundStyle(BrandTheme.mutedInk)
            .help("Settings (Cmd+,)")
            .keyboardShortcut(",", modifiers: .command)

            Button {
                state.requestQuit()
            } label: {
                Image(systemName: "power")
                    .font(.system(size: 12))
            }
            .buttonStyle(.plain)
            .foregroundStyle(BrandTheme.mutedInk)
            .help("Quit Hedgerow (Cmd+Q)")
            .keyboardShortcut("q", modifiers: .command)
        }
        .padding(.horizontal, 12)
        .padding(.vertical, 9)
        .background(BrandTheme.card)
    }

    private var dividerLine: some View {
        Rectangle()
            .fill(BrandTheme.border)
            .frame(height: 0.75)
    }

    private var bypassDetailSheet: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Bypass Environment Variables")
                .font(.headline)
            Text("These variables can tell pip or uv to pull packages outside Hedgerow's local proxy.")
                .font(.caption)
                .foregroundStyle(.secondary)
            ForEach(state.status?.bypassEnv ?? [], id: \.self) { name in
                Text(name)
                    .font(.system(size: 12, design: .monospaced))
                    .padding(.horizontal, 8)
                    .padding(.vertical, 4)
                    .background(RoundedRectangle(cornerRadius: 6).fill(BrandTheme.subtleSurface))
            }
            HStack {
                Spacer()
                Button("Done") { state.showBypassDetails = false }
                    .keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 340)
    }
}

// MARK: - Inline Block Inspector

struct BlockInspectorView: View {
    @Bindable var state: AppState
    let item: ActivityItem

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button {
                    state.selectedBlockItem = nil
                } label: {
                    Label("Back", systemImage: "chevron.left")
                        .font(.system(size: 11.5, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(BrandTheme.sageText)

                Spacer()

                Text(item.verdict.badgeText)
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(item.verdict == .notVerified ? BrandTheme.warningText : BrandTheme.blocked)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(
                        Capsule()
                            .fill((item.verdict == .notVerified ? BrandTheme.warningDot : BrandTheme.blocked).opacity(0.15))
                    )
            }

            VStack(alignment: .leading, spacing: 4) {
                Text(item.artifact)
                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                    .foregroundStyle(BrandTheme.primaryInk)
                    .lineLimit(2)

                HStack(spacing: 6) {
                    Text(item.ecosystemLabel)
                    Text("|")
                        .foregroundStyle(BrandTheme.border)
                    Text(TimestampHelper.relativeString(from: item.date, now: state.nowTick))
                        .monospacedDigit()
                    if !item.sha256.isEmpty {
                        Text("|")
                            .foregroundStyle(BrandTheme.border)
                        Button("Copy SHA-256") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(item.sha256, forType: .string)
                            state.showToast("Copied SHA-256")
                        }
                        .buttonStyle(.plain)
                        .foregroundStyle(BrandTheme.sageText)
                    }
                }
                .font(.system(size: 11))
                .foregroundStyle(BrandTheme.mutedInk)
            }

            VStack(alignment: .leading, spacing: 5) {
                Text("Why it was blocked")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(BrandTheme.mutedInk)

                Text(HumanRuleTranslator.explain(verdict: item.verdict, rules: item.rules))
                    .font(.system(size: 12.5))
                    .foregroundStyle(BrandTheme.primaryInk)
                    .fixedSize(horizontal: false, vertical: true)
            }
            .padding(10)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(BrandTheme.card)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .stroke(BrandTheme.border, lineWidth: 0.75)
                    )
            )

            VStack(alignment: .leading, spacing: 4) {
                if let first = item.rules.first {
                    detailRow(label: "Rule", value: "\(first.ruleId) (\(first.severity))")
                    if let member = first.member, !member.isEmpty {
                        detailRow(label: "Member", value: member)
                    }
                }
                detailRow(label: "Action", value: "Blocked before bytes reached disk.")
            }

            HStack(spacing: 8) {
                Button("Keep Blocked") {
                    state.selectedBlockItem = nil
                }
                .buttonStyle(.bordered)
                .frame(maxWidth: .infinity)

                Button("Allow This Package...") {
                    state.allowlistTargetItem = item
                }
                .buttonStyle(.borderedProminent)
                .tint(BrandTheme.primaryInk)
                .disabled(item.rules.isEmpty)
                .frame(maxWidth: .infinity)
            }
        }
        .padding(14)
    }

    private func detailRow(label: String, value: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Text(label + ":")
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(BrandTheme.mutedInk)
                .frame(width: 52, alignment: .leading)
            Text(value)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(BrandTheme.primaryInk)
                .lineLimit(2)
        }
    }
}

// MARK: - Guided 2-Field Allowlist Sheet

struct AllowlistSheetView: View {
    @Bindable var state: AppState
    let item: ActivityItem

    var body: some View {
        let isAck = item.isCoverageGap
        let version = item.inferredVersion
        let pkg = item.inferredPackageName
        let ruleId = item.rules.first?.ruleId ?? "unknown"

        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Button {
                    state.allowlistTargetItem = nil
                } label: {
                    Label("Back", systemImage: "chevron.left")
                        .font(.system(size: 11.5, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(BrandTheme.sageText)

                Spacer()
                Text(isAck ? "HASH-PINNED ACK" : "ALLOW PACKAGE")
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(BrandTheme.mutedInk)
            }

            VStack(alignment: .leading, spacing: 2) {
                Text("\(pkg)  (\(ruleId))")
                    .font(.system(size: 12, weight: .semibold, design: .monospaced))
                Text(isAck ? "Coverage gaps require an exact SHA-256 acknowledgment." : "Choose how narrowly to allow this rule.")
                    .font(.system(size: 11))
                    .foregroundStyle(BrandTheme.mutedInk)
            }

            if isAck {
                HStack(spacing: 6) {
                    Image(systemName: "lock.fill")
                        .font(.system(size: 11))
                        .foregroundStyle(BrandTheme.warningText)
                    Text("Exact file hash (sha256: \(item.shortSha256)...)")
                        .font(.system(size: 11, design: .monospaced))
                }
                .padding(8)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 7, style: .continuous)
                        .fill(BrandTheme.card)
                        .overlay(RoundedRectangle(cornerRadius: 7).stroke(BrandTheme.border, lineWidth: 0.75))
                )
            } else {
                Picker("Scope", selection: $state.ui.allowScopeIsVersionOnly) {
                    if let version {
                        Text("This version only (\(version))").tag(true)
                    }
                    Text("All versions of \(pkg)").tag(false)
                }
                .pickerStyle(.radioGroup)
                .font(.system(size: 11.5))
                .onAppear {
                    state.ui.allowScopeIsVersionOnly = (version != nil)
                }
            }

            VStack(alignment: .leading, spacing: 4) {
                Text("Reason (required)")
                    .font(.system(size: 11, weight: .semibold))
                    .foregroundStyle(BrandTheme.mutedInk)
                TextField("Internal fixture reviewed by team", text: $state.ui.allowReason)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
            }

            HStack(spacing: 8) {
                Button("Cancel") {
                    state.ui.allowReason = ""
                    state.allowlistTargetItem = nil
                }
                .buttonStyle(.bordered)
                .frame(maxWidth: .infinity)

                let missingAckFields = isAck && ((version?.isEmpty ?? true) || item.sha256.isEmpty)
                Button(state.ui.allowIsSaving ? "Saving..." : "Save Allowlist Entry") {
                    state.ui.allowIsSaving = true
                    let enteredReason = state.ui.allowReason
                    let chosenVersion = isAck ? version : (state.ui.allowScopeIsVersionOnly ? version : nil)
                    Task {
                        let ok = await state.saveAllowlistEntry(
                            item: item,
                            scopeVersion: chosenVersion,
                            isHashPinnedAck: isAck,
                            reason: enteredReason
                        )
                        state.ui.allowIsSaving = false
                        if ok {
                            state.ui.allowReason = ""
                        }
                    }
                }
                .buttonStyle(.borderedProminent)
                .tint(BrandTheme.primaryInk)
                .disabled(
                    state.ui.allowReason.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
                    || state.ui.allowIsSaving
                    || missingAckFields
                )
                .frame(maxWidth: .infinity)
            }
        }
        .padding(14)
        .onAppear {
            state.ui.allowReason = ""
            state.ui.allowIsSaving = false
            state.ui.allowScopeIsVersionOnly = (version != nil)
        }
    }
}

// MARK: - Drag-and-Drop Scan Verdict Card

struct ScanVerdictCard: View {
    @Bindable var state: AppState
    let verdict: ScanVerdict

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Button {
                    state.activeScanVerdict = nil
                } label: {
                    Label("Back", systemImage: "chevron.left")
                        .font(.system(size: 11.5, weight: .medium))
                }
                .buttonStyle(.plain)
                .foregroundStyle(BrandTheme.sageText)

                Spacer()

                Text(verdict.verdict.badgeText)
                    .font(.system(size: 10, weight: .bold))
                    .foregroundStyle(verdictColor)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2.5)
                    .background(Capsule().fill(verdictColor.opacity(0.15)))
            }

            VStack(alignment: .leading, spacing: 3) {
                Text(verdict.url.lastPathComponent)
                    .font(.system(size: 12.5, weight: .semibold, design: .monospaced))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Text(verdict.summary)
                    .font(.system(size: 11.5))
                    .foregroundStyle(BrandTheme.mutedInk)
            }

            if !verdict.findings.isEmpty {
                ScrollView {
                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(verdict.findings.prefix(6)) { finding in
                            VStack(alignment: .leading, spacing: 2) {
                                HStack {
                                    Text(finding.ruleId)
                                        .font(.system(size: 10.5, weight: .semibold, design: .monospaced))
                                    Spacer()
                                    Text(finding.severity.uppercased())
                                        .font(.system(size: 9.5, weight: .bold))
                                        .foregroundStyle(BrandTheme.warningText)
                                }
                                Text(finding.message)
                                    .font(.system(size: 11))
                                    .foregroundStyle(BrandTheme.primaryInk)
                                    .lineLimit(3)
                            }
                            .padding(8)
                            .background(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(BrandTheme.card)
                                    .overlay(RoundedRectangle(cornerRadius: 6).stroke(BrandTheme.border, lineWidth: 0.5))
                            )
                        }
                    }
                }
                .frame(maxHeight: 170)
            }

            HStack(spacing: 8) {
                Button("Copy JSON") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(verdict.rawJSON, forType: .string)
                    state.showToast("Copied scan JSON")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Reveal in Finder") {
                    NSWorkspace.shared.activateFileViewerSelecting([verdict.url])
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                if verdict.sarifEligible {
                    Button("SARIF...") {
                        state.exportSARIF(for: verdict)
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }
        }
        .padding(14)
    }

    private var verdictColor: Color {
        switch verdict.verdict {
        case .clean: return BrandTheme.protected
        case .notVerified: return BrandTheme.warningText
        default: return BrandTheme.blocked
        }
    }
}
