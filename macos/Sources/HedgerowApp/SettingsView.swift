import AppKit
import HedgerowCore
import SwiftUI

struct SettingsView: View {
    @Bindable var state: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        TabView {
            ProtectionSettingsTab(state: state)
                .tabItem { Label("Protection", systemImage: "shield.lefthalf.filled") }

            ShellsSettingsTab(state: state)
                .tabItem { Label("Shells & Agents", systemImage: "terminal") }

            ActivityAllowlistTab(state: state)
                .tabItem { Label("Activity & Allowlist", systemImage: "list.bullet.rectangle") }

            DiagnosticsTab(state: state, reopenOnboarding: {
                if let handler = state.openOnboardingHandler {
                    handler()
                } else {
                    openWindow(id: "onboarding")
                    NSApp.activate(ignoringOtherApps: true)
                }
            })
            .tabItem { Label("Diagnostics", systemImage: "stethoscope") }
        }
        .frame(width: 560, height: 440)
        .background(BrandTheme.background)
        .foregroundStyle(BrandTheme.primaryInk)
        .task {
            await state.refreshAll()
        }
    }
}

// MARK: - Tab 1: Protection

private struct ProtectionSettingsTab: View {
    @Bindable var state: AppState

    private let minAgeOptions: [(label: String, value: String)] = [
        ("Off", ""),
        ("24h", "24h"),
        ("48h", "48h"),
        ("7d", "7d"),
        ("14d", "14d")
    ]

    var body: some View {
        Form {
            Section("Release-age hold") {
                Picker("Minimum package age", selection: Binding(
                    get: { state.config?.proxy.minAge ?? "" },
                    set: { val in Task { await state.updateConfig(key: "proxy.min_age", value: val) } }
                )) {
                    ForEach(minAgeOptions, id: \.value) { opt in
                        Text(opt.label).tag(opt.value)
                    }
                }
                .pickerStyle(.segmented)

                Text("Waits before allowing brand-new PyPI or npm releases, since most malware is reported quickly.")
                    .font(.caption)
                    .foregroundStyle(BrandTheme.mutedInk)
            }

            Section("Offline malware list (OSV)") {
                HStack {
                    osvBadge
                    if let age = state.status?.osv.ageSummary {
                        Text(age)
                            .font(.caption)
                            .monospacedDigit()
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                    Spacer()
                    Button(state.isRefreshingOSV ? "Refreshing..." : "Refresh Now") {
                        Task { await state.refreshOSV() }
                    }
                    .controlSize(.small)
                    .disabled(state.isRefreshingOSV || !state.engineFound)
                }

                if let counts = state.status?.osv.advisoryCounts, !counts.isEmpty {
                    Text(counts.joined(separator: "  |  "))
                        .font(.system(size: 11, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(BrandTheme.mutedInk)
                }

                Picker("Auto-refresh cadence", selection: $state.osvAutoRefreshCadence) {
                    Text("Daily").tag("daily")
                    Text("Weekly").tag("weekly")
                    Text("Manual").tag("manual")
                }
            }

            Section("Model load guard (Hayward)") {
                Picker("Mode", selection: Binding(
                    get: { state.config?.guardConfig.mode ?? "block" },
                    set: { val in Task { await state.updateConfig(key: "guard.mode", value: val) } }
                )) {
                    Text("Block").tag("block")
                    Text("Warn").tag("warn")
                }
                .pickerStyle(.segmented)

                Picker("Severity threshold", selection: Binding(
                    get: { state.config?.guardConfig.failOn ?? "high" },
                    set: { val in Task { await state.updateConfig(key: "guard.fail_on", value: val) } }
                )) {
                    Text("Critical").tag("critical")
                    Text("High").tag("high")
                    Text("Medium").tag("medium")
                    Text("Low").tag("low")
                }

                Toggle("Vet Hugging Face remote Python code", isOn: Binding(
                    get: { state.config?.guardConfig.vetRemoteCode ?? false },
                    set: { val in Task { await state.updateConfig(key: "guard.vet_remote_code", value: val ? "true" : "false") } }
                ))

                VStack(alignment: .leading, spacing: 6) {
                    Text("Trusted Hugging Face repos")
                        .font(.caption)
                        .foregroundStyle(BrandTheme.mutedInk)
                    let repos = state.config?.guardConfig.remoteCode ?? []
                    if !repos.isEmpty {
                        ForEach(repos, id: \.self) { repo in
                            HStack {
                                Text(repo)
                                    .font(.system(size: 11, design: .monospaced))
                                Spacer()
                                Button("Remove") {
                                    let updated = repos.filter { $0 != repo }.joined(separator: ",")
                                    Task { await state.updateConfig(key: "guard.remote_code", value: updated) }
                                }
                                .controlSize(.mini)
                            }
                        }
                    }
                    HStack {
                        TextField("org/model-name", text: $state.ui.settingsNewRepoID)
                            .textFieldStyle(.roundedBorder)
                            .font(.system(size: 11.5, design: .monospaced))
                        Button("Add") {
                            let trimmed = state.ui.settingsNewRepoID.trimmingCharacters(in: .whitespacesAndNewlines)
                            guard !trimmed.isEmpty else { return }
                            let updated = (repos + [trimmed]).joined(separator: ",")
                            state.ui.settingsNewRepoID = ""
                            Task { await state.updateConfig(key: "guard.remote_code", value: updated) }
                        }
                        .controlSize(.small)
                    }
                }
            }

            Section("Cache and startup") {
                HStack {
                    if let cache = state.cacheStatus {
                        Text("\(cache.files) files  |  \(TimestampHelper.byteCountString(cache.bytes))")
                            .font(.system(size: 12, design: .monospaced))
                            .monospacedDigit()
                    } else {
                        Text("Cache status unavailable")
                            .font(.caption)
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                    Spacer()
                    Button("Clear Cache") {
                        Task { await state.clearCache() }
                    }
                    .controlSize(.small)
                }

                Toggle("Start Hedgerow at login", isOn: Binding(
                    get: { state.launchAtLoginEnabled },
                    set: { val in state.setLaunchAtLogin(val) }
                ))

                Toggle("Stop daemon when quitting app", isOn: Binding(
                    get: { !state.keepDaemonOnQuit },
                    set: { stop in
                        state.keepDaemonOnQuit = !stop
                        state.askBeforeQuit = false
                    }
                ))
            }
        }
        .formStyle(.grouped)
        .scrollContentBackground(.hidden)
    }

    private var osvBadge: some View {
        let status = state.status?.osv.status ?? "unknown"
        let color: Color = status == "fresh" || (state.status?.osv.ok ?? false)
            ? BrandTheme.protected
            : (status == "missing" ? BrandTheme.blocked : BrandTheme.warningText)
        return Text(status.capitalized)
            .font(.system(size: 10.5, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.15)))
    }
}

// MARK: - Tab 2: Shells & Agents

private struct ShellsSettingsTab: View {
    @Bindable var state: AppState

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 12) {
                ForEach(state.shellTargets) { target in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            VStack(alignment: .leading, spacing: 2) {
                                HStack(spacing: 6) {
                                    Text(target.name)
                                        .font(.system(size: 13, weight: .semibold))
                                    statusPill(target.status)
                                }
                                Text(target.path)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(BrandTheme.mutedInk)
                            }
                            Spacer()
                            if target.installed {
                                Button("Preview Diff") {
                                    if state.ui.settingsExpandedPreviewId == target.id {
                                        state.ui.settingsExpandedPreviewId = nil
                                    } else {
                                        state.ui.settingsExpandedPreviewId = target.id
                                        Task { await state.previewShellDiff(targetId: target.id) }
                                    }
                                }
                                .buttonStyle(.bordered)
                                .controlSize(.small)

                                Button(target.status == "connected" ? "Disconnect" : "Connect") {
                                    Task { await state.toggleShellConnection(target: target) }
                                }
                                .buttonStyle(.borderedProminent)
                                .tint(target.status == "connected" ? BrandTheme.mutedInk : BrandTheme.primaryInk)
                                .controlSize(.small)
                            }
                        }

                        if state.ui.settingsExpandedPreviewId == target.id, let diff = state.shellDiffPreviews[target.id] {
                            Text(diff)
                                .font(.system(size: 10.5, design: .monospaced))
                                .padding(8)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .background(RoundedRectangle(cornerRadius: 6).fill(BrandTheme.subtleSurface))
                        }
                    }
                    .padding(12)
                    .background(
                        RoundedRectangle(cornerRadius: 9, style: .continuous)
                            .fill(BrandTheme.card)
                            .overlay(RoundedRectangle(cornerRadius: 9).stroke(BrandTheme.border, lineWidth: 0.75))
                    )
                }

                // IDE Extension scan
                VStack(alignment: .leading, spacing: 8) {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("IDE Extensions")
                                .font(.system(size: 13, weight: .semibold))
                            Text("Scans installed VS Code, Cursor, and Windsurf extensions offline.")
                                .font(.system(size: 11))
                                .foregroundStyle(BrandTheme.mutedInk)
                        }
                        Spacer()
                        Button(state.isScanningIDE ? "Scanning..." : "Scan IDE Extensions") {
                            Task { await state.scanIDEExtensions() }
                        }
                        .buttonStyle(.bordered)
                        .controlSize(.small)
                        .disabled(state.isScanningIDE || !state.engineFound)
                    }

                    ForEach(state.ideExtensionReports) { report in
                        HStack {
                            Text(report.url.deletingLastPathComponent().lastPathComponent)
                                .font(.system(size: 11.5, weight: .medium))
                            Spacer()
                            Text(report.findings.isEmpty ? "Clean" : "\(report.findings.count) findings")
                                .font(.system(size: 11, design: .monospaced))
                                .foregroundStyle(report.findings.isEmpty ? BrandTheme.protected : BrandTheme.warningText)
                        }
                    }
                }
                .padding(12)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(BrandTheme.card)
                        .overlay(RoundedRectangle(cornerRadius: 9).stroke(BrandTheme.border, lineWidth: 0.75))
                )

                // Bypass detector
                VStack(alignment: .leading, spacing: 6) {
                    Text("Bypass Environment Detector")
                        .font(.system(size: 13, weight: .semibold))
                    let vars = state.status?.bypassEnv ?? []
                    if vars.isEmpty {
                        Text("No bypass variables detected (PIP_EXTRA_INDEX_URL, UV_EXTRA_INDEX_URL, PIP_FIND_LINKS, UV_FIND_LINKS, UV_INDEX).")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.protected)
                    } else {
                        ForEach(vars, id: \.self) { name in
                            VStack(alignment: .leading, spacing: 2) {
                                Text(name)
                                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                    .foregroundStyle(BrandTheme.warningText)
                                Text("Directs package managers to an extra index outside the local Hedgerow proxy.")
                                    .font(.system(size: 11))
                                    .foregroundStyle(BrandTheme.mutedInk)
                            }
                        }
                    }
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(BrandTheme.card)
                        .overlay(RoundedRectangle(cornerRadius: 9).stroke(BrandTheme.border, lineWidth: 0.75))
                )
            }
            .padding(16)
        }
    }

    private func statusPill(_ status: String) -> some View {
        let label: String
        let color: Color
        switch status {
        case "connected":
            label = "Connected"
            color = BrandTheme.protected
        case "outdated":
            label = "Outdated hook"
            color = BrandTheme.warningText
        case "unavailable":
            label = "Not found"
            color = BrandTheme.mutedInk
        default:
            label = "Not connected"
            color = BrandTheme.mutedInk
        }
        return Text(label)
            .font(.system(size: 10, weight: .semibold))
            .foregroundStyle(color)
            .padding(.horizontal, 6)
            .padding(.vertical, 2)
            .background(Capsule().fill(color.opacity(0.14)))
    }
}

// MARK: - Tab 3: Activity & Allowlist

private struct ActivityAllowlistTab: View {
    @Bindable var state: AppState

    var body: some View {
        VStack(spacing: 10) {
            Picker("Section", selection: $state.ui.settingsSubtab) {
                Text("Activity").tag(0)
                Text("Allowlist (\(state.allowList.allow.count + state.allowList.acknowledgeUnverified.count))").tag(1)
            }
            .pickerStyle(.segmented)
            .padding(.horizontal, 16)
            .padding(.top, 12)

            if state.ui.settingsSubtab == 0 {
                activityHistoryView
            } else {
                allowlistView
            }
        }
    }

    private var activityHistoryView: some View {
        let filtered = state.mergedActivity.filter { item in
            if state.ui.settingsBlockedOnly && !item.verdict.isBlocked { return false }
            if state.ui.settingsSearchText.isEmpty { return true }
            let q = state.ui.settingsSearchText.lowercased()
            return item.artifact.lowercased().contains(q)
                || item.ecosystemLabel.lowercased().contains(q)
                || item.rules.contains(where: { $0.ruleId.lowercased().contains(q) })
        }

        return VStack(spacing: 8) {
            HStack(spacing: 8) {
                TextField("Search packages or rules", text: $state.ui.settingsSearchText)
                    .textFieldStyle(.roundedBorder)
                    .font(.system(size: 12))
                Toggle("Blocked only", isOn: $state.ui.settingsBlockedOnly)
                    .font(.system(size: 11.5))
                Menu("Export") {
                    Button("Export JSON...") { state.exportActivity(asCSV: false) }
                    Button("Export CSV...") { state.exportActivity(asCSV: true) }
                }
                .menuStyle(.borderedButton)
                .controlSize(.small)
                .fixedSize()
            }
            .padding(.horizontal, 16)

            List(filtered) { item in
                HStack(spacing: 8) {
                    Text(item.verdict.badgeText)
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(item.verdict.isBlocked ? BrandTheme.blocked : BrandTheme.protected)
                        .frame(width: 78, alignment: .leading)
                    Text(item.artifact)
                        .font(.system(size: 11.5, design: .monospaced))
                        .lineLimit(1)
                    Spacer()
                    Text(item.ecosystemLabel)
                        .font(.system(size: 10.5))
                        .foregroundStyle(BrandTheme.mutedInk)
                    Text(TimestampHelper.relativeString(from: item.date, now: state.nowTick))
                        .font(.system(size: 10.5))
                        .monospacedDigit()
                        .foregroundStyle(BrandTheme.mutedInk)
                        .frame(width: 48, alignment: .trailing)
                }
            }
            .listStyle(.inset)
        }
    }

    private var allowlistView: some View {
        List {
            if state.allowList.allow.isEmpty && state.allowList.acknowledgeUnverified.isEmpty {
                Text("No allowlist entries configured.")
                    .font(.system(size: 12))
                    .foregroundStyle(BrandTheme.mutedInk)
            }

            ForEach(state.allowList.allow) { entry in
                HStack(alignment: .top, spacing: 10) {
                    Text("Allow")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(BrandTheme.sageText)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(BrandTheme.sageText.opacity(0.15)))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(entry.package)  \(entry.version ?? "*")  (\(entry.rule))")
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        Text(entry.reason)
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                    Spacer()
                    Button("Revoke") {
                        Task { await state.revokeAllowEntry(entry) }
                    }
                    .controlSize(.mini)
                }
                .padding(.vertical, 2)
            }

            ForEach(state.allowList.acknowledgeUnverified) { entry in
                HStack(alignment: .top, spacing: 10) {
                    Text("Hash-pinned Ack")
                        .font(.system(size: 9.5, weight: .bold))
                        .foregroundStyle(BrandTheme.warningText)
                        .padding(.horizontal, 6)
                        .padding(.vertical, 2)
                        .background(Capsule().fill(BrandTheme.warningDot.opacity(0.15)))
                    VStack(alignment: .leading, spacing: 2) {
                        Text("\(entry.package)  \(entry.version)  (\(entry.rule))")
                            .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                        Text("sha256: \(String(entry.sha256.prefix(12)))  |  \(entry.reason)")
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                    Spacer()
                    Button("Revoke") {
                        Task { await state.revokeAckEntry(entry) }
                    }
                    .controlSize(.mini)
                }
                .padding(.vertical, 2)
            }
        }
        .listStyle(.inset)
    }
}

// MARK: - Tab 4: Diagnostics

private struct DiagnosticsTab: View {
    @Bindable var state: AppState
    let reopenOnboarding: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Button(state.isRunningDoctor ? "Running..." : "Run Doctor") {
                    Task { await state.runDoctor() }
                }
                .buttonStyle(.borderedProminent)
                .tint(BrandTheme.primaryInk)
                .controlSize(.small)
                .disabled(state.isRunningDoctor || !state.engineFound)

                Button("Open Log Folder") {
                    NSWorkspace.shared.open(HedgerowCLI.logFolderURL())
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button("Copy Sanitized Diagnostics") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(state.sanitizedDiagnosticsText(), forType: .string)
                    state.showToast("Copied sanitized diagnostics")
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Spacer()

                Button("Re-open Setup Wizard") {
                    reopenOnboarding()
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
            }
            .padding(.horizontal, 16)
            .padding(.top, 14)

            if let report = state.doctorReport {
                ScrollView {
                    VStack(spacing: 7) {
                        ForEach(report.checks) { check in
                            HStack(alignment: .top, spacing: 10) {
                                Text(check.status.uppercased())
                                    .font(.system(size: 9.5, weight: .bold, design: .monospaced))
                                    .foregroundStyle(colorForDoctorStatus(check.status))
                                    .frame(width: 48, alignment: .leading)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(check.displayName)
                                        .font(.system(size: 12, weight: .semibold))
                                    Text(check.detail)
                                        .font(.system(size: 11, design: .monospaced))
                                        .foregroundStyle(BrandTheme.mutedInk)
                                }
                                Spacer()
                            }
                            .padding(10)
                            .background(
                                RoundedRectangle(cornerRadius: 8, style: .continuous)
                                    .fill(BrandTheme.card)
                                    .overlay(RoundedRectangle(cornerRadius: 8).stroke(BrandTheme.border, lineWidth: 0.75))
                            )
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.bottom, 14)
                }
            } else {
                Text("Click Run Doctor to verify proxy self-test, Hayward detection, OSV snapshot, and environment.")
                    .font(.system(size: 12))
                    .foregroundStyle(BrandTheme.mutedInk)
                    .padding(16)
                Spacer()
            }
        }
        .task {
            if state.doctorReport == nil && state.engineFound {
                await state.runDoctor()
            }
        }
    }

    private func colorForDoctorStatus(_ status: String) -> Color {
        switch status.lowercased() {
        case "ok", "pass": return BrandTheme.protected
        case "warn", "warning": return BrandTheme.warningText
        default: return BrandTheme.blocked
        }
    }
}
