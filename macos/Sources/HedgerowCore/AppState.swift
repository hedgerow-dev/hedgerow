import AppKit
import Foundation
import Observation
import ServiceManagement
import UserNotifications

@MainActor
@Observable
public final class UIState {
    public var isDropTargeted: Bool = false

    // Allowlist sheet
    public var allowScopeIsVersionOnly: Bool = true
    public var allowReason: String = ""
    public var allowIsSaving: Bool = false

    // Onboarding wizard
    public var onboardingStep: Int = 1
    public var onboardingStartDaemon: Bool = true
    public var onboardingLaunchAtLogin: Bool = true
    public var onboardingRefreshOSV: Bool = true
    public var onboardingSelectedTargets: Set<String> = []
    public var onboardingExpandedPreviewId: String?
    public var onboardingIsApplying: Bool = false

    // Settings window
    public var settingsNewRepoID: String = ""
    public var settingsExpandedPreviewId: String?
    public var settingsSubtab: Int = 0
    public var settingsSearchText: String = ""
    public var settingsBlockedOnly: Bool = false

    public init() {}
}

@MainActor
@Observable
public final class AppState {
    public static var isRunningInAppBundle: Bool {
        Bundle.main.bundleIdentifier != nil && Bundle.main.bundleURL.pathExtension == "app"
    }

    public let cli = HedgerowCLI()
    public var ui = UIState()

    // Engine & status
    public var engineFound: Bool = HedgerowCLI.findHedgerowBinary() != nil
    public var uvAvailable: Bool = HedgerowCLI.findUvBinary() != nil
    public var status: HedgerowStatus?
    public var health: HealthzResponse?
    public var doctorReport: DoctorReport?
    public var config: HedgerowConfig?
    public var cacheStatus: CacheStatus?
    public var allowList: AllowListResponse = AllowListResponse(allow: [], acknowledgeUnverified: [])
    public var shellTargets: [ShellTarget] = []
    public var shellDiffPreviews: [String: String] = [:]
    public var ideExtensionReports: [ScanVerdict] = []

    // Activity & live events
    public var liveEvents: [ProxyEvent] = []
    public var auditEntries: [AuditLogEntry] = []
    public var lastEventSeq: Int = 0
    public var hasCompletedInitialEventPoll: Bool = false
    public var activityFilter: ActivityFilter = .all
    public var clearedBeforeDate: Date?

    // UI navigation & popups
    public var isPopoverVisible: Bool = false
    public var isBusy: Bool = false
    public var isRefreshingOSV: Bool = false
    public var isScanningDrop: Bool = false
    public var isInstallingEngine: Bool = false
    public var isRunningDoctor: Bool = false
    public var isScanningIDE: Bool = false
    public var lastError: String?
    public var toastMessage: String?
    public var selectedBlockItem: ActivityItem?
    public var allowlistTargetItem: ActivityItem?
    public var activeScanVerdict: ScanVerdict?
    public var auditReportVerdict: ScanVerdict?
    public var unreadBlockCount: Int = 0
    public var showQuitPrompt: Bool = false
    public var showBypassDetails: Bool = false

    // Preferences (persisted in UserDefaults)
    public var hasCompletedOnboarding: Bool {
        didSet { UserDefaults.standard.set(hasCompletedOnboarding, forKey: Keys.hasCompletedOnboarding) }
    }
    public var keepDaemonOnQuit: Bool {
        didSet { UserDefaults.standard.set(keepDaemonOnQuit, forKey: Keys.keepDaemonOnQuit) }
    }
    public var askBeforeQuit: Bool {
        didSet { UserDefaults.standard.set(askBeforeQuit, forKey: Keys.askBeforeQuit) }
    }
    public var osvAutoRefreshCadence: String {
        didSet { UserDefaults.standard.set(osvAutoRefreshCadence, forKey: Keys.osvCadence) }
    }
    public var launchAtLoginEnabled: Bool = false

    // Window opening closures set by root SwiftUI views
    public var openOnboardingHandler: (() -> Void)?
    public var openAuditReportHandler: (() -> Void)?
    public var openSettingsHandler: (() -> Void)?

    // Polling tasks & ordering
    private var pollTask: Task<Void, Never>?
    private var countdownTask: Task<Void, Never>?
    private var toastTask: Task<Void, Never>?
    private var localPausedUntilDate: Date?
    private var statusRequestSeq: Int = 0
    private var lastAppliedStatusSeq: Int = 0
    private var lastFullStatusPollAt: Date = .distantPast
    public var nowTick: Date = Date()

    private enum Keys {
        static let hasCompletedOnboarding = "dev.hedgerow.hasCompletedOnboarding"
        static let keepDaemonOnQuit = "dev.hedgerow.keepDaemonOnQuit"
        static let askBeforeQuit = "dev.hedgerow.askBeforeQuit"
        static let osvCadence = "dev.hedgerow.osvCadence"
    }

    public init() {
        let defaults = UserDefaults.standard
        defaults.register(defaults: [
            Keys.hasCompletedOnboarding: false,
            Keys.keepDaemonOnQuit: true,
            Keys.askBeforeQuit: true,
            Keys.osvCadence: "daily"
        ])
        self.hasCompletedOnboarding = defaults.bool(forKey: Keys.hasCompletedOnboarding)
        self.keepDaemonOnQuit = defaults.bool(forKey: Keys.keepDaemonOnQuit)
        self.askBeforeQuit = defaults.bool(forKey: Keys.askBeforeQuit)
        self.osvAutoRefreshCadence = defaults.string(forKey: Keys.osvCadence) ?? "daily"

        if Self.isRunningInAppBundle {
            self.launchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)
        }
    }

    // MARK: - Derived State

    public var isDaemonRunning: Bool {
        status?.daemon.running ?? false
    }

    public var isPaused: Bool {
        if let until = effectivePausedUntil, until > nowTick {
            return true
        }
        return status?.daemon.paused ?? false
    }

    var effectivePausedUntil: Date? {
        if let iso = status?.daemon.pausedUntil, let parsed = TimestampHelper.parse(iso) {
            return parsed
        }
        return localPausedUntilDate
    }

    var pauseRemainingSeconds: Int {
        if let until = effectivePausedUntil {
            return max(0, Int(until.timeIntervalSince(nowTick)))
        }
        return max(0, status?.daemon.pauseRemainingSeconds ?? 0)
    }

    public var pauseCountdownShort: String {
        let secs = pauseRemainingSeconds
        if secs <= 0 { return "0m" }
        let hours = secs / 3600
        let mins = (secs % 3600) / 60
        if hours > 0 {
            return "\(hours)h\(mins > 0 ? "\(mins)m" : "")"
        }
        if mins >= 1 {
            return "\(mins)m"
        }
        return "\(secs)s"
    }

    var pauseMinutesLeft: Int {
        max(1, (pauseRemainingSeconds + 59) / 60)
    }

    public var attentionItems: [(title: String, actionLabel: String, kind: AttentionKind)] {
        var items: [(String, String, AttentionKind)] = []
        if let err = lastError, !err.isEmpty {
            items.append((err, "View Logs", .daemonError))
        }
        if let status {
            if !status.osv.ok {
                let age = status.osv.ageSummary
                let label: String
                if status.osv.status == "missing" {
                    label = "OSV malware list missing"
                } else if let age {
                    label = "OSV list is \(age)"
                } else {
                    label = "OSV list is \(status.osv.status)"
                }
                items.append((label, "Refresh", .staleOSV))
            }
            if !status.bypassEnv.isEmpty {
                let first = status.bypassEnv[0]
                let extra = status.bypassEnv.count > 1 ? " (+\(status.bypassEnv.count - 1))" : ""
                items.append(("\(first) set\(extra)", "Details", .bypassEnv))
            }
        }
        return items
    }

    public enum AttentionKind {
        case staleOSV
        case bypassEnv
        case daemonError
    }

    public var menuBarVisualState: MenuBarVisualState {
        if unreadBlockCount > 0 {
            return .unreadBlock(count: unreadBlockCount)
        }
        if !engineFound || !isDaemonRunning {
            return .stopped
        }
        if isPaused {
            return .paused(minutesLeft: pauseMinutesLeft)
        }
        if !attentionItems.isEmpty {
            return .attention
        }
        return .protected
    }

    public var statusLabel: String {
        if !engineFound { return "CLI Missing" }
        if isBusy && !isDaemonRunning { return "Starting..." }
        if !isDaemonRunning { return "Stopped" }
        if isPaused { return "Paused (\(pauseCountdownShort) left)" }
        return "Protected"
    }

    public var daemonAddressLabel: String {
        guard let urlStr = status?.daemon.url, let url = URL(string: urlStr), let host = url.host else {
            let port = config?.proxy.port ?? 8787
            return "127.0.0.1:\(port)"
        }
        let port = url.port ?? 8787
        return "\(host):\(port)"
    }

    public var osvShortLabel: String {
        guard let osv = status?.osv else { return "OSV: unknown" }
        if osv.status == "missing" { return "OSV: missing" }
        if let age = osv.ageSummary {
            return "OSV: \(age.replacingOccurrences(of: " days ago", with: "d").replacingOccurrences(of: " hours ago", with: "h"))"
        }
        return "OSV: \(osv.status)"
    }

    public var mergedActivity: [ActivityItem] {
        var result: [ActivityItem] = []
        var liveKeys = Set<String>()

        for ev in liveEvents.reversed() {
            let parsed = TimestampHelper.parse(ev.ts)
            let item = ActivityItem(
                id: ev.id,
                ts: ev.ts,
                date: parsed,
                ecosystem: ev.ecosystem,
                artifact: ev.artifact,
                sha256: ev.sha256,
                verdict: VerdictKind(raw: ev.verdict),
                rules: ev.rules,
                fromLiveDaemon: true,
                commandSummary: nil
            )
            result.append(item)
            if !ev.sha256.isEmpty {
                liveKeys.insert("\(ev.artifact)|\(ev.sha256.prefix(12))")
            }
        }

        for entry in auditEntries.reversed() {
            let parsed = TimestampHelper.parse(entry.ts)
            if let blocks = entry.blocks, !blocks.isEmpty {
                for (idx, block) in blocks.enumerated() {
                    let key = "\(block.artifact)|\(block.sha256.prefix(12))"
                    if !block.sha256.isEmpty && liveKeys.contains(key) {
                        continue
                    }
                    let rules = block.ruleIds.map {
                        EventRule(ruleId: $0, severity: "high", member: nil, message: nil)
                    }
                    result.append(
                        ActivityItem(
                            id: "audit-block-\(entry.ts)-\(idx)-\(block.artifact)",
                            ts: entry.ts,
                            date: parsed,
                            ecosystem: block.ecosystem,
                            artifact: block.artifact,
                            sha256: block.sha256,
                            verdict: VerdictKind(raw: block.verdict),
                            rules: rules,
                            fromLiveDaemon: false,
                            commandSummary: entry.cmd
                        )
                    )
                }
            } else {
                let blockedCount = entry.totalBlocked
                let cleanCount = entry.counts["clean_scans"] ?? 0
                let cachedCount = entry.counts["clean_cache_hits"] ?? 0
                if blockedCount > 0 || cleanCount > 0 || cachedCount > 0 {
                    let verdict: VerdictKind = blockedCount > 0 ? .flagged : (cleanCount > 0 ? .clean : .cached)
                    let label: String
                    if blockedCount > 0 {
                        label = "\(entry.cmd) (\(blockedCount) blocked)"
                    } else if cleanCount > 0 {
                        label = "\(entry.cmd) (\(cleanCount) scanned)"
                    } else {
                        label = "\(entry.cmd) (\(cachedCount) cached)"
                    }
                    result.append(
                        ActivityItem(
                            id: "audit-run-\(entry.ts)-\(entry.cmd)-\(entry.exitCode)",
                            ts: entry.ts,
                            date: parsed,
                            ecosystem: "cli",
                            artifact: label,
                            sha256: "",
                            verdict: verdict,
                            rules: [],
                            fromLiveDaemon: false,
                            commandSummary: entry.cmd
                        )
                    )
                }
            }
        }

        if let cutoff = clearedBeforeDate {
            result = result.filter { item in
                guard let date = item.date else { return false }
                return date > cutoff
            }
        }

        result.sort { ($0.date ?? .distantPast) > ($1.date ?? .distantPast) }
        return result
    }

    public var filteredActivity: [ActivityItem] {
        switch activityFilter {
        case .all:
            return mergedActivity
        case .scanned:
            return mergedActivity.filter { $0.verdict == .clean || $0.verdict.isBlocked }
        case .cached:
            return mergedActivity.filter { $0.verdict.isCached }
        case .blocked:
            return mergedActivity.filter { $0.verdict.isBlocked }
        }
    }

    // MARK: - Lifecycle & Polling

    public func start() {
        engineFound = HedgerowCLI.findHedgerowBinary() != nil
        uvAvailable = HedgerowCLI.findUvBinary() != nil

        if Self.isRunningInAppBundle {
            requestNotificationPermissionIfNeeded()
        }

        Task {
            await refreshAll()
            if !hasCompletedOnboarding {
                openOnboardingHandler?()
            }
        }

        startPollingLoop()
        startCountdownTimer()
    }

    func stop() {
        pollTask?.cancel()
        pollTask = nil
        countdownTask?.cancel()
        countdownTask = nil
    }

    public func onPopoverOpened() {
        isPopoverVisible = true
        unreadBlockCount = 0
        Task {
            await refreshStatusAndEvents()
        }
    }

    public func onPopoverClosed() {
        isPopoverVisible = false
    }

    private func startPollingLoop() {
        pollTask?.cancel()
        pollTask = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let interval: TimeInterval
                if self.isDaemonRunning && self.isPopoverVisible {
                    interval = 2.0
                } else if self.isDaemonRunning {
                    interval = 5.0
                } else {
                    interval = 15.0
                }

                try? await Task.sleep(for: .seconds(interval))
                guard !Task.isCancelled else { return }
                await self.pollTick()
            }
        }
    }

    private func pollTick() async {
        guard engineFound else { return }
        if isDaemonRunning,
           let url = status?.daemon.url,
           Date().timeIntervalSince(lastFullStatusPollAt) < 15.0 {
            do {
                let h = try await cli.fetchHealthz(baseURL: url)
                health = h
                let evResp = try await cli.fetchEvents(baseURL: url, since: lastEventSeq)
                handleIncomingEvents(evResp)
                return
            } catch {
                // Fall back to full status poll on loopback error.
            }
        }
        await refreshStatusAndEvents()
    }

    private func startCountdownTimer() {
        countdownTask?.cancel()
        countdownTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(1))
                guard let self else { return }
                self.nowTick = Date()
                if let until = self.localPausedUntilDate, until <= self.nowTick {
                    self.localPausedUntilDate = nil
                    await self.refreshStatusAndEvents()
                }
            }
        }
    }

    public func refreshAll() async {
        engineFound = HedgerowCLI.findHedgerowBinary() != nil
        uvAvailable = HedgerowCLI.findUvBinary() != nil
        guard engineFound else { return }

        await refreshStatusAndEvents()
        async let logTask = try? cli.log()
        async let configTask = try? cli.configShow()
        async let cacheTask = try? cli.cacheStatus()
        async let shellTask = try? cli.shellStatus()

        if let logs = await logTask { auditEntries = logs }
        if let cfg = await configTask { config = cfg }
        if let cache = await cacheTask { cacheStatus = cache }
        if let shells = await shellTask { shellTargets = shells }
        if let list = try? await cli.allowList(allowlistPath: config?.proxy.allowlist) { allowList = list }
    }

    func refreshStatusAndEvents() async {
        engineFound = HedgerowCLI.findHedgerowBinary() != nil
        guard engineFound else { return }

        statusRequestSeq += 1
        let reqSeq = statusRequestSeq

        do {
            let newStatus = try await cli.status()
            guard reqSeq >= lastAppliedStatusSeq else { return }
            lastAppliedStatusSeq = reqSeq
            lastFullStatusPollAt = Date()

            let wasRunning = status?.daemon.running ?? false
            status = newStatus
            lastError = nil

            if newStatus.daemon.running {
                if let pausedISO = newStatus.daemon.pausedUntil, let parsed = TimestampHelper.parse(pausedISO) {
                    localPausedUntilDate = parsed
                } else if !newStatus.daemon.paused {
                    localPausedUntilDate = nil
                }

                if let url = newStatus.daemon.url {
                    if let h = try? await cli.fetchHealthz(baseURL: url) {
                        health = h
                    } else if let fallbackHealth = newStatus.daemon.health {
                        health = fallbackHealth
                    }

                    if let evResp = try? await cli.fetchEvents(baseURL: url, since: lastEventSeq) {
                        handleIncomingEvents(evResp)
                    }
                }
            } else {
                health = nil
                localPausedUntilDate = nil
                if wasRunning {
                    sendDaemonStoppedNotification()
                }
            }
        } catch {
            guard reqSeq >= lastAppliedStatusSeq else { return }
            lastError = error.localizedDescription
        }
    }

    private func handleIncomingEvents(_ response: EventsResponse) {
        let wasInitialized = hasCompletedInitialEventPoll
        hasCompletedInitialEventPoll = true

        if response.latestSeq < lastEventSeq {
            // Daemon restarted and sequence reset.
            liveEvents.removeAll()
            lastEventSeq = 0
        }

        var existingSeqs = Set(liveEvents.map(\.seq))
        var newlyBlocked: [ProxyEvent] = []

        for event in response.events where !existingSeqs.contains(event.seq) {
            liveEvents.append(event)
            existingSeqs.insert(event.seq)
            if wasInitialized && VerdictKind(raw: event.verdict).isBlocked {
                newlyBlocked.append(event)
            }
        }

        if liveEvents.count > 200 {
            liveEvents.removeFirst(liveEvents.count - 200)
        }
        lastEventSeq = max(lastEventSeq, response.latestSeq)

        if !newlyBlocked.isEmpty {
            if !isPopoverVisible {
                unreadBlockCount += newlyBlocked.count
            }
            for event in newlyBlocked {
                sendBlockNotification(for: event)
            }
        }
    }

    // MARK: - Controls

    public func toggleDaemon() async {
        guard engineFound, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            if isDaemonRunning {
                try await cli.down()
                localPausedUntilDate = nil
                showToast("Protection stopped")
            } else {
                try await cli.up()
                showToast("Protection active")
            }
            await refreshStatusAndEvents()
            if let logs = try? await cli.log() { auditEntries = logs }
        } catch {
            lastError = error.localizedDescription
            showToast(error.localizedDescription)
        }
    }

    public func startDaemonIfStopped() async {
        guard engineFound, !isDaemonRunning else { return }
        await toggleDaemon()
    }

    public func pause(duration: String, label: String) async {
        guard engineFound, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            try await cli.pause(duration: duration)
            showToast("Paused \(label)")
            await refreshStatusAndEvents()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func resumeProtection() async {
        guard engineFound, !isBusy else { return }
        isBusy = true
        defer { isBusy = false }

        do {
            try await cli.resume()
            localPausedUntilDate = nil
            showToast("Protection resumed")
            await refreshStatusAndEvents()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func refreshOSV() async {
        guard engineFound, !isRefreshingOSV else { return }
        isRefreshingOSV = true
        defer { isRefreshingOSV = false }

        do {
            _ = try await cli.osvRefresh()
            showToast("OSV malware list updated")
            await refreshStatusAndEvents()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func runDoctor() async {
        guard engineFound, !isRunningDoctor else { return }
        isRunningDoctor = true
        defer { isRunningDoctor = false }

        do {
            doctorReport = try await cli.doctor()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func installEngineWithUv() async {
        guard !isInstallingEngine else { return }
        isInstallingEngine = true
        defer { isInstallingEngine = false }

        do {
            _ = try await cli.installWithUv()
            engineFound = HedgerowCLI.findHedgerowBinary() != nil
            showToast("Installed hedgerow CLI")
            await refreshAll()
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func clearActivityFeed() {
        clearedBeforeDate = Date()
        selectedBlockItem = nil
        showToast("Feed cleared")
    }

    // MARK: - Shells & Agents

    public func previewShellDiff(targetId: String) async {
        do {
            let diff = try await cli.shellInstall(targetId: targetId, uninstall: false, dryRun: true)
            shellDiffPreviews[targetId] = diff.isEmpty ? "Already up to date." : diff
        } catch {
            shellDiffPreviews[targetId] = error.localizedDescription
        }
    }

    public func toggleShellConnection(target: ShellTarget) async {
        let shouldDisconnect = (target.status == "connected")
        do {
            _ = try await cli.shellInstall(targetId: target.id, uninstall: shouldDisconnect, dryRun: false)
            shellTargets = try await cli.shellStatus()
            shellDiffPreviews.removeValue(forKey: target.id)
            showToast(shouldDisconnect ? "Disconnected \(target.name)" : "Connected \(target.name)")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func scanIDEExtensions() async {
        guard engineFound, !isScanningIDE else { return }
        isScanningIDE = true
        defer { isScanningIDE = false }

        let home = FileManager.default.homeDirectoryForCurrentUser.path
        let paths = [
            ("VS Code", "\(home)/.vscode/extensions"),
            ("Cursor", "\(home)/.cursor/extensions"),
            ("Windsurf", "\(home)/.windsurf/extensions")
        ]

        var reports: [ScanVerdict] = []
        for (_, path) in paths where FileManager.default.fileExists(atPath: path) {
            let url = URL(fileURLWithPath: path)
            if let verdict = try? await cli.scanIDEExtensions(at: url) {
                reports.append(verdict)
            }
        }
        ideExtensionReports = reports
        if reports.isEmpty {
            showToast("No VS Code, Cursor, or Windsurf extensions found")
        } else {
            let totalFindings = reports.reduce(0) { $0 + $1.findings.count }
            showToast("Scanned \(reports.count) IDE folders (\(totalFindings) findings)")
        }
    }

    // MARK: - Allowlist & Cache & Config

    private func restartDaemonIfRunning() async -> Bool {
        guard isDaemonRunning else { return false }
        do {
            try await cli.down()
            try await cli.up()
            await refreshStatusAndEvents()
            return true
        } catch {
            lastError = error.localizedDescription
            return false
        }
    }

    public func saveAllowlistEntry(
        item: ActivityItem,
        scopeVersion: String?,
        isHashPinnedAck: Bool,
        reason: String
    ) async -> Bool {
        guard let firstRule = item.rules.first else {
            showToast("No rule ID available for this item")
            return false
        }
        let pkg = item.inferredPackageName
        let trimmedReason = reason.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedReason.isEmpty else { return false }
        let path = config?.proxy.allowlist

        do {
            if isHashPinnedAck {
                guard let version = scopeVersion ?? item.inferredVersion, !version.isEmpty, !item.sha256.isEmpty else {
                    showToast("Hash-pinned ack requires both version and SHA-256")
                    return false
                }
                try await cli.allowAck(
                    rule: firstRule.ruleId,
                    package: pkg,
                    version: version,
                    sha256: item.sha256,
                    reason: trimmedReason,
                    allowlistPath: path
                )
            } else {
                try await cli.allowAdd(
                    rule: firstRule.ruleId,
                    package: pkg,
                    version: scopeVersion,
                    ecosystem: item.ecosystem,
                    reason: trimmedReason,
                    allowlistPath: path
                )
            }
            allowList = try await cli.allowList(allowlistPath: path)
            let restarted = await restartDaemonIfRunning()
            allowlistTargetItem = nil
            selectedBlockItem = nil
            showToast(restarted ? "Saved allowlist entry. Daemon restarted." : "Saved allowlist entry. Retry your install.")
            return true
        } catch {
            showToast(error.localizedDescription)
            return false
        }
    }

    public func revokeAllowEntry(_ entry: AllowEntry) async {
        let path = config?.proxy.allowlist
        do {
            try await cli.allowRemove(rule: entry.rule, package: entry.package, version: entry.version, sha256: nil, allowlistPath: path)
            allowList = try await cli.allowList(allowlistPath: path)
            let restarted = await restartDaemonIfRunning()
            showToast(restarted ? "Revoked \(entry.package). Daemon restarted." : "Revoked \(entry.package)")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func revokeAckEntry(_ entry: AckEntry) async {
        let path = config?.proxy.allowlist
        do {
            try await cli.allowRemove(rule: entry.rule, package: entry.package, version: entry.version, sha256: entry.sha256, allowlistPath: path)
            allowList = try await cli.allowList(allowlistPath: path)
            let restarted = await restartDaemonIfRunning()
            showToast(restarted ? "Revoked \(entry.package). Daemon restarted." : "Revoked \(entry.package)")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func clearCache() async {
        do {
            try await cli.cacheClear()
            cacheStatus = try await cli.cacheStatus()
            showToast("Clean cache cleared")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func updateConfig(key: String, value: String) async {
        do {
            try await cli.configSet(key: key, value: value)
            config = try await cli.configShow()
            let restarted = await restartDaemonIfRunning()
            showToast(restarted ? "Updated \(key). Daemon restarted." : "Updated \(key)")
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func setLaunchAtLogin(_ enabled: Bool) {
        guard Self.isRunningInAppBundle else {
            launchAtLoginEnabled = false
            showToast("Available when running Hedgerow.app")
            return
        }
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
            launchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)
        } catch {
            launchAtLoginEnabled = (SMAppService.mainApp.status == .enabled)
            showToast("Login item error: \(error.localizedDescription)")
        }
    }

    // MARK: - Drag and Drop / Folder Audit

    public func handleDroppedURLs(_ urls: [URL]) {
        guard let url = urls.first else { return }
        Task {
            await scanDroppedURL(url)
        }
    }

    func scanDroppedURL(_ url: URL) async {
        guard engineFound else {
            showToast("hedgerow CLI not found")
            return
        }
        isScanningDrop = true
        defer { isScanningDrop = false }

        let kind = DropTargetKind.classify(url: url)
        do {
            let verdict: ScanVerdict
            switch kind {
            case .model:
                verdict = try await cli.scanModel(at: url)
            case .package:
                verdict = try await cli.guardPackage(at: url)
            case .folder:
                verdict = try await cli.auditFolder(at: url)
                auditReportVerdict = verdict
                openAuditReportHandler?()
            case .ideExtensions:
                verdict = try await cli.scanIDEExtensions(at: url)
            }
            activeScanVerdict = verdict
            selectedBlockItem = nil
        } catch {
            showToast(error.localizedDescription)
        }
    }

    public func pickAndAuditFolder() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.allowsMultipleSelection = false
        panel.prompt = "Audit Folder"
        if panel.runModal() == .OK, let url = panel.url {
            Task {
                await scanDroppedURL(url)
            }
        }
    }

    public func exportSARIF(for verdict: ScanVerdict) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "\(verdict.url.lastPathComponent)-hedgerow.sarif"
        panel.allowedContentTypes = [.json]
        if panel.runModal() == .OK, let outputURL = panel.url {
            Task {
                do {
                    try await cli.exportAuditSARIF(for: verdict.url, outputURL: outputURL)
                    showToast("Exported SARIF report")
                } catch {
                    showToast(error.localizedDescription)
                }
            }
        }
    }

    // MARK: - Diagnostics & Export

    public func sanitizedDiagnosticsText() -> String {
        var lines: [String] = []
        lines.append("Hedgerow macOS Diagnostics")
        if let status {
            lines.append("hedgerow: \(status.version)")
            lines.append("buckthorn: \(status.buckthorn)")
            lines.append("hayward: \(status.hayward) (available: \(status.haywardAvailable))")
            lines.append("daemon_running: \(status.daemon.running)")
            lines.append("daemon_paused: \(isPaused)")
            lines.append("osv_status: \(status.osv.status)")
            lines.append("bypass_env_count: \(status.bypassEnv.count)")
            lines.append("proxy_env_active: \(status.proxyEnvActive)")
        } else {
            lines.append("status: unavailable")
        }
        if let config {
            lines.append("config_source: \(config.source ?? "defaults")")
            lines.append("proxy_min_age: \(config.proxy.minAge.isEmpty ? "off" : config.proxy.minAge)")
            lines.append("proxy_cache_enabled: \(config.proxy.cacheEnabled)")
            lines.append("guard_mode: \(config.guardConfig.mode)")
            lines.append("guard_fail_on: \(config.guardConfig.failOn)")
            lines.append("guard_vet_remote_code: \(config.guardConfig.vetRemoteCode)")
        }
        if let doctorReport {
            lines.append("doctor_ok: \(doctorReport.ok)")
            for check in doctorReport.checks {
                lines.append("check.\(check.name): \(check.status) | \(check.detail)")
            }
        }
        return lines.joined(separator: "\n")
    }

    static func csvCell(_ value: String) -> String {
        let triggers: Set<Character> = ["=", "+", "-", "@", "\t", "\r", "\n"]
        var safe = value
        let trimmed = safe.trimmingCharacters(in: .whitespacesAndNewlines)
        let rawStartsWithTrigger = safe.first.map { triggers.contains($0) } ?? false
        let trimmedStartsWithTrigger = trimmed.first.map { triggers.contains($0) } ?? false
        if rawStartsWithTrigger || trimmedStartsWithTrigger {
            safe = "'" + safe
        }
        let escaped = safe.replacingOccurrences(of: "\"", with: "\"\"")
        return "\"\(escaped)\""
    }

    public func exportActivity(asCSV: Bool) {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = asCSV ? "hedgerow-activity.csv" : "hedgerow-activity.json"
        guard panel.runModal() == .OK, let url = panel.url else { return }

        do {
            if asCSV {
                var rows = ["timestamp,ecosystem,artifact,verdict,sha256,rules"]
                for item in mergedActivity {
                    let ruleStr = item.rules.map(\.ruleId).joined(separator: ";")
                    let cells = [
                        Self.csvCell(item.ts),
                        Self.csvCell(item.ecosystem),
                        Self.csvCell(item.artifact),
                        Self.csvCell(item.verdict.rawValue),
                        Self.csvCell(item.sha256),
                        Self.csvCell(ruleStr)
                    ]
                    rows.append(cells.joined(separator: ","))
                }
                try rows.joined(separator: "\n").write(to: url, atomically: true, encoding: .utf8)
            } else {
                let payload = mergedActivity.map { item -> [String: Any] in
                    [
                        "ts": item.ts,
                        "ecosystem": item.ecosystem,
                        "artifact": item.artifact,
                        "verdict": item.verdict.rawValue,
                        "sha256": item.sha256,
                        "rules": item.rules.map(\.ruleId)
                    ]
                }
                let data = try JSONSerialization.data(withJSONObject: payload, options: [.prettyPrinted, .sortedKeys])
                try data.write(to: url, options: .atomic)
            }
            showToast("Exported activity")
        } catch {
            showToast("Export failed: \(error.localizedDescription)")
        }
    }

    // MARK: - Quit Handling

    public func requestQuit() {
        if askBeforeQuit && isDaemonRunning {
            showQuitPrompt = true
        } else {
            performQuit(keepDaemon: keepDaemonOnQuit)
        }
    }

    public func performQuit(keepDaemon: Bool, remember: Bool = false) {
        keepDaemonOnQuit = keepDaemon
        if remember {
            askBeforeQuit = false
        }
        showQuitPrompt = false
        if !keepDaemon && isDaemonRunning {
            Task {
                try? await cli.down()
                NSApp.terminate(nil)
            }
        } else {
            NSApp.terminate(nil)
        }
    }

    // MARK: - Toast

    public func showToast(_ message: String) {
        toastMessage = message
        toastTask?.cancel()
        toastTask = Task { [weak self] in
            try? await Task.sleep(for: .seconds(3.2))
            guard !Task.isCancelled else { return }
            if self?.toastMessage == message {
                self?.toastMessage = nil
            }
        }
    }

    // MARK: - Guarded Notifications

    private func requestNotificationPermissionIfNeeded() {
        guard Self.isRunningInAppBundle else { return }
        let center = UNUserNotificationCenter.current()
        let inspectAction = UNNotificationAction(identifier: "INSPECT_BLOCK", title: "Inspect", options: [.foreground])
        let copyAction = UNNotificationAction(identifier: "COPY_RULE", title: "Copy Rule ID", options: [])
        let category = UNNotificationCategory(
            identifier: "HEDGEROW_BLOCK",
            actions: [inspectAction, copyAction],
            intentIdentifiers: [],
            options: []
        )
        center.setNotificationCategories([category])
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    private func sendBlockNotification(for event: ProxyEvent) {
        guard Self.isRunningInAppBundle else { return }
        let content = UNMutableNotificationContent()
        content.title = "Blocked \(event.artifact)"
        let ruleID = event.rules.first?.ruleId ?? event.verdict.uppercased()
        let eco = event.ecosystem.lowercased() == "pypi" ? "PyPI" : (event.ecosystem.lowercased() == "hf" ? "HF" : event.ecosystem)
        content.subtitle = "\(eco)  |  \(ruleID)"
        content.body = HumanRuleTranslator.explain(verdict: VerdictKind(raw: event.verdict), rules: event.rules)
        content.categoryIdentifier = "HEDGEROW_BLOCK"
        content.userInfo = ["seq": event.seq, "rule_id": ruleID]
        content.sound = .default

        let request = UNNotificationRequest(
            identifier: "hedgerow-block-\(event.seq)",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }

    private func sendDaemonStoppedNotification() {
        guard Self.isRunningInAppBundle else { return }
        let content = UNMutableNotificationContent()
        content.title = "Hedgerow protection stopped"
        content.body = "The local proxy daemon stopped unexpectedly."
        content.sound = .default
        let request = UNNotificationRequest(
            identifier: "hedgerow-daemon-stopped",
            content: content,
            trigger: nil
        )
        UNUserNotificationCenter.current().add(request)
    }

    public func focusBlockEvent(seq: Int) {
        if let item = mergedActivity.first(where: { $0.id == "event-\(seq)" }) {
            selectedBlockItem = item
            unreadBlockCount = 0
        }
    }
}
