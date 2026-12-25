import AppKit
import HedgerowCore
import SwiftUI
import UserNotifications

@main
struct HedgerowApp: App {
    private let state = AppDelegate.sharedStateInstance
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate

    var body: some Scene {
        MenuBarExtra {
            PopoverRootContainer(state: state)
        } label: {
            MenuBarLabelView(state: state)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsView(state: state)
        }

        Window("Set up Hedgerow", id: "onboarding") {
            OnboardingView(state: state, onClose: {
                delegate.closeOnboardingWindow()
            })
        }
        .windowResizability(.contentSize)
        .defaultPosition(.center)

        Window("Folder Audit Report", id: "audit-report") {
            AuditReportWindowView(state: state)
        }
        .defaultSize(width: 560, height: 420)
        .defaultPosition(.center)
    }

    init() {
        if AppState.isRunningInAppBundle {
            UNUserNotificationCenter.current().delegate = delegate
        }
    }
}

private struct PopoverRootContainer: View {
    @Bindable var state: AppState
    @Environment(\.openWindow) private var openWindow

    var body: some View {
        PopoverView(state: state)
            .onAppear {
                AppDelegate.sharedState = state
                state.openAuditReportHandler = {
                    NSApp.activate(ignoringOtherApps: true)
                    openWindow(id: "audit-report")
                }
            }
            .task {
                if !AppDelegate.didStartState {
                    AppDelegate.didStartState = true
                    state.start()
                }
            }
    }
}

private struct MenuBarLabelView: View {
    @Bindable var state: AppState

    var body: some View {
        HStack(spacing: 4) {
            Image(nsImage: MenuBarGateIcon.image(for: state.menuBarVisualState))
                .accessibilityLabel(state.menuBarVisualState.accessibilityDescription)
            if state.isPaused {
                Text(state.pauseCountdownShort)
                    .font(.system(size: 11.5, weight: .medium))
                    .monospacedDigit()
            }
        }
        .task {
            if !AppDelegate.didStartState {
                AppDelegate.didStartState = true
                AppDelegate.sharedState = state
                state.start()
            }
        }
    }
}

private struct AuditReportWindowView: View {
    @Bindable var state: AppState

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            if let report = state.auditReportVerdict {
                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(report.url.lastPathComponent)
                            .font(.system(size: 15, weight: .semibold, design: .monospaced))
                        Text("\(report.url.path)  |  \(report.summary)")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    Spacer()
                    Text(report.verdict.badgeText)
                        .font(.system(size: 10.5, weight: .bold))
                        .foregroundStyle(report.verdict == .clean ? BrandTheme.protected : BrandTheme.warningText)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(
                            Capsule().fill((report.verdict == .clean ? BrandTheme.protected : BrandTheme.warningDot).opacity(0.15))
                        )
                }

                if report.findings.isEmpty {
                    Text("No threats detected across models, lockfiles, and MCP configs (offline audit, --no-config).")
                        .font(.system(size: 12.5))
                        .foregroundStyle(BrandTheme.protected)
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(RoundedRectangle(cornerRadius: 8).fill(BrandTheme.card))
                    Spacer()
                } else {
                    List(report.findings) { finding in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(finding.ruleId)
                                    .font(.system(size: 11.5, weight: .semibold, design: .monospaced))
                                Text(finding.severity.uppercased())
                                    .font(.system(size: 9.5, weight: .bold))
                                    .foregroundStyle(BrandTheme.warningText)
                                Spacer()
                                if let member = finding.member {
                                    Text(member)
                                        .font(.system(size: 10.5, design: .monospaced))
                                        .foregroundStyle(BrandTheme.mutedInk)
                                        .lineLimit(1)
                                }
                            }
                            Text(finding.message)
                                .font(.system(size: 12))
                        }
                        .padding(.vertical, 2)
                    }
                    .listStyle(.inset)
                }

                HStack {
                    Button("Copy JSON") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(report.rawJSON, forType: .string)
                        state.showToast("Copied audit JSON")
                    }
                    .buttonStyle(.bordered)

                    Button("Reveal Folder") {
                        NSWorkspace.shared.activateFileViewerSelecting([report.url])
                    }
                    .buttonStyle(.bordered)

                    Spacer()

                    Button("Export SARIF...") {
                        state.exportSARIF(for: report)
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(BrandTheme.primaryInk)
                }
            } else {
                Text("No folder audit report loaded yet. Drop a folder onto the popover or click Audit Folder.")
                    .font(.system(size: 12.5))
                    .foregroundStyle(BrandTheme.mutedInk)
                Spacer()
            }
        }
        .padding(18)
        .frame(minWidth: 500, minHeight: 340)
        .background(BrandTheme.background)
        .foregroundStyle(BrandTheme.primaryInk)
    }
}

@MainActor
final class AppDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    static let sharedStateInstance = AppState()
    static weak var sharedState: AppState?
    static var didStartState: Bool = false

    private var onboardingWindow: NSWindow?

    func applicationDidFinishLaunching(_ notification: Notification) {
        NSApp.setActivationPolicy(.accessory)
        let state = Self.sharedStateInstance
        Self.sharedState = state
        state.openOnboardingHandler = { [weak self] in
            self?.showOnboardingWindow()
        }
        if !Self.didStartState {
            Self.didStartState = true
            state.start()
        } else if !state.hasCompletedOnboarding {
            showOnboardingWindow()
        }
    }

    func showOnboardingWindow() {
        let state = Self.sharedStateInstance
        if let existing = onboardingWindow {
            existing.makeKeyAndOrderFront(nil)
            NSApp.activate(ignoringOtherApps: true)
            return
        }
        let view = OnboardingView(state: state, onClose: { [weak self] in
            self?.closeOnboardingWindow()
        })
        let controller = NSHostingController(rootView: view)
        let window = NSWindow(contentViewController: controller)
        window.title = "Set up Hedgerow"
        window.styleMask = [.titled, .closable, .miniaturizable]
        window.isReleasedWhenClosed = false
        window.setContentSize(NSSize(width: 480, height: 390))
        window.center()
        self.onboardingWindow = window
        window.makeKeyAndOrderFront(nil)
        NSApp.activate(ignoringOtherApps: true)
    }

    func closeOnboardingWindow() {
        onboardingWindow?.close()
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler: @escaping () -> Void
    ) {
        let actionID = response.actionIdentifier
        let userInfo = response.notification.request.content.userInfo
        let seq = userInfo["seq"] as? Int
        let ruleID = userInfo["rule_id"] as? String

        Task { @MainActor in
            if actionID == "COPY_RULE", let ruleID {
                NSPasteboard.general.clearContents()
                NSPasteboard.general.setString(ruleID, forType: .string)
                AppDelegate.sharedState?.showToast("Copied \(ruleID)")
            } else if let seq {
                AppDelegate.sharedState?.focusBlockEvent(seq: seq)
                NSApp.activate(ignoringOtherApps: true)
            }
        }
        completionHandler()
    }

    nonisolated func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound])
    }
}
