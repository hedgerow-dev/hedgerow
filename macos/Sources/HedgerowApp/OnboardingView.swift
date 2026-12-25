import AppKit
import HedgerowCore
import SwiftUI

struct OnboardingView: View {
    @Bindable var state: AppState
    var onClose: (() -> Void)? = nil
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        VStack(spacing: 0) {
            // Header
            HStack(spacing: 10) {
                MenuBarGateIcon.markView(size: 24)
                Text("Set up Hedgerow")
                    .font(.system(size: 16, weight: .semibold))
                Spacer()
                Text("\(state.ui.onboardingStep) / 3")
                    .font(.system(size: 12, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(BrandTheme.mutedInk)
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 16)
            .background(BrandTheme.card)

            Rectangle().fill(BrandTheme.border).frame(height: 0.75)

            // Step content
            Group {
                switch state.ui.onboardingStep {
                case 1: stepEngineCheck
                case 2: stepProtectionSetup
                default: stepShellsAndAgents
                }
            }
            .padding(22)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)

            Rectangle().fill(BrandTheme.border).frame(height: 0.75)

            // Footer buttons
            HStack {
                if state.ui.onboardingStep > 1 {
                    Button("Back") { state.ui.onboardingStep -= 1 }
                        .buttonStyle(.bordered)
                        .disabled(state.ui.onboardingIsApplying)
                }
                Spacer()
                if state.ui.onboardingStep < 3 {
                    Button("Continue") {
                        Task { await advanceFromCurrentStep() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(BrandTheme.primaryInk)
                    .disabled((state.ui.onboardingStep == 1 && !state.engineFound) || state.ui.onboardingIsApplying)
                } else {
                    Button(state.ui.onboardingIsApplying ? "Applying..." : "Finish") {
                        Task { await finishOnboarding() }
                    }
                    .buttonStyle(.borderedProminent)
                    .tint(BrandTheme.protected)
                    .disabled(state.ui.onboardingIsApplying)
                }
            }
            .padding(.horizontal, 22)
            .padding(.vertical, 14)
            .background(BrandTheme.card)
        }
        .frame(width: 480, height: 390)
        .background(BrandTheme.background)
        .foregroundStyle(BrandTheme.primaryInk)
        .task {
            state.ui.onboardingStep = 1
            await state.refreshAll()
            var initial = Set<String>()
            for target in state.shellTargets where target.installed && target.status != "connected" {
                initial.insert(target.id)
            }
            state.ui.onboardingSelectedTargets = initial
        }
    }

    // MARK: - Step 1: Engine Check

    private var stepEngineCheck: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Local engine")
                .font(.system(size: 15, weight: .semibold))

            Text("Checking your Mac for the hedgerow CLI (wraps Buckthorn and Hayward).")
                .font(.system(size: 12.5))
                .foregroundStyle(BrandTheme.mutedInk)

            VStack(alignment: .leading, spacing: 8) {
                if state.engineFound {
                    engineRow(ok: true, label: "hedgerow \(state.status?.version ?? "installed")")
                    engineRow(ok: true, label: "buckthorn \(state.status?.buckthorn ?? "ready")")
                    engineRow(
                        ok: state.status?.haywardAvailable ?? true,
                        label: "hayward \(state.status?.hayward ?? "ready")"
                    )
                } else {
                    engineRow(ok: false, label: "hedgerow CLI not found")
                    HStack(spacing: 10) {
                        if state.uvAvailable {
                            Button(state.isInstallingEngine ? "Installing..." : "Install with uv") {
                                Task { await state.installEngineWithUv() }
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(BrandTheme.primaryInk)
                            .disabled(state.isInstallingEngine)
                        } else {
                            Button("Copy pip install command") {
                                NSPasteboard.general.clearContents()
                                NSPasteboard.general.setString("pip install hedgerow", forType: .string)
                                state.showToast("Copied: pip install hedgerow")
                            }
                            .buttonStyle(.borderedProminent)
                            .tint(BrandTheme.primaryInk)
                        }
                        Button("Re-check") {
                            Task { await state.refreshAll() }
                        }
                        .buttonStyle(.bordered)
                    }
                    .padding(.top, 4)
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(BrandTheme.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(BrandTheme.border, lineWidth: 0.75))
            )

            Spacer()

            Text("No account. No telemetry. No root certificate.")
                .font(.system(size: 11.5, weight: .medium))
                .foregroundStyle(BrandTheme.sageText)
        }
    }

    private func engineRow(ok: Bool, label: String) -> some View {
        HStack(spacing: 8) {
            Text(ok ? "OK" : "MISSING")
                .font(.system(size: 10, weight: .bold, design: .monospaced))
                .foregroundStyle(ok ? BrandTheme.protected : BrandTheme.blocked)
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(
                    RoundedRectangle(cornerRadius: 4)
                        .fill((ok ? BrandTheme.protected : BrandTheme.blocked).opacity(0.14))
                )
            Text(label)
                .font(.system(size: 12.5, design: .monospaced))
                .monospacedDigit()
        }
    }

    // MARK: - Step 2: Protection Setup

    private var stepProtectionSetup: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Turn on local protection")
                .font(.system(size: 15, weight: .semibold))

            VStack(alignment: .leading, spacing: 12) {
                Toggle(isOn: $state.ui.onboardingStartDaemon) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Start protection daemon now")
                            .font(.system(size: 12.5, weight: .medium))
                        Text("Runs a loopback-only proxy on 127.0.0.1 for pip, uv, and npm.")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                }

                Toggle(isOn: $state.ui.onboardingLaunchAtLogin) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Start Hedgerow at login")
                            .font(.system(size: 12.5, weight: .medium))
                        Text("Uses macOS login items with no background LaunchAgent plist.")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                }

                Toggle(isOn: $state.ui.onboardingRefreshOSV) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Download offline malware list (OSV)")
                            .font(.system(size: 12.5, weight: .medium))
                        Text("One-time fetch from Google's public OSV bucket. Zero Hedgerow servers involved.")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                }

                if state.isRefreshingOSV {
                    HStack(spacing: 8) {
                        ProgressView().controlSize(.small)
                        Text("Downloading OSV snapshot...")
                            .font(.system(size: 11))
                            .foregroundStyle(BrandTheme.mutedInk)
                    }
                }
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 10, style: .continuous)
                    .fill(BrandTheme.card)
                    .overlay(RoundedRectangle(cornerRadius: 10).stroke(BrandTheme.border, lineWidth: 0.75))
            )

            Spacer()
        }
    }

    // MARK: - Step 3: Shells & Agents

    private var stepShellsAndAgents: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Connect shells and coding agents")
                .font(.system(size: 15, weight: .semibold))
            Text("Select where to add the fenced hedgerow hook. Preview any change first.")
                .font(.system(size: 11.5))
                .foregroundStyle(BrandTheme.mutedInk)

            ScrollView {
                VStack(spacing: 8) {
                    ForEach(state.shellTargets) { target in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Toggle(isOn: Binding(
                                    get: { state.ui.onboardingSelectedTargets.contains(target.id) },
                                    set: { checked in
                                        if checked {
                                            state.ui.onboardingSelectedTargets.insert(target.id)
                                        } else {
                                            state.ui.onboardingSelectedTargets.remove(target.id)
                                        }
                                    }
                                )) {
                                    VStack(alignment: .leading, spacing: 1) {
                                        Text(target.name)
                                            .font(.system(size: 12.5, weight: .semibold))
                                        Text(target.path)
                                            .font(.system(size: 10.5, design: .monospaced))
                                            .foregroundStyle(BrandTheme.mutedInk)
                                            .lineLimit(1)
                                            .truncationMode(.middle)
                                    }
                                }
                                .disabled(!target.installed || target.status == "connected")

                                Spacer()

                                if target.status == "connected" {
                                    Text("Connected")
                                        .font(.system(size: 10.5, weight: .medium))
                                        .foregroundStyle(BrandTheme.protected)
                                } else if target.installed {
                                    Button("Preview change") {
                                        if state.ui.onboardingExpandedPreviewId == target.id {
                                            state.ui.onboardingExpandedPreviewId = nil
                                        } else {
                                            state.ui.onboardingExpandedPreviewId = target.id
                                            Task { await state.previewShellDiff(targetId: target.id) }
                                        }
                                    }
                                    .buttonStyle(.bordered)
                                    .controlSize(.mini)
                                } else {
                                    Text("Not found")
                                        .font(.system(size: 10.5))
                                        .foregroundStyle(BrandTheme.mutedInk)
                                }
                            }

                            if state.ui.onboardingExpandedPreviewId == target.id, let diff = state.shellDiffPreviews[target.id] {
                                Text(diff)
                                    .font(.system(size: 10.5, design: .monospaced))
                                    .foregroundStyle(BrandTheme.primaryInk)
                                    .padding(8)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                                    .background(RoundedRectangle(cornerRadius: 6).fill(BrandTheme.subtleSurface))
                            }
                        }
                        .padding(10)
                        .background(
                            RoundedRectangle(cornerRadius: 8, style: .continuous)
                                .fill(BrandTheme.card)
                                .overlay(RoundedRectangle(cornerRadius: 8).stroke(BrandTheme.border, lineWidth: 0.75))
                        )
                    }
                }
            }
        }
    }

    // MARK: - Actions

    private func advanceFromCurrentStep() async {
        if state.ui.onboardingStep == 2 {
            state.ui.onboardingIsApplying = true
            defer { state.ui.onboardingIsApplying = false }
            if state.ui.onboardingStartDaemon {
                await state.startDaemonIfStopped()
            }
            if state.ui.onboardingLaunchAtLogin {
                state.setLaunchAtLogin(true)
            }
            if state.ui.onboardingRefreshOSV && !(state.status?.osv.ok ?? false) {
                await state.refreshOSV()
            }
        }
        state.ui.onboardingStep += 1
    }

    private func finishOnboarding() async {
        state.ui.onboardingIsApplying = true
        defer { state.ui.onboardingIsApplying = false }
        for target in state.shellTargets where state.ui.onboardingSelectedTargets.contains(target.id) && target.status != "connected" {
            await state.toggleShellConnection(target: target)
        }
        state.hasCompletedOnboarding = true
        if let onClose {
            onClose()
        } else {
            dismiss()
        }
    }
}
