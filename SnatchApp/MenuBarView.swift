import AppKit
import SwiftUI

// MARK: - pmndre (Poimandres) Theme Tokens (matches ~/dev/pine)

private enum Pmndre {
    static let bg        = Color(hex: 0x1B1E28)
    static let surface   = Color(hex: 0x1E212C)
    static let raised    = Color(hex: 0x232633)
    static let sunk      = Color(hex: 0x171922)
    static let side      = Color(hex: 0x13151D)
    static let line      = Color(hex: 0x2B2E3C)
    static let lineSoft  = Color(hex: 0x242734)
    static let text      = Color(hex: 0xD4E0EC)
    static let textMuted = Color(hex: 0x9CA2C2)
    static let faint     = Color(hex: 0x707695)
    static let brand     = Color(hex: 0x5DE4C7) // mint
    static let onAccent  = Color(hex: 0x171922)
    static let warn      = Color(hex: 0xFFFAC2) // butter yellow
    static let bad       = Color(hex: 0xD0679D) // rose
    static let info      = Color(hex: 0xADD7FF) // ice blue
    static let plan      = Color(hex: 0x89DDFF) // cyan
    static let merged    = Color(hex: 0xB794F4) // lavender
    static let hover     = Color(hex: 0x9CA2C2).opacity(0.11)
    static let hoverHigh = Color(hex: 0x9CA2C2).opacity(0.18)
}

private extension Color {
    init(hex: UInt32, alpha: Double = 1.0) {
        let r = Double((hex >> 16) & 0xFF) / 255.0
        let g = Double((hex >> 8) & 0xFF) / 255.0
        let b = Double(hex & 0xFF) / 255.0
        self.init(.sRGB, red: r, green: g, blue: b, opacity: alpha)
    }
}

/// Native macOS frosted glass backing so the popover stays softly translucent
/// while carrying a deeper pmndre dark tint.
private struct TranslucentBackdrop: NSViewRepresentable {
    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = .hudWindow
        view.blendingMode = .behindWindow
        view.state = .active
        view.appearance = NSAppearance(named: .darkAqua)
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {}
}

struct MenuBarView: View {
    @ObservedObject var controller: AppController
    @State private var panelID = UUID()
    @State private var copiedFeedback = false
    @State private var copiedMCPFeedback = false
    @State private var copiedTokenFeedback = false
    @State private var copyHovered = false
    @State private var getPineHovered = false
    @State private var vpnImportHovered = false
    @State private var blocklistHovered = false
    @State private var moreHovered = false
    @State private var exitNodeHovered = false
    @State private var hoveredMode: FirewallMode?
    @State private var modeAnchorView: NSView?

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            headerSection

            if shouldShowNoticeBanner {
                noticeBanner
            }

            if !controller.xpcConnected {
                installButton
            }

            modeSection
                .zIndex(20)

            if !controller.pendingFlows.isEmpty {
                pendingSection
            }

            servicesCard

            statsCard

            footerSection
        }
        .padding(14)
        .frame(width: 348)
        .background {
            ZStack {
                TranslucentBackdrop()
                Pmndre.side.opacity(0.76)
            }
            .ignoresSafeArea()
        }
        .foregroundStyle(Pmndre.text)
        .tint(Pmndre.brand)
        .preferredColorScheme(.dark)
        .onAppear {
            controller.setPopoverVisible(true, id: panelID)
        }
        .onDisappear {
            controller.setPopoverVisible(false, id: panelID)
            hoveredMode = nil
            ModeTooltipPresenter.shared.hide()
        }
    }

    // MARK: - Header

    private var headerSection: some View {
        HStack(spacing: 10) {
            ZStack {
                RoundedRectangle(cornerRadius: 8, style: .continuous)
                    .fill(headerAccent.opacity(0.15))
                    .frame(width: 30, height: 30)
                    .overlay(
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .strokeBorder(headerAccent.opacity(0.28), lineWidth: 0.5)
                    )
                Image(systemName: headerIcon)
                    .font(.system(size: 14.5, weight: .semibold))
                    .foregroundStyle(headerAccent)
            }

            VStack(alignment: .leading, spacing: 1) {
                Text("Snatch")
                    .font(.system(size: 14, weight: .semibold))
                    .foregroundStyle(Pmndre.text)
                Text(headerSubtitle)
                    .font(.system(size: 10.5, design: .monospaced))
                    .foregroundStyle(Pmndre.textMuted)
                    .lineLimit(1)
            }

            Spacer(minLength: 8)

            statusBadge(
                title: controller.xpcConnected ? "Connected" : "Offline",
                color: controller.xpcConnected ? Pmndre.brand : Pmndre.warn
            )
        }
    }

    private var appVersionString: String? {
        Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
    }

    private var headerIcon: String {
        if controller.config.mode == .allowAll { return "shield.slash.fill" }
        if !controller.pendingFlows.isEmpty { return "exclamationmark.shield.fill" }
        if controller.xpcConnected && controller.extensionManager.filterEnabled { return "shield.checkered" }
        return "shield"
    }

    private var headerAccent: Color {
        if !controller.xpcConnected { return Pmndre.warn }
        if controller.config.mode == .allowAll { return Pmndre.warn }
        if !controller.pendingFlows.isEmpty { return Pmndre.warn }
        return Pmndre.brand
    }

    private var headerSubtitle: String {
        let ver = appVersionString.map { "v\($0)" } ?? ""
        if !controller.xpcConnected {
            return ver.isEmpty ? "Extension not connected" : "\(ver) · Extension not connected"
        }
        if !controller.pendingFlows.isEmpty {
            let n = controller.pendingFlows.count
            let pending = "\(n) pending \(n == 1 ? "decision" : "decisions")"
            return ver.isEmpty ? pending : "\(ver) · \(pending)"
        }
        return ver
    }

    // MARK: - Notices & Activation

    private var shouldShowNoticeBanner: Bool {
        if controller.serverError != nil { return true }
        if controller.wireGuardManager.lastError != nil { return true }
        switch controller.extensionManager.extensionState {
        case .activating, .needsUserApproval, .failed:
            return !controller.extensionManager.statusMessage.isEmpty
        case .idle, .active:
            return !controller.xpcConnected && !controller.extensionManager.statusMessage.isEmpty
        }
    }

    private var noticeBanner: some View {
        let isError: Bool = {
            if controller.serverError != nil || controller.wireGuardManager.lastError != nil { return true }
            if case .failed = controller.extensionManager.extensionState { return true }
            return false
        }()
        let text: String = {
            if let serverError = controller.serverError { return "MCP Server Error: \(serverError)" }
            if let wgError = controller.wireGuardManager.lastError { return "WireGuard: \(wgError)" }
            return controller.extensionManager.statusMessage
        }()
        let tint: Color = isError ? Pmndre.bad : Pmndre.warn

        return HStack(alignment: .top, spacing: 8) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "info.circle.fill")
                .font(.system(size: 12))
                .foregroundStyle(tint)
                .padding(.top, 1)
            Text(text)
                .font(.system(size: 11))
                .foregroundStyle(Pmndre.text)
                .fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(tint.opacity(0.11), in: RoundedRectangle(cornerRadius: 8, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8, style: .continuous)
                .strokeBorder(tint.opacity(0.28), lineWidth: 0.5)
        )
    }

    private var installButton: some View {
        Button {
            controller.extensionManager.activateSystemExtension()
        } label: {
            Label("Install & Activate System Extension", systemImage: "bolt.shield.fill")
                .font(.system(size: 12, weight: .semibold))
                .foregroundStyle(Pmndre.onAccent)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 7)
                .background(Pmndre.brand, in: RoundedRectangle(cornerRadius: 8, style: .continuous))
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - Firewall Mode

    private struct ModeOption: Identifiable, Equatable {
        let mode: FirewallMode
        let label: String
        var id: FirewallMode { mode }
    }

    private static let modeOptions: [ModeOption] = [
        ModeOption(mode: .smartGuard, label: "Pine"),
        ModeOption(mode: .askUser, label: "Ask Me"),
        ModeOption(mode: .askPine, label: "Ask All"),
        ModeOption(mode: .silentAllow, label: "Silent"),
        ModeOption(mode: .allowAll, label: "Bypass")
    ]

    private var modeSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            FullWidthSegmentedControl(
                items: Self.modeOptions,
                selection: Binding(
                    get: { controller.config.mode },
                    set: { controller.setModeFromUI($0) }
                ),
                title: { $0.label },
                showPineLogo: { $0 == .smartGuard },
                tintForSelection: { $0 == .allowAll ? Pmndre.warn : nil },
                foregroundForTintedSelection: { _ in Pmndre.onAccent },
                onHoverChange: { hovered in
                    hoveredMode = hovered
                    if let hovered, let anchor = modeAnchorView {
                        ModeTooltipPresenter.shared.show(
                            content: AnyView(modeHoverPopup(for: hovered)),
                            below: anchor
                        )
                    } else {
                        ModeTooltipPresenter.shared.hide()
                    }
                }
            )
            .background(
                AnchorViewReader { view in
                    if modeAnchorView !== view {
                        modeAnchorView = view
                    }
                }
            )

            Text(modeDescription(controller.config.mode))
                .font(.system(size: 11))
                .foregroundStyle(controller.config.mode == .allowAll ? Pmndre.warn : Pmndre.faint)
                .lineLimit(2)
                .fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 2)
        }
    }

    private func modeHoverPopup(for mode: FirewallMode) -> some View {
        let info = modeHoverInfo(mode)
        let accent: Color = mode == .allowAll ? Pmndre.warn : (mode == .askUser ? Pmndre.info : Pmndre.brand)
        return VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 6) {
                Text(info.title)
                    .font(.system(size: 11.5, weight: .semibold))
                    .foregroundStyle(mode == .allowAll ? Pmndre.warn : Pmndre.text)
                if let badge = info.badge {
                    Text(badge)
                        .font(.system(size: 9.5, weight: .semibold))
                        .foregroundStyle(accent)
                        .padding(.horizontal, 5.5)
                        .padding(.vertical, 1.5)
                        .background(accent.opacity(0.16), in: Capsule())
                }
                Spacer(minLength: 0)
                if mode == controller.config.mode {
                    Text("Active")
                        .font(.system(size: 9.5, weight: .medium))
                        .foregroundStyle(Pmndre.faint)
                }
            }
            Text(info.detail)
                .font(.system(size: 11))
                .foregroundStyle(Pmndre.textMuted)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
        .frame(width: 320, alignment: .leading)
        .background(Pmndre.bg, in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(accent.opacity(0.45), lineWidth: 0.75)
        )
        .preferredColorScheme(.dark)
    }

    private func modeHoverInfo(_ mode: FirewallMode) -> (title: String, badge: String?, detail: String) {
        switch mode {
        case .smartGuard:
            return (
                "Pine (Smart Guard)",
                "Pine",
                "Signed apps run without interruption. Pine decides on anything suspicious (unsigned binaries, scripts, /tmp, Downloads, or raw IPs)."
            )
        case .askUser:
            return (
                "Ask Me",
                "Default",
                "Signed apps run freely, and a desktop alert lets you decide on anything suspicious. No Pine agent required."
            )
        case .askPine:
            return (
                "Ask Pine (All)",
                "Strict",
                "Pine decides on every unknown outbound connection, even from signed apps."
            )
        case .silentAllow:
            return (
                "Silent Allow",
                "UI only",
                "Doesn't block unknown apps; just logs them. Saved deny rules still block traffic."
            )
        case .silentDeny:
            return (
                "Silent Deny",
                "Strict",
                "Silently drops any unknown outbound connection that isn't explicitly allowed."
            )
        case .allowAll:
            return (
                "Bypass (Allow All)",
                "Emergency",
                "Turns filtering off completely and lets all outbound traffic through. Can't be enabled via MCP."
            )
        }
    }

    private func modeDescription(_ mode: FirewallMode) -> String {
        switch mode {
        case .smartGuard:
            return "Signed apps run freely; Pine decides on suspicious traffic."
        case .askUser:
            return "Signed apps run freely; you decide on suspicious traffic via desktop alerts."
        case .askPine:
            return "Pine decides on every unknown outbound connection."
        case .silentAllow:
            return "Allows unknown connections silently and logs them."
        case .silentDeny:
            return "Denies unknown outbound connections silently."
        case .allowAll:
            return "Firewall bypassed — all outbound traffic is allowed."
        }
    }

    // MARK: - Pending Decisions

    private var pendingSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("PENDING")
                    .font(.system(size: 10, weight: .semibold))
                    .foregroundStyle(Pmndre.warn)
                    .tracking(0.7)
                Text("\(controller.pendingFlows.count)")
                    .font(.system(size: 10, weight: .semibold).monospacedDigit())
                    .padding(.horizontal, 5)
                    .padding(.vertical, 1)
                    .background(Pmndre.warn.opacity(0.16), in: Capsule())
                    .foregroundStyle(Pmndre.warn)
                Spacer()
            }
            .padding(.horizontal, 2)

            VStack(spacing: 6) {
                ForEach(controller.pendingFlows.prefix(4)) { pending in
                    pendingRow(pending)
                }
            }

            if controller.pendingFlows.count > 4 {
                Text("+\(controller.pendingFlows.count - 4) more waiting")
                    .font(.system(size: 10))
                    .foregroundStyle(Pmndre.faint)
                    .frame(maxWidth: .infinity, alignment: .trailing)
                    .padding(.horizontal, 2)
            }
        }
    }

    private func pendingRow(_ pending: PendingFlow) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text(pending.process.name)
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Pmndre.text)
                    .lineLimit(1)
                if pending.flowCount > 1 {
                    Text("×\(pending.flowCount)")
                        .font(.system(size: 10, weight: .medium).monospacedDigit())
                        .padding(.horizontal, 5)
                        .padding(.vertical, 1)
                        .background(Pmndre.warn.opacity(0.16), in: Capsule())
                        .foregroundStyle(Pmndre.warn)
                }
                Spacer()
                Text(pending.networkProtocol.uppercased())
                    .font(.system(size: 10, weight: .medium, design: .monospaced))
                    .foregroundStyle(Pmndre.info)
            }

            Text(pending.displayTarget)
                .font(.system(size: 11, design: .monospaced))
                .foregroundStyle(Pmndre.textMuted)
                .lineLimit(1)
                .truncationMode(.middle)

            HStack(spacing: 6) {
                PendingActionButton(title: "Allow Once", tint: Pmndre.info) {
                    controller.decideFromUI(pending: pending, action: .allow, remember: .once)
                }
                PendingActionButton(title: "Always", tint: Pmndre.brand) {
                    controller.decideFromUI(pending: pending, action: .allow, remember: .permanent)
                }
                PendingActionButton(title: "Deny", tint: Pmndre.bad) {
                    controller.decideFromUI(pending: pending, action: .deny, remember: .permanent)
                }
            }
        }
        .padding(9)
        .background(Pmndre.warn.opacity(0.07), in: RoundedRectangle(cornerRadius: 9, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 9, style: .continuous)
                .strokeBorder(Pmndre.warn.opacity(0.24), lineWidth: 0.5)
        )
    }

    // MARK: - Services Card (Filter, Encrypted DNS, WireGuard VPN, Pine Agent)

    private enum DNSPreset: String, Identifiable, CaseIterable {
        case quad9DoH
        case quad9DoT
        case cloudflareDoH
        case nextDNS

        var id: String { rawValue }

        var label: String {
            switch self {
            case .quad9DoH: return "Quad9 DoH"
            case .quad9DoT: return "Quad9 DoT"
            case .cloudflareDoH: return "Cloudflare"
            case .nextDNS: return "NextDNS"
            }
        }
    }

    private var activeDNSPreset: DNSPreset? {
        let dns = controller.config.dns
        switch dns.upstreamMode {
        case .doh:
            if dns.dohURL.contains("9.9.9.9") || dns.dohURL.contains("quad9.net") {
                return .quad9DoH
            }
            if dns.dohURL.contains("1.1.1.1") || dns.dohURL.contains("cloudflare-dns.com") {
                return .cloudflareDoH
            }
            if NextDNSProfile(dns.dohURL) != nil {
                return .nextDNS
            }
            return nil
        case .dot:
            if dns.dotHost == "9.9.9.9" || dns.dotServerName == "dns.quad9.net" {
                return .quad9DoT
            }
            return nil
        case .system:
            return nil
        }
    }

    private var dnsSummaryLabel: String {
        let dns = controller.config.dns
        if !controller.extensionManager.dnsProxyEnabled {
            return "Off"
        }
        switch dns.upstreamMode {
        case .doh:
            if let profile = NextDNSProfile(dns.dohURL) {
                return "NextDNS \(profile.id) · DoH"
            }
            if let host = URL(string: dns.dohURL)?.host {
                return "\(host) · DoH"
            }
            return "DoH"
        case .dot:
            return "\(dns.dotHost) · DoT"
        case .system:
            return "System"
        }
    }

    private var servicesCard: some View {
        VStack(spacing: 0) {
            // Row 1: Network Filter
            HStack(spacing: 10) {
                statusDot(
                    active: controller.extensionManager.filterEnabled && controller.stats.filterRunning,
                    warning: controller.extensionManager.filterEnabled && !controller.stats.filterRunning
                )
                VStack(alignment: .leading, spacing: 1) {
                    Text("Network Filter")
                        .font(.system(size: 12, weight: .medium))
                        .foregroundStyle(Pmndre.text)
                    Text(filterStatusText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(Pmndre.textMuted)
                }
                Spacer()
                Toggle("", isOn: Binding(
                    get: { controller.extensionManager.filterEnabled },
                    set: { controller.extensionManager.setFilterEnabled($0) }
                ))
                .labelsHidden()
                .toggleStyle(.switch)
                .controlSize(.mini)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)

            cardDivider

            // Row 2: Encrypted DNS + Full-width upstream switcher + Blocklists
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    statusDot(
                        active: controller.extensionManager.dnsProxyEnabled && controller.stats.dnsProxyRunning,
                        warning: controller.extensionManager.dnsProxyEnabled && !controller.stats.dnsProxyRunning
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text("Encrypted DNS")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Pmndre.text)
                        Text(dnsSummaryLabel)
                            .font(.system(size: 10.5, design: .monospaced))
                            .foregroundStyle(Pmndre.info.opacity(0.9))
                            .lineLimit(1)
                    }
                    Spacer()
                    Toggle("", isOn: Binding(
                        get: { controller.extensionManager.dnsProxyEnabled },
                        set: { controller.extensionManager.setDNSProxyEnabled($0) }
                    ))
                    .labelsHidden()
                    .toggleStyle(.switch)
                    .controlSize(.mini)
                }

                FullWidthOptionalSegmentedControl(
                    items: DNSPreset.allCases,
                    selection: activeDNSPreset,
                    title: { $0.label },
                    onSelect: { preset in
                        switch preset {
                        case .quad9DoH:
                            controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://9.9.9.9/dns-query")
                        case .quad9DoT:
                            controller.setDNSUpstreamFromUI(mode: .dot, dotHost: "9.9.9.9", dotServerName: "dns.quad9.net")
                        case .cloudflareDoH:
                            controller.setDNSUpstreamFromUI(mode: .doh, dohURL: "https://1.1.1.1/dns-query")
                        case .nextDNS:
                            controller.selectNextDNSFromUI()
                        }
                    }
                )
                .opacity(controller.extensionManager.dnsProxyEnabled ? 1.0 : 0.4)
                .disabled(!controller.extensionManager.dnsProxyEnabled)

                // Compact Blocklist Subscriptions bar inside Encrypted DNS
                HStack(spacing: 6) {
                    Image(systemName: "hand.raised.fill")
                        .font(.system(size: 9.5))
                        .foregroundStyle(Pmndre.faint)
                    Text(blocklistSummaryText)
                        .font(.system(size: 10.5))
                        .foregroundStyle(Pmndre.textMuted)
                        .lineLimit(1)
                    Spacer()
                    if controller.blocklistManager.isRefreshing {
                        ProgressView()
                            .controlSize(.small)
                            .scaleEffect(0.65)
                    }
                    Menu {
                        ForEach(controller.blocklistManager.subscriptions) { sub in
                            Toggle(
                                sub.domainCount > 0
                                    ? "\(sub.name) (\(formatCount(sub.domainCount)))"
                                    : sub.name,
                                isOn: Binding(
                                    get: { sub.enabled },
                                    set: { newVal in
                                        _ = try? controller.blocklistManager.setSubscriptionEnabled(id: sub.id, enabled: newVal)
                                    }
                                )
                            )
                        }
                        Divider()
                        Button("Refresh Blocklists Now") {
                            controller.blocklistManager.refreshEnabled(force: true)
                        }
                    } label: {
                        HStack(spacing: 3) {
                            Text("Blocklists")
                                .font(.system(size: 10.5, weight: .medium))
                            Image(systemName: "chevron.up.chevron.down")
                                .font(.system(size: 8.5, weight: .semibold))
                        }
                        .foregroundStyle(blocklistHovered ? Pmndre.text : Pmndre.textMuted)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(
                            blocklistHovered ? Pmndre.hoverHigh : Pmndre.sunk.opacity(0.65),
                            in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                        )
                        .overlay(
                            RoundedRectangle(cornerRadius: 5, style: .continuous)
                                .strokeBorder(Pmndre.line.opacity(0.8), lineWidth: 0.5)
                        )
                    }
                    .menuStyle(.button)
                    .buttonStyle(.plain)
                    .menuIndicator(.hidden)
                    .fixedSize()
                    .onHover { blocklistHovered = $0 }
                }
                .opacity(controller.extensionManager.dnsProxyEnabled ? 1.0 : 0.4)
                .disabled(!controller.extensionManager.dnsProxyEnabled)
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)

            cardDivider

            // Row 3: Built-in native WireGuard VPN (always visible — 1-click .conf / .zip import)
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 10) {
                    statusDot(
                        active: controller.wireGuardManager.isConnected,
                        warning: controller.wireGuardManager.isBusy
                    )
                    VStack(alignment: .leading, spacing: 1) {
                        Text("WireGuard VPN")
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(Pmndre.text)
                        Text(vpnStatusText)
                            .font(.system(size: 10.5, design: controller.wireGuardManager.isAvailable ? .monospaced : .default))
                            .foregroundStyle(controller.wireGuardManager.isConnected ? Pmndre.brand.opacity(0.9) : Pmndre.textMuted)
                            .lineLimit(1)
                    }
                    Spacer()
                    if controller.wireGuardManager.isAvailable {
                        if controller.wireGuardManager.isBusy {
                            ProgressView()
                                .controlSize(.small)
                                .scaleEffect(0.65)
                        }
                        Toggle("", isOn: Binding(
                            get: { controller.wireGuardManager.isConnected },
                            set: { controller.setVPNFromUI(enabled: $0) }
                        ))
                        .labelsHidden()
                        .toggleStyle(.switch)
                        .controlSize(.mini)
                        .disabled(controller.wireGuardManager.isBusy)
                    } else {
                        Button {
                            controller.importVPNConfigFromUI()
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: "square.and.arrow.down")
                                    .font(.system(size: 10, weight: .semibold))
                                Text("Import…")
                                    .font(.system(size: 11, weight: .medium))
                            }
                            .foregroundStyle(vpnImportHovered ? Pmndre.text : Pmndre.textMuted)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                vpnImportHovered ? Pmndre.hoverHigh : Pmndre.sunk.opacity(0.65),
                                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(Pmndre.line.opacity(0.8), lineWidth: 0.5)
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .onHover { vpnImportHovered = $0 }
                    }
                }

                // Compact Endpoints bar inside WireGuard VPN (aligned under WireGuard VPN title)
                if controller.wireGuardManager.isAvailable {
                    let count = controller.wireGuardManager.profiles.count
                    let currentName = controller.wireGuardManager.activeProfile
                        ?? controller.wireGuardManager.selectedProfile
                        ?? controller.wireGuardManager.profiles.first?.name
                        ?? ""
                    HStack(spacing: 6) {
                        Text(count == 1 ? "1 endpoint configured" : "\(count) endpoints available")
                            .font(.system(size: 10.5))
                            .foregroundStyle(Pmndre.textMuted)
                            .lineLimit(1)
                            .padding(.leading, 17)
                        Spacer()
                        Menu {
                            ForEach(controller.wireGuardManager.profiles) { profile in
                                Button {
                                    controller.wireGuardManager.selectedProfile = profile.name
                                    if controller.wireGuardManager.isConnected {
                                        controller.setVPNFromUI(enabled: true, profile: profile.name)
                                    }
                                } label: {
                                    if profile.name == currentName {
                                        Label(profile.name, systemImage: "checkmark")
                                    } else {
                                        Text(profile.name)
                                    }
                                }
                            }
                            Divider()
                            Button("Import .conf or .zip…") {
                                controller.importVPNConfigFromUI()
                            }
                            if !currentName.isEmpty {
                                Button("Remove \"\(currentName)\"", role: .destructive) {
                                    controller.removeVPNProfileFromUI(name: currentName)
                                }
                            }
                            if count > 1 {
                                Button("Remove All (\(count))", role: .destructive) {
                                    controller.removeAllVPNProfilesFromUI()
                                }
                            }
                        } label: {
                            HStack(spacing: 3) {
                                Text("Endpoints")
                                    .font(.system(size: 10.5, weight: .medium))
                                Image(systemName: "chevron.up.chevron.down")
                                    .font(.system(size: 8.5, weight: .semibold))
                            }
                            .foregroundStyle(vpnImportHovered ? Pmndre.text : Pmndre.textMuted)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(
                                vpnImportHovered ? Pmndre.hoverHigh : Pmndre.sunk.opacity(0.65),
                                in: RoundedRectangle(cornerRadius: 5, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 5, style: .continuous)
                                    .strokeBorder(Pmndre.line.opacity(0.8), lineWidth: 0.5)
                            )
                        }
                        .menuStyle(.button)
                        .buttonStyle(.plain)
                        .menuIndicator(.hidden)
                        .fixedSize()
                        .onHover { vpnImportHovered = $0 }
                        .disabled(controller.wireGuardManager.isBusy)
                    }
                }
            }
            .padding(.horizontal, 11)
            .padding(.vertical, 9)

            if let tailscale = controller.tailscaleStatus {
                cardDivider
                tailscaleRow(tailscale)
            }

            // Last row (Pine mode only): Pine Agent SSE + Copy Pine Info, or Get Pine callout if Pine isn't running
            if controller.config.mode == .smartGuard {
                cardDivider

                if controller.isPineRunning || controller.sseClientCount > 0 {
                    HStack(spacing: 10) {
                        statusDot(active: controller.sseClientCount > 0, warning: false)
                        VStack(alignment: .leading, spacing: 1) {
                            Text("Pine Agent")
                                .font(.system(size: 12, weight: .medium))
                                .foregroundStyle(Pmndre.text)
                            Text(pineStatusText)
                                .font(.system(size: 10.5))
                                .foregroundStyle(Pmndre.textMuted)
                        }
                        Spacer()
                        Button {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(controller.pineSetupInstructions(), forType: .string)
                            copiedFeedback = true
                            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                                copiedFeedback = false
                            }
                        } label: {
                            HStack(spacing: 4) {
                                Image(systemName: copiedFeedback ? "checkmark" : "doc.on.doc")
                                    .font(.system(size: 10, weight: .semibold))
                                Text(copiedFeedback ? "Copied" : "Copy Pine Info")
                                    .font(.system(size: 11, weight: .medium))
                            }
                            .foregroundStyle(copiedFeedback ? Pmndre.brand : (copyHovered ? Pmndre.text : Pmndre.textMuted))
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(
                                copiedFeedback
                                    ? Pmndre.brand.opacity(0.14)
                                    : (copyHovered ? Pmndre.hoverHigh : Pmndre.sunk.opacity(0.65)),
                                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                            )
                            .overlay(
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .strokeBorder(
                                        copiedFeedback ? Pmndre.brand.opacity(0.35) : Pmndre.line.opacity(0.8),
                                        lineWidth: 0.5
                                    )
                            )
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .onHover { copyHovered = $0 }
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                } else {
                    VStack(alignment: .leading, spacing: 6) {
                        HStack(spacing: 10) {
                            statusDot(active: false, warning: true)
                            VStack(alignment: .leading, spacing: 1) {
                                Text("Pine Agent")
                                    .font(.system(size: 12, weight: .medium))
                                    .foregroundStyle(Pmndre.text)
                                Text("Not running")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(Pmndre.textMuted)
                            }
                            Spacer()
                            Button {
                                if let url = URL(string: "https://github.com/pmndre/pine/releases") {
                                    NSWorkspace.shared.open(url)
                                }
                            } label: {
                                HStack(spacing: 4) {
                                    Text("Get Pine")
                                        .font(.system(size: 11, weight: .semibold))
                                    Image(systemName: "arrow.up.right")
                                        .font(.system(size: 9.5, weight: .semibold))
                                }
                                .foregroundStyle(Pmndre.brand)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(
                                    Pmndre.brand.opacity(getPineHovered ? 0.22 : 0.14),
                                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                                )
                                .overlay(
                                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                                        .strokeBorder(Pmndre.brand.opacity(0.38), lineWidth: 0.5)
                                )
                                .contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                            .onHover { getPineHovered = $0 }
                        }

                        Text("Pine offers persistent, reactive events that listen and respond to Snatch's emitter.")
                            .font(.system(size: 10.5))
                            .foregroundStyle(Pmndre.faint)
                            .fixedSize(horizontal: false, vertical: true)
                            .padding(.leading, 17)
                    }
                    .padding(.horizontal, 11)
                    .padding(.vertical, 9)
                }
            }
        }
        .background(Pmndre.surface.opacity(0.68), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Pmndre.line.opacity(0.85), lineWidth: 0.5)
        )
    }

    // MARK: - Tailscale

    private func tailscaleRow(_ status: TailscaleStatus) -> some View {
        HStack(spacing: 10) {
            statusDot(active: status.isRunning, warning: controller.tailscaleError != nil)
            VStack(alignment: .leading, spacing: 1) {
                Text("Tailscale")
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(Pmndre.text)
                Text(tailscaleStatusText(status))
                    .font(.system(size: 10.5))
                    .foregroundStyle(controller.tailscaleError == nil ? Pmndre.textMuted : Pmndre.bad)
                    .lineLimit(1)
                    .help(controller.tailscaleError ?? "")
            }
            Spacer()
            if controller.isTailscaleBusy {
                ProgressView()
                    .controlSize(.small)
                    .scaleEffect(0.65)
            }
            if status.isRunning && !status.exitNodes.isEmpty {
                exitNodeMenu(status)
            }
        }
        .padding(.horizontal, 11)
        .padding(.vertical, 9)
    }

    private func exitNodeMenu(_ status: TailscaleStatus) -> some View {
        // WireGuard and an exit node both claim the default route.
        let blockedByVPN = controller.wireGuardManager.isConnected && status.activeExitNode == nil
        let ownNodes = status.exitNodes.filter { $0.country == nil }
        let countries = Dictionary(grouping: status.exitNodes.filter { $0.country != nil }) { $0.country ?? "" }

        return Menu {
            Button { controller.setTailscaleExitNodeFromUI(nil) } label: {
                checkedLabel("None", checked: status.activeExitNode == nil)
            }
            Divider()
            ForEach(ownNodes) { exitNodeButton($0) }
            ForEach(countries.keys.sorted(), id: \.self) { country in
                Menu(country) {
                    ForEach(countries[country] ?? []) { exitNodeButton($0) }
                }
            }
        } label: {
            HStack(spacing: 3) {
                Text("Exit Node")
                    .font(.system(size: 10.5, weight: .medium))
                Image(systemName: "chevron.up.chevron.down")
                    .font(.system(size: 8.5, weight: .semibold))
            }
            .foregroundStyle(exitNodeHovered ? Pmndre.text : Pmndre.textMuted)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(
                exitNodeHovered ? Pmndre.hoverHigh : Pmndre.sunk.opacity(0.65),
                in: RoundedRectangle(cornerRadius: 5, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 5, style: .continuous)
                    .strokeBorder(Pmndre.line.opacity(0.8), lineWidth: 0.5)
            )
        }
        .menuStyle(.button)
        .buttonStyle(.plain)
        .menuIndicator(.hidden)
        .fixedSize()
        .onHover { exitNodeHovered = $0 }
        .disabled(controller.isTailscaleBusy || blockedByVPN)
        .opacity(blockedByVPN ? 0.4 : 1.0)
        .help(blockedByVPN ? "Disconnect WireGuard VPN to use an exit node" : "Route internet traffic through a Tailscale exit node")
    }

    private func exitNodeButton(_ node: TailscaleStatus.ExitNode) -> some View {
        let name = node.city.map { "\($0) (\(node.name))" } ?? node.name
        return Button { controller.setTailscaleExitNodeFromUI(node.id) } label: {
            checkedLabel(node.isOnline ? name : "\(name) (offline)", checked: node.isActive)
        }
        .disabled(!node.isOnline && !node.isActive)
    }

    @ViewBuilder
    private func checkedLabel(_ title: String, checked: Bool) -> some View {
        if checked {
            Label(title, systemImage: "checkmark")
        } else {
            Text(title)
        }
    }

    private func tailscaleStatusText(_ status: TailscaleStatus) -> String {
        if let error = controller.tailscaleError { return error }
        guard status.isRunning else {
            return status.backendState == "NeedsLogin" ? "Signed out" : "Off"
        }
        guard let node = status.activeExitNode else { return "Connected" }
        return node.isOnline ? "Via \(node.name)" : "Exit node \(node.name) is offline"
    }

    private var filterStatusText: String {
        if !controller.extensionManager.filterEnabled { return "Off" }
        return controller.stats.filterRunning ? "Active" : "Starting…"
    }

    private var blocklistSummaryText: String {
        if controller.blocklistManager.isRefreshing {
            return "Updating blocklists…"
        }
        let total = controller.blocklistManager.totalBlockedDomains + controller.config.dns.blocklist.count
        let enabledLists = controller.blocklistManager.subscriptions.filter(\.enabled).count
        if total == 0 {
            return enabledLists > 0 ? "\(enabledLists) lists pending sync" : "No blocklists active"
        }
        return "\(formatCount(total)) domains blocked"
    }

    private var vpnStatusText: String {
        if controller.wireGuardManager.isBusy {
            return controller.wireGuardManager.isConnected ? "Disconnecting…" : "Connecting…"
        }
        if !controller.wireGuardManager.isAvailable {
            return "Import .conf or .zip"
        }
        if let active = controller.wireGuardManager.activeProfile {
            let rx = controller.wireGuardManager.rxBytes
            let tx = controller.wireGuardManager.txBytes
            if rx > 0 || tx > 0 {
                return "\(active) · ↓\(formatBytes(rx)) ↑\(formatBytes(tx))"
            }
            return active
        }
        if let selected = controller.wireGuardManager.selectedProfile {
            return "Off · \(selected)"
        }
        return "Off"
    }

    private func formatBytes(_ bytes: UInt64) -> String {
        if bytes < 1024 { return "\(bytes)B" }
        let kb = Double(bytes) / 1024.0
        if kb < 1024 { return String(format: "%.0fK", kb) }
        let mb = kb / 1024.0
        if mb < 1024 { return String(format: "%.1fM", mb) }
        return String(format: "%.2fG", mb / 1024.0)
    }

    private var pineStatusText: String {
        if controller.sseClientCount == 0 {
            return controller.isPineRunning ? "Not connected" : "Not running"
        }
        if controller.sseClientCount == 1 { return "Connected (1 stream)" }
        return "Connected (\(controller.sseClientCount) streams)"
    }

    private var cardDivider: some View {
        Rectangle()
            .fill(Pmndre.lineSoft.opacity(0.95))
            .frame(height: 0.5)
            .padding(.leading, 28)
    }

    // MARK: - Stats Card

    private var statsCard: some View {
        HStack(spacing: 0) {
            statCell("Allowed", value: controller.stats.totalAllowed, accent: Pmndre.brand)
            statDivider
            statCell("Denied", value: controller.stats.totalDenied, accent: controller.stats.totalDenied > 0 ? Pmndre.bad : Pmndre.text)
            statDivider
            statCell("DNS", value: controller.stats.totalDNSQueries, accent: Pmndre.info)
            statDivider
            statCell("Rules", value: controller.rules.count, accent: Pmndre.text)
        }
        .padding(.vertical, 8)
        .background(Pmndre.surface.opacity(0.68), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(Pmndre.line.opacity(0.85), lineWidth: 0.5)
        )
    }

    private var statDivider: some View {
        Rectangle()
            .fill(Pmndre.line.opacity(0.8))
            .frame(width: 0.5, height: 24)
    }

    private func statCell(_ title: String, value: Int, accent: Color) -> some View {
        VStack(spacing: 2) {
            Text(formatCount(value))
                .font(.system(size: 13, weight: .semibold, design: .monospaced).monospacedDigit())
                .foregroundStyle(accent)
                .lineLimit(1)
            Text(title)
                .font(.system(size: 10))
                .foregroundStyle(Pmndre.faint)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .help("\(title): \(value)")
    }

    private func formatCount(_ value: Int) -> String {
        if value >= 1_000_000 {
            return String(format: "%.1fM", Double(value) / 1_000_000.0)
        }
        if value >= 10_000 {
            return String(format: "%.1fk", Double(value) / 1_000.0)
        }
        return "\(value)"
    }

    // MARK: - Footer

    private var footerSection: some View {
        HStack(spacing: 6) {
            FooterButton(title: "Config", systemImage: "folder") {
                NSWorkspace.shared.open(controller.ruleStore.configDirectory)
            }

            Menu {
                Toggle("Launch at Login", isOn: Binding(
                    get: { controller.launchAtLogin },
                    set: { controller.setLaunchAtLogin($0) }
                ))
                Toggle("Show Menu Bar Icon", isOn: Binding(
                    get: { controller.showMenuBarIcon },
                    set: { controller.setMenuBarIconVisibleFromUI($0) }
                ))
                if controller.wireGuardManager.isAvailable {
                    Toggle("Auto-Connect VPN on Launch", isOn: Binding(
                        get: { controller.config.vpnAutoConnect },
                        set: { controller.setVPNAutoConnectFromUI($0) }
                    ))
                }
                Button("NextDNS Profile…") {
                    controller.editNextDNSProfileFromUI()
                }
                Divider()
                Button(copiedMCPFeedback ? "MCP Config Copied!" : "Copy MCP Config") {
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(controller.mcpConfigJSON(), forType: .string)
                    copiedMCPFeedback = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedMCPFeedback = false
                    }
                }
                Button(copiedTokenFeedback ? "Token Copied!" : "Copy Auth Token") {
                    let token = controller.ruleStore.bearerToken
                    NSPasteboard.general.clearContents()
                    NSPasteboard.general.setString(token, forType: .string)
                    copiedTokenFeedback = true
                    DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                        copiedTokenFeedback = false
                    }
                    // The pasteboard is world-readable to every app on the
                    // system; expire the secret from it (only if still ours).
                    DispatchQueue.main.asyncAfter(deadline: .now() + 60) {
                        if NSPasteboard.general.string(forType: .string) == token {
                            NSPasteboard.general.clearContents()
                        }
                    }
                }
                Button("Open Config Folder") {
                    NSWorkspace.shared.open(controller.ruleStore.configDirectory)
                }
                Divider()
                Button("Reinstall System Extension") {
                    controller.extensionManager.activateSystemExtension()
                }
            } label: {
                HStack(spacing: 4) {
                    Image(systemName: "gearshape")
                        .font(.system(size: 11, weight: .medium))
                    Text("More")
                        .font(.system(size: 11, weight: .medium))
                }
                .foregroundStyle(moreHovered ? Pmndre.text : Pmndre.textMuted)
                .padding(.horizontal, 8)
                .padding(.vertical, 5)
                .background(
                    moreHovered ? Pmndre.hoverHigh : Pmndre.surface.opacity(0.65),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(Pmndre.line.opacity(0.75), lineWidth: 0.5)
                )
            }
            .menuStyle(.button)
            .buttonStyle(.plain)
            .menuIndicator(.hidden)
            .fixedSize()
            .onHover { moreHovered = $0 }

            Spacer()

            FooterButton(title: "Quit", systemImage: "power", destructiveHover: true) {
                NSApplication.shared.terminate(nil)
            }
        }
    }

    // MARK: - Helpers

    private func statusBadge(title: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(color)
                .frame(width: 6, height: 6)
            Text(title)
                .font(.system(size: 11, weight: .semibold))
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .background(color.opacity(0.14), in: Capsule())
        .overlay(Capsule().strokeBorder(color.opacity(0.28), lineWidth: 0.5))
        .foregroundStyle(color)
    }

    private func statusDot(active: Bool, warning: Bool) -> some View {
        let color: Color = active ? Pmndre.brand : (warning ? Pmndre.warn : Pmndre.faint.opacity(0.45))
        return Circle()
            .fill(color)
            .frame(width: 7, height: 7)
    }
}

// MARK: - PMNDRE / Pine Logo Mark

/// Exact PMNDRE / Pine grid mark (800×800 viewBox).
private struct PineLogoMark: Shape {
    func path(in rect: CGRect) -> Path {
        let sx = rect.width / 800.0
        let sy = rect.height / 800.0
        func block(_ x: CGFloat, _ y: CGFloat, _ w: CGFloat, _ h: CGFloat) -> CGRect {
            CGRect(x: rect.minX + x * sx, y: rect.minY + y * sy, width: w * sx, height: h * sy)
        }
        var p = Path()
        p.addRect(block(280, 560, 240, 240))
        p.addRect(block(280, 280, 240, 240))
        p.addRect(block(0, 280, 240, 240))
        p.move(to: CGPoint(x: rect.minX + 560 * sx, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.minX + 280 * sx, y: rect.minY))
        p.addLine(to: CGPoint(x: rect.minX + 280 * sx, y: rect.minY + 240 * sy))
        p.addLine(to: CGPoint(x: rect.minX + 560 * sx, y: rect.minY + 240 * sy))
        p.addLine(to: CGPoint(x: rect.minX + 560 * sx, y: rect.minY + 520 * sy))
        p.addLine(to: CGPoint(x: rect.minX + 800 * sx, y: rect.minY + 520 * sy))
        p.addLine(to: CGPoint(x: rect.minX + 800 * sx, y: rect.minY))
        p.closeSubpath()
        return p
    }
}

// MARK: - Full-Width Segmented Controls

private struct FullWidthSegmentedControl<Item: Identifiable & Equatable>: View where Item.ID: Hashable {
    @State private var hoveredID: Item.ID?

    let items: [Item]
    @Binding var selection: Item.ID
    let title: (Item) -> String
    var showPineLogo: ((Item.ID) -> Bool) = { _ in false }
    var tintForSelection: ((Item.ID) -> Color?) = { _ in nil }
    var foregroundForTintedSelection: ((Item.ID) -> Color) = { _ in Pmndre.onAccent }
    var onHoverChange: ((Item.ID?) -> Void) = { _ in }

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let isSelected = selection == item.id
                let isHovered = hoveredID == item.id
                let customTint = isSelected ? tintForSelection(item.id) : nil

                Button {
                    withAnimation(.snappy(duration: 0.16)) {
                        selection = item.id
                    }
                } label: {
                    HStack(spacing: 4) {
                        if showPineLogo(item.id) {
                            PineLogoMark()
                                .frame(width: 9, height: 9)
                        }
                        Text(title(item))
                    }
                    .font(.system(size: 11.5, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(
                            isSelected
                                ? (customTint != nil ? foregroundForTintedSelection(item.id) : Pmndre.brand)
                                : (isHovered ? Pmndre.text : Pmndre.textMuted)
                        )
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 5.5)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(customTint ?? Pmndre.raised)
                                    .shadow(color: .black.opacity(0.28), radius: 2, x: 0, y: 0.5)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 6, style: .continuous)
                                            .strokeBorder(
                                                customTint == nil ? Pmndre.brand.opacity(0.30) : .clear,
                                                lineWidth: 0.5
                                            )
                                    )
                            } else if isHovered {
                                RoundedRectangle(cornerRadius: 6, style: .continuous)
                                    .fill(Pmndre.hover)
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { hovering in
                    let next = hovering ? item.id : (hoveredID == item.id ? nil : hoveredID)
                    hoveredID = next
                    onHoverChange(next)
                }
            }
        }
        .padding(3)
        .background(Pmndre.sunk.opacity(0.78), in: RoundedRectangle(cornerRadius: 8.5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 8.5, style: .continuous)
                .strokeBorder(Pmndre.line.opacity(0.85), lineWidth: 0.5)
        )
    }
}

private struct FullWidthOptionalSegmentedControl<Item: Identifiable & Equatable>: View where Item.ID: Hashable {
    @State private var hoveredID: Item.ID?

    let items: [Item]
    let selection: Item?
    let title: (Item) -> String
    let onSelect: (Item) -> Void

    var body: some View {
        HStack(spacing: 2) {
            ForEach(items) { item in
                let isSelected = selection == item
                let isHovered = hoveredID == item.id

                Button {
                    withAnimation(.snappy(duration: 0.16)) {
                        onSelect(item)
                    }
                } label: {
                    Text(title(item))
                        .font(.system(size: 10.5, weight: isSelected ? .semibold : .regular))
                        .foregroundStyle(isSelected ? Pmndre.text : (isHovered ? Pmndre.text : Pmndre.textMuted))
                        .lineLimit(1)
                        .minimumScaleFactor(0.9)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4.5)
                        .background {
                            if isSelected {
                                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                    .fill(Pmndre.raised)
                                    .shadow(color: .black.opacity(0.24), radius: 1.5, x: 0, y: 0.5)
                                    .overlay(
                                        RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                            .strokeBorder(Pmndre.info.opacity(0.30), lineWidth: 0.5)
                                    )
                            } else if isHovered {
                                RoundedRectangle(cornerRadius: 5.5, style: .continuous)
                                    .fill(Pmndre.hover)
                            }
                        }
                        .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .onHover { hovering in
                    hoveredID = hovering ? item.id : (hoveredID == item.id ? nil : hoveredID)
                }
            }
        }
        .padding(2.5)
        .background(Pmndre.sunk.opacity(0.75), in: RoundedRectangle(cornerRadius: 7.5, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 7.5, style: .continuous)
                .strokeBorder(Pmndre.line.opacity(0.75), lineWidth: 0.5)
        )
    }
}

private struct PendingActionButton: View {
    let title: String
    let tint: Color
    let action: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            Text(title)
                .font(.system(size: 11, weight: .medium))
                .foregroundStyle(tint)
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4.5)
                .background(
                    tint.opacity(hovered ? 0.22 : 0.12),
                    in: RoundedRectangle(cornerRadius: 6, style: .continuous)
                )
                .overlay(
                    RoundedRectangle(cornerRadius: 6, style: .continuous)
                        .strokeBorder(tint.opacity(hovered ? 0.40 : 0.22), lineWidth: 0.5)
                )
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
    }
}

private struct FooterButton: View {
    let title: String
    let systemImage: String
    var destructiveHover: Bool = false
    let action: () -> Void
    @State private var hovered = false

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                Image(systemName: systemImage)
                    .font(.system(size: 11, weight: .medium))
                Text(title)
                    .font(.system(size: 11, weight: .medium))
            }
            .foregroundStyle(hovered ? (destructiveHover ? Pmndre.bad : Pmndre.text) : Pmndre.textMuted)
            .padding(.horizontal, 8)
            .padding(.vertical, 5)
            .background(
                hovered
                    ? (destructiveHover ? Pmndre.bad.opacity(0.14) : Pmndre.hoverHigh)
                    : Pmndre.surface.opacity(0.65),
                in: RoundedRectangle(cornerRadius: 6, style: .continuous)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 6, style: .continuous)
                    .strokeBorder(
                        hovered && destructiveHover ? Pmndre.bad.opacity(0.32) : Pmndre.line.opacity(0.75),
                        lineWidth: 0.5
                    )
            )
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .onHover { hovered = $0 }
    }
}

// MARK: - Floating Opaque Mode Tooltip Panel (above AppKit switches & MenuBarExtra)

private struct AnchorViewReader: NSViewRepresentable {
    let onResolve: (NSView) -> Void

    func makeNSView(context: Context) -> NSView {
        let view = NSView()
        DispatchQueue.main.async { onResolve(view) }
        return view
    }

    func updateNSView(_ nsView: NSView, context: Context) {
        DispatchQueue.main.async { onResolve(nsView) }
    }
}

private final class ModeTooltipPresenter {
    static let shared = ModeTooltipPresenter()

    private var panel: NSPanel?
    private var hosting: NSHostingView<AnyView>?
    private weak var observedWindow: NSWindow?
    private var windowObservers: [NSObjectProtocol] = []

    private init() {}

    func show(content: AnyView, below anchorView: NSView) {
        guard let parentWindow = anchorView.window else { return }
        observeParentWindowIfNeeded(parentWindow)

        let panel = ensurePanel()
        let hosting: NSHostingView<AnyView>
        if let existing = self.hosting {
            existing.rootView = content
            hosting = existing
        } else {
            let created = NSHostingView(rootView: content)
            created.appearance = NSAppearance(named: .darkAqua)
            panel.contentView = created
            self.hosting = created
            hosting = created
        }

        hosting.layoutSubtreeIfNeeded()
        let size = hosting.fittingSize

        let rectInWindow = anchorView.convert(anchorView.bounds, to: nil)
        let rectOnScreen = parentWindow.convertToScreen(rectInWindow)
        let x = rectOnScreen.midX - size.width / 2
        let y = rectOnScreen.minY - size.height - 6

        panel.level = NSWindow.Level(rawValue: max(parentWindow.level.rawValue + 1, NSWindow.Level.popUpMenu.rawValue))
        panel.setFrame(NSRect(x: x, y: y, width: size.width, height: size.height), display: true)
        panel.invalidateShadow()
        panel.orderFrontRegardless()
    }

    func hide() {
        panel?.orderOut(nil)
    }

    private func ensurePanel() -> NSPanel {
        if let panel { return panel }
        let p = NSPanel(
            contentRect: NSRect(x: 0, y: 0, width: 320, height: 64),
            styleMask: [.borderless, .nonactivatingPanel],
            backing: .buffered,
            defer: false
        )
        p.level = .popUpMenu
        p.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        p.isOpaque = false
        p.backgroundColor = .clear
        p.hasShadow = true
        p.ignoresMouseEvents = true
        p.hidesOnDeactivate = false
        p.appearance = NSAppearance(named: .darkAqua)
        self.panel = p
        return p
    }

    private func observeParentWindowIfNeeded(_ window: NSWindow) {
        if observedWindow === window { return }
        for token in windowObservers {
            NotificationCenter.default.removeObserver(token)
        }
        windowObservers.removeAll()
        observedWindow = window

        let names: [Notification.Name] = [
            NSWindow.willCloseNotification,
            NSWindow.didResignKeyNotification
        ]
        for name in names {
            let token = NotificationCenter.default.addObserver(forName: name, object: window, queue: .main) { [weak self] _ in
                self?.hide()
            }
            windowObservers.append(token)
        }
    }
}
