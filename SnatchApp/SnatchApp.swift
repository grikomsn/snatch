import AppKit
import Combine
import Foundation
import Network
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

final class AppController: ObservableObject, SnatchControlDelegate {
    static let shared = AppController()

    let ruleStore: RuleStore
    let telemetryStore: TelemetryStore
    let extensionManager: SystemExtensionManager
    let extensionClient: ExtensionClient
    let wireGuardManager: WireGuardManager
    let blocklistManager: BlocklistManager
    let mcpHandler: MCPHandler
    let httpServer: LocalHTTPServer

    @Published var config: SnatchConfig
    @Published var rules: [FirewallRule]
    @Published var pendingFlows: [PendingFlow] = []
    @Published var stats = ExtensionStats()
    @Published var xpcConnected = false
    @Published var sseClientCount = 0
    @Published var isPineRunning = false
    /// Nil until the Tailscale CLI has answered once, so the row stays hidden without Tailscale.
    @Published var tailscaleStatus: TailscaleStatus?
    @Published var tailscaleError: String?
    @Published var isTailscaleBusy = false
    @Published var launchAtLogin = false
    @Published var showMenuBarIcon = MenuBarIconPreference().isVisible {
        didSet { MenuBarIconPreference().isVisible = showMenuBarIcon }
    }
    @Published var serverError: String?

    /// Cached on-demand telemetry for MCP queries; never `@Published` because the
    /// menu bar UI does not render connection/DNS logs.
    private var recentConnections: [ConnectionEvent] = []
    private var recentDNS: [DNSLogEntry] = []

    private let stateLock = NSLock()
    /// Guarded by stateLock. Prevents overlapping stats fetches from stacking
    /// up behind a backlogged extension state queue.
    private var statsInFlight = false
    private var statsGeneration = 0
    private let batchQueue = DispatchQueue(label: "dev.drcmda.snatch.batch")
    private let pineCheckQueue = DispatchQueue(label: "dev.drcmda.snatch.pine-check", qos: .utility)
    private let tailscaleSyncQueue = DispatchQueue(label: "dev.drcmda.snatch.tailscale-dns", qos: .utility)
    private var lastTailscaleSnapshot: TailscaleMagicDNSSnapshot?
    private var lastTailscaleSyncAt: Date = .distantPast
    private var tailscaleSyncTimer: Timer?
    private let tailscalePathMonitor = NWPathMonitor()
    private var batchWorkItem: DispatchWorkItem?
    private var lastBatchSentAt: Date = .distantPast
    private var seenAuditPairs = Set<String>()
    private var pendingAuditItems: [[String: String]] = []
    private var auditDigestTimer: Timer?
    private var telemetryPruneTimer: Timer?
    private var popoverRefreshTimer: Timer?
    private var visiblePanels = Set<UUID>()
    private let panelPresenter = PanelWindowPresenter()
    private var cancellables = Set<AnyCancellable>()
    private var alertCoordinator: ConnectionAlertCoordinator?

    init() {
        let store = RuleStore()
        self.ruleStore = store
        self.telemetryStore = TelemetryStore(
            databaseURL: store.configDirectory.appendingPathComponent("telemetry.db")
        )
        self.config = store.currentConfig()
        self.rules = store.allRules()
        self.extensionManager = SystemExtensionManager()
        self.extensionClient = ExtensionClient()
        self.wireGuardManager = WireGuardManager()
        self.blocklistManager = BlocklistManager(ruleStore: store)
        self.mcpHandler = MCPHandler()
        self.httpServer = LocalHTTPServer(
            port: store.currentConfig().mcpPort,
            bearerToken: store.bearerToken,
            mcpHandler: mcpHandler
        )

        self.mcpHandler.delegate = self

        // Forward child ObservableObject updates so SwiftUI menu bar re-renders cleanly
        extensionManager.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)
        wireGuardManager.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in
                guard let self else { return }
                self.objectWillChange.send()
                self.updateTailscaleSyncTimer()
            }
            .store(in: &cancellables)
        blocklistManager.objectWillChange
            .receive(on: RunLoop.main)
            .sink { [weak self] _ in self?.objectWillChange.send() }
            .store(in: &cancellables)

        if CommandLine.arguments.contains("--uninstall") {
            extensionManager.deactivateSystemExtension {
                NSApplication.shared.terminate(nil)
            }
            return
        }

        if CommandLine.arguments.contains("--enable-login-item") {
            try? SMAppService.mainApp.register()
        }
        self.launchAtLogin = (SMAppService.mainApp.status == .enabled)

        wireCallbacks()
        self.alertCoordinator = ConnectionAlertCoordinator(controller: self)
        startServices()
    }

    private func wireCallbacks() {
        extensionManager.onExtensionActivated = { [weak self] in
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.0) {
                self?.extensionClient.connect()
                self?.syncExtensionState()
            }
        }

        extensionManager.onProviderEnabled = { [weak self] in
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.6) {
                self?.extensionClient.reconnectIfNeeded()
            }
            // One follow-up retry in case macOS took >0.6s to start the provider.
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0) {
                self?.extensionClient.reconnectIfNeeded()
            }
        }

        extensionClient.onConnectionStateChanged = { [weak self] connected in
            guard let self else { return }
            if self.xpcConnected != connected {
                self.xpcConnected = connected
            }
            if connected {
                self.syncExtensionState()
                self.extensionClient.pushSubscribedBlocklist(self.blocklistManager.currentPayload())
                self.extensionClient.pushControlPlaneIdentity(self.httpServer.currentControlPlaneIdentity)
                self.extensionClient.pushAgentConnected(self.sseClientCount > 0)
                self.refreshTailscaleMagicDNS(force: true)
                self.refreshStats()
            }
        }

        blocklistManager.onMergedPayloadUpdated = { [weak self] payload, _ in
            guard let self else { return }
            self.extensionClient.pushSubscribedBlocklist(payload)
        }

        extensionClient.onPendingFlowReceived = { [weak self] pending in
            guard let self else { return }
            DispatchQueue.main.async {
                self.stateLock.lock()
                if !self.pendingFlows.contains(where: { $0.id == pending.id }) {
                    self.pendingFlows.append(pending)
                }
                self.stateLock.unlock()
                self.schedulePendingBatchBroadcast()
            }
        }

        extensionClient.onPendingFlowResolved = { [weak self] pendingID, action, reason in
            guard let self else { return }
            DispatchQueue.main.async {
                self.stateLock.lock()
                self.pendingFlows.removeAll { $0.id == pendingID }
                self.stateLock.unlock()
                struct ResolvedPayload: Encodable {
                    let id: String
                    let action: String
                    let reason: String
                }
                self.httpServer.broadcastEvent(
                    name: "flow_resolved",
                    id: pendingID,
                    payload: ResolvedPayload(id: pendingID, action: action, reason: reason)
                )
            }
        }

        extensionClient.onConnectionRecorded = { [weak self] event in
            guard let self else { return }
            guard event.reason == "smart_guard_tier2_audit" else { return }
            self.stateLock.lock()
            let targetHost = event.remoteHostname.map { RuleEngine.registrableDomain(for: $0) } ?? event.remoteIP
            let key = "\(event.process.stableKey)|\(targetHost)"
            if !self.seenAuditPairs.contains(key) {
                if self.seenAuditPairs.count > 4000 {
                    self.seenAuditPairs.removeAll(keepingCapacity: true)
                }
                self.seenAuditPairs.insert(key)
                if self.pendingAuditItems.count < 25 {
                    self.pendingAuditItems.append([
                        "proc": event.process.name,
                        "sig": event.process.signingID ?? "",
                        "team": event.process.teamID ?? "",
                        "path": event.process.path,
                        "host": event.remoteHostname ?? event.remoteIP,
                        "base_domain": targetHost,
                        "port": String(event.remotePort)
                    ])
                }
            }
            self.stateLock.unlock()
        }

        extensionClient.onDNSRecorded = { [weak self] entry in
            guard let self else { return }
            if entry.action == "blocked" {
                self.httpServer.broadcastEvent(name: "dns_blocked", id: entry.id.uuidString, payload: entry)
            }
        }

        extensionClient.onTelemetryBatchReceived = { [weak self] batch in
            self?.telemetryStore.ingestBatch(batch)
        }

        httpServer.onControlPlaneIdentityChanged = { [weak self] identity in
            guard let self else { return }
            self.extensionClient.pushControlPlaneIdentity(identity)
        }

        httpServer.onSSEClientCountChanged = { [weak self] count in
            guard let self else { return }
            if self.sseClientCount != count {
                self.sseClientCount = count
            }
            if count > 0 {
                if !self.isPineRunning {
                    self.isPineRunning = true
                }
            } else {
                self.refreshPineRunningStatus()
            }
            self.extensionClient.pushAgentConnected(count > 0)
            self.updateAuditDigestTimer(active: count > 0)
            if count > 0 {
                self.schedulePendingBatchBroadcast()
            }
        }
    }

    /// Coalesces bursts of pending flows into a single compact SSE `pending_batch` event
    /// (debounced 600ms, max 1 every 2s) so Pine never gets flooded.
    private func schedulePendingBatchBroadcast() {
        batchQueue.async { [weak self] in
            guard let self else { return }
            self.batchWorkItem?.cancel()
            let elapsed = Date().timeIntervalSince(self.lastBatchSentAt)
            let delay = max(0.6, 2.0 - elapsed)
            let work = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.stateLock.lock()
                let snapshot = self.pendingFlows
                self.stateLock.unlock()
                guard !snapshot.isEmpty, self.httpServer.sseClientCount > 0 else { return }

                struct CompactFlow: Encodable {
                    let id: String
                    let proc: String
                    let sig: String?
                    let team: String?
                    let path: String
                    let cmd: String?
                    let parent: String?
                    let target: String
                    let ip: String
                    let proto: String
                    let count: Int
                    let extraTargets: [String]?
                    let expiresInSec: Int
                }
                struct BatchPayload: Encodable {
                    let pending_count: Int
                    let flows: [CompactFlow]
                }

                let now = Date()
                let compact = snapshot.prefix(8).map { f in
                    CompactFlow(
                        id: f.id,
                        proc: f.process.name,
                        sig: f.process.signingID,
                        team: f.process.teamID,
                        path: f.process.path,
                        cmd: f.process.commandLine.map { String($0.prefix(120)) },
                        parent: f.process.parentName,
                        target: f.displayTarget,
                        ip: f.remoteIP,
                        proto: f.networkProtocol,
                        count: f.flowCount,
                        extraTargets: f.additionalTargets,
                        expiresInSec: max(0, Int(f.expiresAt.timeIntervalSince(now)))
                    )
                }
                self.lastBatchSentAt = Date()
                let batchID = "batch-\(Int(self.lastBatchSentAt.timeIntervalSince1970 * 1000))"
                self.httpServer.broadcastEvent(
                    name: "pending_batch",
                    id: batchID,
                    payload: BatchPayload(pending_count: snapshot.count, flows: compact)
                )
            }
            self.batchWorkItem = work
            self.batchQueue.asyncAfter(deadline: .now() + delay, execute: work)
        }
    }

    private func startServices() {
        do {
            try httpServer.start()
        } catch {
            serverError = error.localizedDescription
        }
        extensionClient.connect()
        extensionManager.refreshProviderStates(autoUpgradeIfInstalled: true)
        if config.vpnAutoConnect {
            let preferred = config.vpnPreferredProfile
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
                self?.wireGuardManager.autoConnectIfNeeded(preferredProfile: preferred)
            }
        }
        blocklistManager.startAutoRefresh()
        refreshPineRunningStatus()
        refreshTailscaleMagicDNS(force: true)
        updateTailscaleSyncTimer()
        startTailscalePathMonitor()

        // Background retention pruning for the persistent SQLite telemetry DB (startup + every 6h)
        DispatchQueue.global(qos: .background).asyncAfter(deadline: .now() + 10.0) { [weak self] in
            self?.telemetryStore.pruneExpiredData()
        }
        telemetryPruneTimer = Timer.scheduledTimer(withTimeInterval: 6 * 3600.0, repeats: true) { [weak self] _ in
            DispatchQueue.global(qos: .background).async {
                self?.telemetryStore.pruneExpiredData()
            }
        }
    }

    private static func findTailscaleCLI() -> String? {
        let candidates = [
            "/Applications/Tailscale.app/Contents/MacOS/Tailscale",
            "/opt/homebrew/bin/tailscale",
            "/usr/local/bin/tailscale"
        ]
        let fm = FileManager.default
        return candidates.first { fm.isExecutableFile(atPath: $0) }
    }

    private func updateTailscaleSyncTimer() {
        let shouldPoll = wireGuardManager.isConnected && Self.findTailscaleCLI() != nil
        if shouldPoll {
            guard tailscaleSyncTimer == nil else { return }
            refreshTailscaleMagicDNS(force: false)
            tailscaleSyncTimer = Timer.scheduledTimer(withTimeInterval: 60.0, repeats: true) { [weak self] _ in
                self?.refreshTailscaleMagicDNS(force: false)
            }
        } else {
            tailscaleSyncTimer?.invalidate()
            tailscaleSyncTimer = nil
        }
    }

    /// Resyncs when an interface comes or goes, so split DNS routes arrive when Tailscale
    /// connects after Snatch without polling in the background.
    private func startTailscalePathMonitor() {
        guard Self.findTailscaleCLI() != nil else { return }
        var pending: DispatchWorkItem?
        tailscalePathMonitor.pathUpdateHandler = { [weak self] _ in
            pending?.cancel()
            let work = DispatchWorkItem { self?.refreshTailscaleMagicDNS(force: true) }
            pending = work
            DispatchQueue.main.asyncAfter(deadline: .now() + 2.0, execute: work)
        }
        tailscalePathMonitor.start(queue: .main)
    }

    private static func runTailscale(_ arguments: [String]) -> (status: Int32, stdout: Data, stderr: String)? {
        guard let cli = findTailscaleCLI() else { return nil }
        let proc = Process()
        proc.executableURL = URL(fileURLWithPath: cli)
        proc.arguments = arguments
        let stdout = Pipe()
        let stderr = Pipe()
        proc.standardOutput = stdout
        proc.standardError = stderr
        do {
            try proc.run()
        } catch {
            return nil
        }
        let out = stdout.fileHandleForReading.readDataToEndOfFile()
        let err = stderr.fileHandleForReading.readDataToEndOfFile()
        proc.waitUntilExit()
        return (proc.terminationStatus, out, String(decoding: err, as: UTF8.self))
    }

    /// Routes internet traffic through a Tailscale exit node, or directly when `ip` is nil.
    /// UI only: agents can read the exit node in `snatch_status` but not change it.
    func setTailscaleExitNodeFromUI(_ ip: String?) {
        isTailscaleBusy = true
        tailscaleError = nil
        tailscaleSyncQueue.async { [weak self] in
            let result = Self.runTailscale(["set", "--exit-node=\(ip ?? "")"])
            DispatchQueue.main.async {
                guard let self else { return }
                self.isTailscaleBusy = false
                if result?.status != 0 {
                    let detail = result?.stderr.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
                    self.tailscaleError = detail.isEmpty ? "Couldn't change the exit node" : detail
                }
                self.refreshTailscaleMagicDNS(force: true)
            }
        }
    }

    /// Syncs Tailscale status, split DNS routes, and the local MagicDNS peer table to the System Extension so `*.ts.net`
    /// resolution stays instant even when Snatch's native WireGuard `PacketTunnelProvider`
    /// shares the extension process with `DNSProxyProvider` (where macOS NECP blocks utun access).
    func refreshTailscaleMagicDNS(force: Bool) {
        guard Self.findTailscaleCLI() != nil else { return }
        tailscaleSyncQueue.async { [weak self] in
            guard let self else { return }
            let now = Date()
            if !force && now.timeIntervalSince(self.lastTailscaleSyncAt) < 15.0 {
                return
            }
            self.lastTailscaleSyncAt = now

            guard let result = Self.runTailscale(["status", "--json"]), result.status == 0 else { return }
            let status = TailscaleStatus(statusJSONData: result.stdout)
            DispatchQueue.main.async {
                if self.tailscaleStatus != status { self.tailscaleStatus = status }
            }
            guard var snapshot = TailscaleMagicDNSParser.parse(statusJSONData: result.stdout) else { return }
            // Tailscale versions without `dns status --json` fail here and simply have no routes.
            if let dns = Self.runTailscale(["dns", "status", "--json"]), dns.status == 0 {
                snapshot.splitDNSDomains = TailscaleSplitDNSParser.parse(dnsStatusJSONData: dns.stdout)
            }
            if force || snapshot != self.lastTailscaleSnapshot {
                self.lastTailscaleSnapshot = snapshot
                self.extensionClient.pushTailscaleDNS(snapshot)
            }
        }
    }

    /// Detects whether Pine (desktop app or CLI daemon) is running locally so Pine mode
    /// can show Copy Pine Info when available or link to Pine releases otherwise.
    func refreshPineRunningStatus() {
        if sseClientCount > 0 {
            if !isPineRunning { isPineRunning = true }
            return
        }
        let appRunning = NSWorkspace.shared.runningApplications.contains { app in
            if let bid = app.bundleIdentifier?.lowercased(),
               bid == "dev.pine.desktop" || bid.hasPrefix("dev.pine.desktop.") {
                return true
            }
            if app.bundleURL?.lastPathComponent.lowercased() == "pine.app" {
                return true
            }
            return false
        }
        if appRunning {
            if !isPineRunning { isPineRunning = true }
            return
        }
        pineCheckQueue.async { [weak self] in
            let daemonRunning = ProcessInspector.isPineDaemonRunning()
            DispatchQueue.main.async {
                guard let self else { return }
                let resolved = self.sseClientCount > 0 || daemonRunning
                if self.isPineRunning != resolved {
                    self.isPineRunning = resolved
                }
            }
        }
    }

    /// Runs lightweight stats + WireGuard polling only while the menu bar popover
    /// or the standalone panel is open so Snatch.app stays completely idle in the background.
    func setPopoverVisible(_ visible: Bool, id: UUID) {
        let wasVisible = !visiblePanels.isEmpty
        if visible {
            visiblePanels.insert(id)
        } else {
            visiblePanels.remove(id)
        }
        guard wasVisible == visiblePanels.isEmpty else { return }
        popoverRefreshTimer?.invalidate()
        popoverRefreshTimer = nil

        if visible {
            refreshStats()
            wireGuardManager.refresh()
            refreshPineRunningStatus()
            refreshTailscaleMagicDNS(force: false)
            popoverRefreshTimer = Timer.scheduledTimer(withTimeInterval: 3.0, repeats: true) { [weak self] _ in
                self?.refreshStats()
                self?.wireGuardManager.refresh()
                self?.refreshTailscaleMagicDNS(force: false)
                if self?.config.mode == .smartGuard {
                    self?.refreshPineRunningStatus()
                }
            }
        }
    }

    private func updateAuditDigestTimer(active: Bool) {
        if active {
            guard auditDigestTimer == nil else { return }
            auditDigestTimer = Timer.scheduledTimer(withTimeInterval: 45.0, repeats: true) { [weak self] _ in
                self?.flushAuditDigest()
            }
        } else {
            auditDigestTimer?.invalidate()
            auditDigestTimer = nil
        }
    }

    private func flushAuditDigest() {
        guard httpServer.sseClientCount > 0 else { return }
        stateLock.lock()
        let items = pendingAuditItems
        pendingAuditItems.removeAll()
        stateLock.unlock()
        guard !items.isEmpty else { return }

        struct DigestPayload: Encodable {
            let count: Int
            let new_activity: [[String: String]]
        }
        httpServer.broadcastEvent(
            name: "audit_digest",
            id: "audit-\(Int(Date().timeIntervalSince1970))",
            payload: DigestPayload(count: items.count, new_activity: items)
        )
    }

    func syncExtensionState() {
        let cfg = ruleStore.currentConfig()
        let all = ruleStore.allRules()
        DispatchQueue.main.async {
            self.config = cfg
            self.rules = all
        }
        extensionClient.pushConfig(cfg)
        extensionClient.pushRules(all)
    }

    func refreshStats() {
        stateLock.lock()
        guard xpcConnected, !statsInFlight else {
            stateLock.unlock()
            return
        }
        statsInFlight = true
        statsGeneration += 1
        let generation = statsGeneration
        stateLock.unlock()

        // Safety reset: if the XPC connection dies mid-call the reply may never
        // arrive, which would otherwise wedge stats refresh forever.
        DispatchQueue.global().asyncAfter(deadline: .now() + 10) { [weak self] in
            guard let self else { return }
            self.stateLock.lock()
            if self.statsGeneration == generation {
                self.statsInFlight = false
            }
            self.stateLock.unlock()
        }

        extensionClient.fetchStats { [weak self] snap in
            guard let self else { return }
            self.stateLock.lock()
            if self.statsGeneration == generation {
                self.statsInFlight = false
            }
            self.stateLock.unlock()
            guard let snap else { return }
            DispatchQueue.main.async {
                self.stateLock.lock()
                let statsChanged = self.stats != snap.stats
                let pendingChanged = self.pendingFlows != snap.pendingFlows
                self.stateLock.unlock()

                if statsChanged {
                    self.stateLock.lock()
                    self.stats = snap.stats
                    self.stateLock.unlock()
                }
                if pendingChanged {
                    self.stateLock.lock()
                    self.pendingFlows = snap.pendingFlows
                    self.stateLock.unlock()
                }
            }
        }
    }

    /// Synchronous on-demand stats pull used by MCP `snatch_status` on `mcpQueue`.
    private func fetchStatsSync(timeout: TimeInterval = 1.0) -> ExtensionStatsSnapshot? {
        guard xpcConnected else { return nil }
        let sem = DispatchSemaphore(value: 0)
        var result: ExtensionStatsSnapshot?
        extensionClient.fetchStats { snap in
            result = snap
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + timeout)
        if let snap = result {
            DispatchQueue.main.async {
                if self.stats != snap.stats {
                    self.stateLock.lock()
                    self.stats = snap.stats
                    self.stateLock.unlock()
                }
                if self.pendingFlows != snap.pendingFlows {
                    self.stateLock.lock()
                    self.pendingFlows = snap.pendingFlows
                    self.stateLock.unlock()
                }
            }
        }
        return result
    }

    /// Synchronous on-demand full snapshot pull used by MCP log queries on `mcpQueue`.
    private func fetchSnapshotSync(timeout: TimeInterval = 1.5) -> ExtensionSnapshot? {
        guard xpcConnected else { return nil }
        let sem = DispatchSemaphore(value: 0)
        var result: ExtensionSnapshot?
        extensionClient.fetchSnapshot { snap in
            result = snap
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + timeout)
        if let snap = result {
            stateLock.lock()
            recentConnections = snap.recentConnections
            recentDNS = snap.recentDNS
            stateLock.unlock()
        }
        return result
    }

    // MARK: - Local UI Actions

    func setModeFromUI(_ mode: FirewallMode) {
        if let updated = try? ruleStore.setMode(mode, viaMCP: false) {
            config = updated
            syncExtensionState()
            if mode == .smartGuard {
                refreshPineRunningStatus()
            }
            struct ModeEvent: Encodable { let mode: String }
            httpServer.broadcastEvent(name: "mode_changed", payload: ModeEvent(mode: mode.rawValue))
        }
    }

    func setDNSUpstreamFromUI(mode: DNSUpstreamMode, dohURL: String? = nil, dotHost: String? = nil, dotServerName: String? = nil) {
        _ = mcpSetDNSUpstream(mode: mode, dohURL: dohURL, dotHost: dotHost, dotServerName: dotServerName, dotPort: 853)
    }

    /// Switches to the remembered NextDNS profile, or asks for one on first use.
    func selectNextDNSFromUI() {
        if let url = config.dns.nextDNSURL {
            setDNSUpstreamFromUI(mode: .doh, dohURL: url)
        } else {
            editNextDNSProfileFromUI()
        }
    }

    func editNextDNSProfileFromUI() {
        let field = NSTextField(frame: NSRect(x: 0, y: 0, width: 260, height: 24))
        field.placeholderString = "abc123"
        field.stringValue = config.dns.nextDNSURL
            .flatMap { NextDNSProfile($0) }
            .map { $0.deviceName == nil ? $0.id : $0.dohURL } ?? ""

        let alert = NSAlert()
        alert.messageText = "Use NextDNS"
        alert.informativeText = "Enter your profile ID, or paste the DNS-over-HTTPS address from the Setup tab at my.nextdns.io."
        alert.accessoryView = field
        alert.addButton(withTitle: "Use NextDNS")
        alert.addButton(withTitle: "Cancel")
        alert.window.initialFirstResponder = field

        NSApp.activate(ignoringOtherApps: true)
        while alert.runModal() == .alertFirstButtonReturn {
            if let profile = NextDNSProfile(field.stringValue) {
                setDNSUpstreamFromUI(mode: .doh, dohURL: profile.dohURL)
                return
            }
            alert.alertStyle = .warning
            alert.informativeText = "That isn't a NextDNS profile. Enter the six-character profile ID, such as abc123, or the full address https://dns.nextdns.io/abc123."
        }
    }

    func setVPNFromUI(enabled: Bool, profile: String? = nil) {
        if enabled, let target = profile ?? wireGuardManager.selectedProfile {
            config = ruleStore.updateConfig { $0.vpnPreferredProfile = target }
        }
        wireGuardManager.setEnabledFromUI(enabled: enabled, profile: profile)
    }

    func setVPNAutoConnectFromUI(_ enabled: Bool) {
        let updated = ruleStore.updateConfig { cfg in
            cfg.vpnAutoConnect = enabled
            if enabled, cfg.vpnPreferredProfile == nil {
                cfg.vpnPreferredProfile = wireGuardManager.activeProfile ?? wireGuardManager.selectedProfile
            }
        }
        config = updated
        if enabled && !wireGuardManager.isConnected {
            wireGuardManager.autoConnectIfNeeded(preferredProfile: updated.vpnPreferredProfile)
        }
    }

    func importVPNConfigFromUI() {
        let panel = NSOpenPanel()
        panel.title = "Import WireGuard Configuration"
        panel.message = "Select a WireGuard .conf file or provider .zip archive (e.g. Mullvad)."
        panel.prompt = "Import"
        panel.canChooseFiles = true
        panel.canChooseDirectories = false
        panel.allowsMultipleSelection = false
        var allowed: [UTType] = [.zip]
        if let confType = UTType(filenameExtension: "conf") {
            allowed.append(confType)
        }
        panel.allowedContentTypes = allowed
        panel.directoryURL = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first

        NSApp.activate(ignoringOtherApps: true)
        guard panel.runModal() == .OK, let url = panel.url else { return }

        let runImport: (Bool) -> Void = { [weak self] importAll in
            guard let self else { return }
            self.wireGuardManager.importFromUI(path: url.path, importAll: importAll) { [weak self] outcome in
                guard let self else { return }
                switch outcome {
                case .success(let result):
                    if let profile = result["profile"] as? String {
                        self.config = self.ruleStore.updateConfig { $0.vpnPreferredProfile = profile }
                    }
                case .failure(let error):
                    let alert = NSAlert()
                    alert.alertStyle = .warning
                    alert.messageText = "Could not import WireGuard config"
                    alert.informativeText = error.localizedDescription
                    alert.runModal()
                }
            }
        }

        if url.pathExtension.lowercased() == "zip" {
            DispatchQueue.global(qos: .userInitiated).async {
                do {
                    let (_, firstEntry, allEntries) = try WireGuardConfigParser.loadFromFile(at: url.path)
                    DispatchQueue.main.async {
                        if allEntries.count > 1 {
                            let firstName = ((firstEntry as NSString).lastPathComponent as NSString).deletingPathExtension
                            let prompt = NSAlert()
                            prompt.alertStyle = .informational
                            prompt.messageText = "Import WireGuard Profiles"
                            prompt.informativeText = "This archive contains \(allEntries.count) WireGuard endpoints. Import all of them so you can switch relays in Snatch, or just \(firstName)?"
                            prompt.addButton(withTitle: "Import All (\(allEntries.count))")
                            prompt.addButton(withTitle: "Import Only \(firstName)")
                            prompt.addButton(withTitle: "Cancel")
                            let choice = prompt.runModal()
                            if choice == .alertThirdButtonReturn { return }
                            runImport(choice == .alertFirstButtonReturn)
                        } else {
                            runImport(false)
                        }
                    }
                } catch {
                    DispatchQueue.main.async {
                        let alert = NSAlert()
                        alert.alertStyle = .warning
                        alert.messageText = "Could not import WireGuard config"
                        alert.informativeText = error.localizedDescription
                        alert.runModal()
                    }
                }
            }
        } else {
            runImport(false)
        }
    }

    func removeVPNProfileFromUI(name: String) {
        wireGuardManager.removeProfileFromUI(named: name) { [weak self] outcome in
            guard let self else { return }
            switch outcome {
            case .success:
                if self.config.vpnPreferredProfile == name {
                    self.config = self.ruleStore.updateConfig { $0.vpnPreferredProfile = self.wireGuardManager.selectedProfile }
                }
            case .failure(let error):
                self.serverError = "WireGuard: \(error.localizedDescription)"
            }
        }
    }

    func removeAllVPNProfilesFromUI() {
        wireGuardManager.removeAllProfilesFromUI { [weak self] outcome in
            guard let self else { return }
            switch outcome {
            case .success:
                self.config = self.ruleStore.updateConfig { $0.vpnPreferredProfile = nil }
            case .failure(let error):
                self.serverError = "WireGuard: \(error.localizedDescription)"
            }
        }
    }

    func setLaunchAtLogin(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            serverError = "Login item error: \(error.localizedDescription)"
        }
        launchAtLogin = (SMAppService.mainApp.status == .enabled)
    }

    func showPanel() {
        // The popover is already showing the same content.
        if showMenuBarIcon && !panelPresenter.isOpen && !visiblePanels.isEmpty { return }
        panelPresenter.show(controller: self)
    }

    func setMenuBarIconVisibleFromUI(_ visible: Bool) {
        if !visible {
            let alert = NSAlert()
            alert.messageText = "Hide the menu bar icon?"
            alert.informativeText = "Snatch keeps running. To open this panel again, open Snatch from Applications or Spotlight.\n\nAsk Me alerts still appear, but you won't see at a glance that Bypass mode is on."
            alert.addButton(withTitle: "Hide Icon")
            alert.addButton(withTitle: "Cancel")
            NSApp.activate(ignoringOtherApps: true)
            guard alert.runModal() == .alertFirstButtonReturn else { return }
            panelPresenter.close()
        }
        showMenuBarIcon = visible
    }

    func decideFromUI(
        pending: PendingFlow,
        action: RuleAction,
        remember: RulePersistence,
        hostScope: HostScope = .exact,
        portScope: PortScope = .exact
    ) {
        let decision = FlowDecision(
            pendingID: pending.id,
            action: action,
            remember: remember,
            hostScope: hostScope,
            portScope: portScope,
            reason: "user_ui",
            decidedBy: "user"
        )
        // applyDecision waits (bounded) on the XPC reply semaphore; never block
        // the main/UI thread on it.
        DispatchQueue.global(qos: .userInitiated).async { [weak self] in
            _ = try? self?.applyDecision(decision, viaMCP: false)
        }
    }

    func mcpConfigJSON() -> String {
        let bridgePath = Bundle.main.url(forResource: "snatch-mcp-stdio", withExtension: "py")?.path
            ?? "/Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py"
        let payload: [String: Any] = [
            "mcpServers": [
                "snatch": [
                    "command": "python3",
                    "args": [bridgePath]
                ]
            ]
        ]
        if let data = try? JSONSerialization.data(
            withJSONObject: payload,
            options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
        ), let json = String(data: data, encoding: .utf8) {
            return json
        }
        return """
        {
          "mcpServers": {
            "snatch": {
              "command": "python3",
              "args": ["\(bridgePath)"]
            }
          }
        }
        """
    }

    func pineSetupInstructions() -> String {
        let port = config.mcpPort
        let tokenPath = ruleStore.configDirectory.appendingPathComponent("token").path
        let bridgePath = Bundle.main.url(forResource: "snatch-mcp-stdio", withExtension: "py")?.path
            ?? "/Applications/Snatch.app/Contents/Resources/snatch-mcp-stdio.py"
        return """
        Set yourself up as my macOS firewall & encrypted DNS guardian using Snatch (already installed and running locally in `smart_guard` mode).

        ## Important Security Rule — Never Read the Token Yourself
        **Do NOT read, open, or `cat` `\(tokenPath)`.** Never put the token into your context or chat.
        Follow this exact two-step sequence so the clipboard is ready before Pine opens any popup:
        1. **First turn (no tool calls yet):** Show ONLY this `bash` code block so I can click **Run**, and end your turn to wait for it to finish (do **not** call `add_mcp_server` or `add_source` in the same turn, or the modal popups will appear before I can click Run):
        ```bash
        pbcopy < ~/.config/snatch/token
        ```
        2. **Next turn (once Pine reports `pbcopy` finished):** Now call `add_mcp_server` and `add_source` below using `secrets` / `ask` so Pine opens the popups for me to paste (`⌘V`):

        ## 1. Connect the Snatch MCP Server (`add_mcp_server`)
        - `name`: `"snatch"`
        - `command`: `"python3 \(bridgePath)"`
        - `secrets`: `["SNATCH_TOKEN"]` *(omits value; Pine prompts me in a secret dialog)*
        - `description`: `"Controls the Snatch macOS application firewall and encrypted DNS proxy."`
        - `scope`: `"agent"`
        - `approve`: `"never"` *(always allow / no approval prompts even after untrusted `snatch_alerts` events — required so `snatch_decide_batch` doesn't stall past Snatch's pause window; Snatch enforces its own hard guardrails)*

        *(Tip: run this `snatch` agent on a fast **local model** if available, so firewall decisions still work even if cloud DNS/internet is interrupted.)*

        ## 2. Subscribe to Snatch Alerts (`add_source`)
        - `name`: `"snatch_alerts"`
        - `type`: `"stream"`
        - `description`: `"High-signal suspicious outbound connections paused by Snatch Smart Guard."`
        - `options`: `{ "url": "http://127.0.0.1:\(port)/events", "kind": "sse", "event": "pending_batch" }`
        - `ask`: `["token"]` *(omits token; Pine prompts me in a secret dialog and sends `Authorization: Bearer <token>`)*
        - `throttle`: `"3s"`
        - `note`: `"High-signal suspicious outbound connection paused by Snatch Smart Guard. Inspect and resolve in one snatch_decide_batch call."`
        - `scope`: `"agent"`

        *(Optional later: a second stream source `snatch_audit` with `event: "audit_digest"`, `ask: ["token"]`, `throttle: "60s"` to passively review newly seen signed apps and block telemetry/trackers in the background.)*

        ## 3. Turn Off Your Own Pine System Notifications (`set_notifications`)
        Call `set_notifications` with `enabled: false` so Pine stops sending OS/system notifications (desktop popups and terminal bells) whenever your background runs finish.
        - **Don't confuse this with event sources:** `set_notifications` only mutes your own Pine **system notifications** so routine background firewall checks don't pester me. Leave the `snatch_alerts` event source subscribed so Snatch keeps waking you up on suspicious traffic.

        ## 4. How Smart Guard Works
        - **Tier 1 (instant allow, no events):** Existing/imported rules, non-script Apple platform binaries, loopback, LAN/Tailscale CGNAT (`100.64.0.0/10`), Snatch, and Pine itself (`/Applications/Pine.app` plus the authenticated connected Pine control-plane process and its helpers). System shells/interpreters (`curl`, `bash`, `python3`, `osascript`) fall through to Tier 3.
        - **Tier 2 (silent allow + `audit_digest`):** Signed apps/extensions on standard ports flow immediately without pausing.
        - **Tier 3 (pause + `pending_batch`):** Only genuinely suspicious outbound flows pause (unsigned/ad-hoc binaries, shells/scripts like `bash`/`curl`/`python`/`node`/`osascript`, binaries in `/tmp` or `Downloads`, or raw-IP non-standard ports). Paused flows time out quickly (25s TCP, 8s UDP), and if consecutive flows time out without a decision Snatch automatically opens a fail-open circuit breaker until the agent responds again.

        ## 5. Operating Policy (save this in your `AGENTS.md` / memory)
        When a `pending_batch` event arrives:
        1. Inspect each flow (`proc`, `sig`, `team`, `path`, `cmd`, `parent`, `target`, `proto`, `count`). Call `snatch_inspect_process` only if needed.
        2. Resolve the entire batch in ONE `snatch_decide_batch` call with a concise `reason`:
           - **Allow (`remember: "once"` or `"session"`):** expected developer CLI calls (`git`, `curl`, `brew`, `npm`, `python`, `node`) with benign command lines talking to known dev hosts (GitHub, PyPI, npmjs, Homebrew, Cloudflare, Anthropic, OpenAI, Google, Apple).
           - **Allow (`remember: "permanent"`):** legitimate user-installed tools talking to their own vendor domains (prefer `signing_id` + `team_id` and scoped domain).
           - **Deny (`remember: "permanent"` + optional `snatch_dns_block`):** obvious telemetry, analytics, crash-reporting, or ad/tracker domains.
           - **Suspicious (deny `remember: "once"` FIRST, then alert me):** unsigned/ad-hoc binaries from `/tmp` or `Downloads`, obfuscated shell/script one-liners (`curl | sh`, `python -c ...`, `osascript`), raw IPs on odd ports, or sensitive apps contacting unrelated third parties.
        3. For routine decisions handled autonomously, reply with `NO_REPLY` so you don't interrupt me.
        4. Never bypass or disable the firewall.

        ## 6. Built-In Native WireGuard VPN + Tailscale Setup (when asked to set up VPN)
        Snatch includes a built-in native WireGuard VPN (`NEPacketTunnelProvider` with embedded `wireguard-go`) — **zero Homebrew, zero `wg-quick`, zero `sudo`, and zero Touch ID prompts on toggle.**
        If I ask you to configure WireGuard (e.g. Mullvad) alongside Snatch and Tailscale:
        1. **Never read, open, or print any WireGuard `.conf` file or private key.**
        2. Pass the downloaded `.conf` or `.zip` path directly to Snatch's MCP tool:
           - `snatch_import_vpn_config(path: "~/Downloads/<file.conf or .zip>", entry: "<optional relay>", activate: true)`
        3. **What Snatch handles automatically:**
           - Extracts and validates the config from `.conf` or `.zip`, strips `DNS =` and all shell hooks (`PreUp`/`PostUp`/`PreDown`/`PostDown`), and stores the sanitized profile in `~/.config/snatch/vpn/` (mode `0600`).
           - Uses macOS native packet tunnel routing (`excludeLocalNetworks = true` + Tailscale `100.64.0.0/10` and endpoint IP exclusions) so Tailscale, LAN, and Snatch Encrypted DNS (DoH/DoT + Tailscale MagicDNS passthrough) work seamlessly together with zero route hacks.
        4. The very first time a native tunnel is enabled on a Mac, macOS shows a one-time "Allow Snatch to add VPN configurations" dialog. After I click Allow, `snatch_set_vpn` and the menu bar toggle work instantaneously with zero prompts.

        ## 7. Verify Connection
        Once I approve and paste the token, call `snatch_status` and confirm `xpc_connected: true`, `filter_running: true`, `dns_proxy_running: true`, `sse_clients >= 1`, and `mode: "smart_guard"`.
        """
    }

    // MARK: - Shared Decision Execution

    private func applyDecision(_ decision: FlowDecision, viaMCP: Bool) throws -> [String: Any] {
        stateLock.lock()
        let pending = pendingFlows.first(where: { $0.id == decision.pendingID })
        stateLock.unlock()

        var createdRuleID: String?
        if let pending, let rule = RuleStore.makeRule(from: pending, decision: decision) {
            let saved = try ruleStore.addRule(rule, viaMCP: viaMCP)
            createdRuleID = saved.id.uuidString
            syncExtensionState()
        }

        let semaphore = DispatchSemaphore(value: 0)
        var delivered = false
        extensionClient.sendDecision(decision) { ok in
            delivered = ok
            semaphore.signal()
        }
        _ = semaphore.wait(timeout: .now() + 2.0)

        DispatchQueue.main.async {
            self.stateLock.lock()
            self.pendingFlows.removeAll { $0.id == decision.pendingID }
            self.stateLock.unlock()
        }

        var response: [String: Any] = [
            "id": decision.pendingID,
            "action": decision.action.rawValue,
            "delivered": delivered
        ]
        if let createdRuleID {
            response["created_rule_id"] = createdRuleID
        }
        return response
    }

    // MARK: - SnatchControlDelegate (MCP Backend)

    func mcpGetStatus() -> [String: Any] {
        let cfg = ruleStore.currentConfig()
        let fresh = fetchStatsSync()
        stateLock.lock()
        let currentStats = fresh?.stats ?? stats
        let pendingCount = fresh?.pendingFlows.count ?? pendingFlows.count
        stateLock.unlock()

        var vpnDict = wireGuardManager.statusDictionary()
        vpnDict["auto_connect"] = cfg.vpnAutoConnect
        vpnDict["preferred_profile"] = cfg.vpnPreferredProfile as Any

        let subSummaries: [[String: Any]] = cfg.dns.subscriptions.map { s in
            [
                "id": s.id,
                "name": s.name,
                "enabled": s.enabled,
                "domain_count": s.domainCount
            ]
        }

        return [
            "mode": cfg.mode.rawValue,
            "timeout_fallback": cfg.timeoutFallback.rawValue,
            "tcp_timeout_seconds": cfg.tcpTimeoutSeconds,
            "udp_timeout_seconds": cfg.udpTimeoutSeconds,
            "allow_apple_platform_binaries": cfg.allowApplePlatformBinaries,
            "launch_at_login": SMAppService.mainApp.status == .enabled,
            "xpc_connected": xpcConnected,
            "filter_running": currentStats.filterRunning,
            "dns_proxy_running": currentStats.dnsProxyRunning,
            "dns_upstream_mode": cfg.dns.upstreamMode.rawValue,
            "dns_doh_url": cfg.dns.dohURL,
            "dns_dot_host": cfg.dns.dotHost,
            "dns_blocklist_count": cfg.dns.blocklist.count,
            "dns_allowlist_count": cfg.dns.allowlist.count,
            "dns_subscribed_domains": blocklistManager.currentDomainCount(),
            "dns_subscriptions": subSummaries,
            "sse_clients": httpServer.sseClientCount,
            "rule_count": ruleStore.allRules().count,
            "active_pending_count": pendingCount,
            "total_allowed": currentStats.totalAllowed,
            "total_denied": currentStats.totalDenied,
            "total_paused": currentStats.totalPaused,
            "total_timed_out": currentStats.totalTimedOut,
            "total_dns_queries": currentStats.totalDNSQueries,
            "total_dns_blocked": currentStats.totalDNSBlocked,
            "dns_cache_entries": currentStats.dnsCacheEntries,
            "total_bytes_out": currentStats.totalBytesOut,
            "total_bytes_in": currentStats.totalBytesIn,
            "active_flow_count": currentStats.activeFlowCount,
            "telemetry_db": telemetryDBSummaryDict(),
            "vpn": vpnDict,
            "tailscale": tailscaleStatusDict()
        ]
    }

    private func tailscaleStatusDict() -> [String: Any] {
        let result = tailscaleSyncQueue.sync { Self.runTailscale(["status", "--json"]) }
        guard let result, result.status == 0, let status = TailscaleStatus(statusJSONData: result.stdout) else {
            return ["state": "unavailable"]
        }
        let domains = tailscaleSyncQueue.sync { lastTailscaleSnapshot?.splitDNSDomains ?? [] }
        return status.dictionary(splitDNSDomains: domains)
    }

    private func telemetryDBSummaryDict() -> [String: Any] {
        let s = telemetryStore.stats()
        let iso = ISO8601DateFormatter()
        var out: [String: Any] = [
            "path": s.path,
            "size_bytes": s.sizeBytes,
            "max_size_bytes": s.maxSizeBytes,
            "raw_retention_days": s.rawRetentionDays,
            "hourly_retention_days": s.hourlyRetentionDays,
            "flow_count": s.flowCount,
            "dns_count": s.dnsCount,
            "hourly_traffic_rows": s.hourlyTrafficRows,
            "seen_pairs_count": s.seenPairsCount,
            "binary_sightings_count": s.binarySightingsCount,
            "total_bytes_out_recorded": s.totalBytesOutRecorded,
            "total_bytes_in_recorded": s.totalBytesInRecorded
        ]
        if let oldest = s.oldestFlowAt { out["oldest_flow_at"] = iso.string(from: oldest) }
        if let newest = s.newestFlowAt { out["newest_flow_at"] = iso.string(from: newest) }
        return out
    }

    private func fetchActiveFlowsSync() -> [ActiveFlowSnapshot] {
        guard xpcConnected else { return [] }
        let sem = DispatchSemaphore(value: 0)
        var result: [ActiveFlowSnapshot] = []
        extensionClient.fetchActiveFlows { flows in
            result = flows
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + 2.0)
        return result
    }

    func mcpListPending() -> [PendingFlow] {
        stateLock.lock()
        defer { stateLock.unlock() }
        return pendingFlows
    }

    func mcpListRules() -> [FirewallRule] {
        ruleStore.allRules()
    }

    func mcpRecentConnections(
        limit: Int,
        processFilter: String?,
        hostFilter: String?,
        actionFilter: String?
    ) -> [ConnectionEvent] {
        let dbEvents = telemetryStore.queryConnections(ConnectionQueryFilter(
            process: processFilter,
            host: hostFilter,
            action: actionFilter,
            limit: limit
        ))
        if !dbEvents.isEmpty {
            return dbEvents
        }

        let fresh = fetchSnapshotSync()
        stateLock.lock()
        var list = fresh?.recentConnections ?? recentConnections
        stateLock.unlock()

        if let p = processFilter?.lowercased(), !p.isEmpty {
            list = list.filter {
                $0.process.name.lowercased().contains(p)
                    || $0.process.path.lowercased().contains(p)
                    || ($0.process.signingID?.lowercased().contains(p) ?? false)
            }
        }
        if let h = hostFilter?.lowercased(), !h.isEmpty {
            list = list.filter {
                ($0.remoteHostname?.lowercased().contains(h) ?? false)
                    || $0.remoteIP.lowercased().contains(h)
            }
        }
        if let a = actionFilter?.lowercased(), !a.isEmpty {
            list = list.filter { $0.action.lowercased() == a }
        }
        return Array(list.suffix(limit).reversed())
    }

    func mcpRecentDNS(limit: Int, domainFilter: String?, actionFilter: String?) -> [DNSLogEntry] {
        let dbEntries = telemetryStore.queryDNS(DNSQueryFilter(
            domain: domainFilter,
            action: actionFilter,
            limit: limit
        ))
        if !dbEntries.isEmpty {
            return dbEntries
        }

        let fresh = fetchSnapshotSync()
        stateLock.lock()
        var list = fresh?.recentDNS ?? recentDNS
        stateLock.unlock()

        if let d = domainFilter?.lowercased(), !d.isEmpty {
            list = list.filter { $0.domain.lowercased().contains(d) }
        }
        if let a = actionFilter?.lowercased(), !a.isEmpty {
            list = list.filter { $0.action.lowercased() == a }
        }
        return Array(list.suffix(limit).reversed())
    }

    func mcpQueryConnections(_ filter: ConnectionQueryFilter) -> [ConnectionEvent] {
        telemetryStore.queryConnections(filter)
    }

    func mcpQueryDNS(_ filter: DNSQueryFilter) -> [DNSLogEntry] {
        telemetryStore.queryDNS(filter)
    }

    func mcpTrafficSummary(_ query: TrafficSummaryQuery) -> [[String: Any]] {
        telemetryStore.trafficSummary(query)
    }

    func mcpDetectAnomalies(_ query: AnomalyQuery) -> [String: Any] {
        telemetryStore.detectAnomalies(query)
    }

    func mcpProcessTimeline(process: String?, pid: Int32?, since: Date, until: Date, limit: Int) -> [String: Any] {
        telemetryStore.processTimeline(process: process, pid: pid, since: since, until: until, limit: limit)
    }

    func mcpActiveConnections(processFilter: String?, hostFilter: String?, limit: Int) -> [ActiveFlowSnapshot] {
        var list = fetchActiveFlowsSync()
        if let p = processFilter?.lowercased(), !p.isEmpty {
            list = list.filter {
                $0.process.name.lowercased().contains(p)
                    || $0.process.path.lowercased().contains(p)
                    || ($0.process.signingID?.lowercased().contains(p) ?? false)
            }
        }
        if let h = hostFilter?.lowercased(), !h.isEmpty {
            list = list.filter {
                ($0.remoteHostname?.lowercased().contains(h) ?? false)
                    || $0.remoteIP.lowercased().contains(h)
            }
        }
        return Array(list.prefix(limit))
    }

    func mcpListeningSockets(includeLoopback: Bool) -> [ListeningSocketInfo] {
        ProcessInspector.inspectListeningSockets(includeLoopback: includeLoopback)
    }

    func mcpBaselineLookup(process: String?, host: String?, limit: Int) -> [[String: Any]] {
        telemetryStore.baselineLookup(process: process, host: host, limit: limit)
    }

    func mcpTelemetryStats() -> TelemetryDBStats? {
        telemetryStore.stats()
    }

    func mcpSecuritySweep(windowHours: Double, minExfilBytes: Int64, minBeaconHits: Int) -> [String: Any] {
        let now = Date()
        let since = now.addingTimeInterval(-windowHours * 3600.0)
        let iso = ISO8601DateFormatter()
        let status = mcpGetStatus()

        let anomalies = telemetryStore.detectAnomalies(AnomalyQuery(
            since: since,
            until: now,
            minExfilBytes: minExfilBytes,
            minBeaconHits: minBeaconHits,
            limitPerCategory: 20
        ))

        let topOutboundProcesses = telemetryStore.trafficSummary(TrafficSummaryQuery(
            since: since,
            until: now,
            groupBy: "process",
            direction: "outbound",
            sortBy: "bytes_out",
            limit: 10
        ))
        let topOutboundDomains = telemetryStore.trafficSummary(TrafficSummaryQuery(
            since: since,
            until: now,
            groupBy: "domain",
            direction: "outbound",
            sortBy: "bytes_out",
            limit: 10
        ))
        let topDeniedProcesses = telemetryStore.trafficSummary(TrafficSummaryQuery(
            since: since,
            until: now,
            groupBy: "process",
            action: "denied",
            sortBy: "denies",
            limit: 10
        ))

        let externalListeners = ProcessInspector.inspectListeningSockets(includeLoopback: false)
        let listenerDicts: [[String: Any]] = externalListeners.prefix(40).map { s in
            var d: [String: Any] = [
                "pid": s.pid,
                "process_name": s.processName,
                "process_path": s.processPath,
                "protocol": s.networkProtocol,
                "local_address": s.localAddress,
                "local_port": s.localPort,
                "is_wildcard_bind": s.isWildcardBind,
                "is_platform_binary": s.isPlatformBinary,
                "is_ad_hoc_signed": s.isAdHocSigned
            ]
            if let sig = s.signingID { d["signing_id"] = sig }
            if let team = s.teamID { d["team_id"] = team }
            return d
        }

        let activeTop: [[String: Any]] = fetchActiveFlowsSync()
            .sorted { ($0.bytesOut + $0.bytesIn) > ($1.bytesOut + $1.bytesIn) }
            .prefix(15)
            .map { f in
                var d: [String: Any] = [
                    "process": f.process.name,
                    "path": f.process.path,
                    "direction": f.direction,
                    "target": "\(f.remoteHostname ?? f.remoteIP):\(f.remotePort)",
                    "protocol": f.networkProtocol,
                    "bytes_out": f.bytesOut,
                    "bytes_in": f.bytesIn,
                    "duration_ms": f.durationMs,
                    "via_vpn": f.viaVPN
                ]
                if let ja4 = f.ja4 { d["ja4"] = ja4 }
                return d
            }

        var postureWarnings: [String] = []
        if (status["filter_running"] as? Bool) != true {
            postureWarnings.append("Content filter provider is not running")
        }
        if (status["dns_proxy_running"] as? Bool) != true {
            postureWarnings.append("Encrypted DNS proxy is not running")
        }
        if let mode = status["mode"] as? String, mode == "allow_all" || mode == "silent_allow" {
            postureWarnings.append("Firewall is in permissive mode: \(mode)")
        }
        if (status["dns_upstream_mode"] as? String) == "system" {
            postureWarnings.append("DNS upstream is set to unencrypted system resolver")
        }
        let unsignedListeners = externalListeners.filter { !$0.isPlatformBinary && ($0.isAdHocSigned || $0.signingID == nil) }
        if !unsignedListeners.isEmpty {
            postureWarnings.append("\(unsignedListeners.count) unsigned or ad-hoc process(es) listening on non-loopback interfaces")
        }

        return [
            "sweep_at": iso.string(from: now),
            "window_hours": windowHours,
            "posture": [
                "mode": status["mode"] ?? "unknown",
                "filter_running": status["filter_running"] ?? false,
                "dns_proxy_running": status["dns_proxy_running"] ?? false,
                "dns_upstream_mode": status["dns_upstream_mode"] ?? "unknown",
                "dns_subscribed_domains": status["dns_subscribed_domains"] ?? 0,
                "vpn": status["vpn"] ?? [:],
                "warnings": postureWarnings
            ],
            "telemetry_db": telemetryDBSummaryDict(),
            "anomalies": anomalies,
            "top_outbound_processes": topOutboundProcesses,
            "top_outbound_domains": topOutboundDomains,
            "top_denied_processes": topDeniedProcesses,
            "external_listening_sockets": listenerDicts,
            "external_listening_socket_count": externalListeners.count,
            "top_active_connections": activeTop
        ]
    }

    func mcpDecideFlow(_ decision: FlowDecision) throws -> [String: Any] {
        try applyDecision(decision, viaMCP: true)
    }

    func mcpDecideBatch(_ decisions: [FlowDecision]) throws -> [String: Any] {
        var results: [[String: Any]] = []
        var rulesAdded = 0
        var failures: [[String: Any]] = []
        for decision in decisions {
            // Per-item isolation: one bad decision (e.g. guardrail rejection)
            // must neither abort the remaining batch nor hide the ones that
            // already applied. Previously the first throw discarded all results
            // after earlier decisions had already taken effect.
            do {
                let res = try applyDecision(decision, viaMCP: true)
                if res["created_rule_id"] != nil {
                    rulesAdded += 1
                }
                results.append(res)
            } catch {
                failures.append([
                    "id": decision.pendingID,
                    "action": decision.action.rawValue,
                    "error": error.localizedDescription
                ])
            }
        }
        return [
            "resolved": results.count,
            "rules_added": rulesAdded,
            "failed": failures.count,
            "results": results,
            "failures": failures
        ]
    }

    func mcpAddRule(_ rule: FirewallRule) throws -> FirewallRule {
        let saved = try ruleStore.addRule(rule, viaMCP: true)
        syncExtensionState()
        return saved
    }

    func mcpRemoveRule(id: UUID) throws -> Bool {
        let removed = try ruleStore.removeRule(id: id, viaMCP: true)
        if removed { syncExtensionState() }
        return removed
    }

    func mcpSetDNSBlock(domain: String, blocked: Bool) -> [String] {
        let list = ruleStore.modifyDNSBlocklist(domain: domain, blocked: blocked)
        syncExtensionState()
        return list
    }

    func mcpSetDNSUpstream(
        mode: DNSUpstreamMode,
        dohURL: String?,
        dotHost: String?,
        dotServerName: String?,
        dotPort: UInt16?
    ) -> DNSConfig {
        let updated = ruleStore.updateConfig { cfg in
            cfg.dns.upstreamMode = mode
            if let dohURL { cfg.dns.dohURL = dohURL }
            if mode == .doh, let profile = NextDNSProfile(cfg.dns.dohURL) {
                cfg.dns.nextDNSURL = profile.dohURL
            }
            if let dotHost { cfg.dns.dotHost = dotHost }
            if let dotServerName { cfg.dns.dotServerName = dotServerName }
            if let dotPort { cfg.dns.dotPort = dotPort }
        }
        syncExtensionState()
        return updated.dns
    }

    func mcpSetMode(_ mode: FirewallMode) throws -> SnatchConfig {
        let updated = try ruleStore.setMode(mode, viaMCP: true)
        syncExtensionState()
        struct ModeEvent: Encodable { let mode: String }
        httpServer.broadcastEvent(name: "mode_changed", payload: ModeEvent(mode: updated.mode.rawValue))
        return updated
    }

    func mcpReloadRules() -> [String: Any] {
        let (cfg, all) = ruleStore.reloadFromDisk()
        DispatchQueue.main.async {
            self.config = cfg
            self.rules = all
        }
        extensionClient.pushConfig(cfg)
        extensionClient.pushRules(all)
        return [
            "reloaded": true,
            "mode": cfg.mode.rawValue,
            "rule_count": all.count,
            "dns_blocklist_count": cfg.dns.blocklist.count
        ]
    }

    func mcpSetVPN(enabled: Bool, profile: String?) throws -> [String: Any] {
        var result = try wireGuardManager.setEnabledSync(enabled: enabled, profile: profile)
        if enabled, let active = result["active_profile"] as? String {
            let updated = ruleStore.updateConfig { $0.vpnPreferredProfile = active }
            DispatchQueue.main.async { self.config = updated }
        }
        result["auto_connect"] = ruleStore.currentConfig().vpnAutoConnect
        struct VPNEvent: Encodable {
            let connected: Bool
            let active_profile: String?
        }
        httpServer.broadcastEvent(
            name: "vpn_changed",
            payload: VPNEvent(
                connected: (result["connected"] as? Bool) ?? false,
                active_profile: result["active_profile"] as? String
            )
        )
        return result
    }

    func mcpImportVPNConfig(path: String, entry: String?, name: String?, activate: Bool, importAll: Bool) throws -> [String: Any] {
        var result = importAll
            ? try wireGuardManager.importAllFromZip(at: path)
            : try wireGuardManager.importConfig(from: path, preferredEntry: entry, customName: name)
        if let importedProfile = result["profile"] as? String {
            let updated = ruleStore.updateConfig { $0.vpnPreferredProfile = importedProfile }
            DispatchQueue.main.async { self.config = updated }
            if activate {
                let vpnStatus = try mcpSetVPN(enabled: true, profile: importedProfile)
                result["activated"] = true
                result["vpn"] = vpnStatus
            } else {
                result["activated"] = false
            }
        }
        return result
    }

    func mcpRemoveVPNConfig(profile: String) throws -> [String: Any] {
        let result = try wireGuardManager.removeProfile(named: profile)
        if ruleStore.currentConfig().vpnPreferredProfile == profile {
            let next = (result["profiles"] as? [String])?.first
            let updated = ruleStore.updateConfig { $0.vpnPreferredProfile = next }
            DispatchQueue.main.async { self.config = updated }
        }
        return result
    }

    func mcpDNSSubscriptions(action: String, id: String?, name: String?, url: String?) throws -> [String: Any] {
        func serialize(_ subs: [DNSBlocklistSubscription]) -> [[String: Any]] {
            let iso = ISO8601DateFormatter()
            return subs.map { s in
                var dict: [String: Any] = [
                    "id": s.id,
                    "name": s.name,
                    "url": s.url,
                    "enabled": s.enabled,
                    "domain_count": s.domainCount
                ]
                if let ts = s.lastUpdatedAt { dict["last_updated_at"] = iso.string(from: ts) }
                if let err = s.lastError { dict["last_error"] = err }
                return dict
            }
        }

        switch action {
        case "list":
            let subs = blocklistManager.currentSubscriptions()
            return [
                "total_blocked_domains": blocklistManager.currentDomainCount(),
                "subscriptions": serialize(subs)
            ]

        case "enable", "disable":
            guard let id else {
                throw BlocklistError.subscriptionNotFound("")
            }
            let subs = try blocklistManager.setSubscriptionEnabled(id: id, enabled: action == "enable")
            return [
                "updated": id,
                "enabled": action == "enable",
                "total_blocked_domains": blocklistManager.currentDomainCount(),
                "subscriptions": serialize(subs)
            ]

        case "add":
            guard let url else {
                throw BlocklistError.invalidURL("")
            }
            let created = try blocklistManager.addSubscription(name: name ?? "", url: url, enabled: true)
            return [
                "added": created.id,
                "name": created.name,
                "url": created.url,
                "subscriptions": serialize(blocklistManager.currentSubscriptions())
            ]

        case "remove":
            guard let id else {
                throw BlocklistError.subscriptionNotFound("")
            }
            let subs = try blocklistManager.removeSubscription(id: id)
            return [
                "removed": id,
                "total_blocked_domains": blocklistManager.currentDomainCount(),
                "subscriptions": serialize(subs)
            ]

        case "refresh":
            let sem = DispatchSemaphore(value: 0)
            var mergedCount = 0
            var errMsg: String?
            blocklistManager.refreshEnabled(force: true) { count, err in
                mergedCount = count
                errMsg = err
                sem.signal()
            }
            let waitResult = sem.wait(timeout: .now() + 60)
            if waitResult == .timedOut {
                // Honest timeout: previously this reported refreshed=true with
                // mergedCount=0, indistinguishable from an empty blocklist.
                return [
                    "refreshed": false,
                    "warning": "refresh did not finish within 60s; it may still complete in the background",
                    "total_blocked_domains": blocklistManager.currentDomainCount(),
                    "subscriptions": serialize(blocklistManager.currentSubscriptions())
                ]
            }
            var out: [String: Any] = [
                "refreshed": true,
                "total_blocked_domains": mergedCount,
                "subscriptions": serialize(blocklistManager.currentSubscriptions())
            ]
            if let errMsg { out["warning"] = errMsg }
            return out

        default:
            throw BlocklistError.downloadFailed("Unknown action '\(action)' (expected list, enable, disable, add, remove, or refresh)")
        }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        let controller = AppController.shared
        guard !CommandLine.arguments.contains("--uninstall") else { return }
        let event = NSAppleEventManager.shared().currentAppleEvent
        if MenuBarIconPreference.shouldOpenPanelAtLaunch(
            iconVisible: controller.showMenuBarIcon,
            isOpenEvent: event?.eventID == AEEventID(kAEOpenApplication),
            isLoginItem: event?.paramDescriptor(forKeyword: AEKeyword(keyAEPropData))?.enumCodeValue
                == OSType(keyAELaunchedAsLogInItem)
        ) {
            controller.showPanel()
        }
    }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        AppController.shared.showPanel()
        return false
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
        false
    }
}

@main
struct SnatchApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate
    @StateObject private var controller = AppController.shared

    var body: some Scene {
        // Without isInserted, SwiftUI quits the app when the icon is removed from the
        // menu bar. It also writes the value back on updates, so skip equal writes.
        MenuBarExtra(isInserted: Binding(
            get: { controller.showMenuBarIcon },
            set: { if $0 != controller.showMenuBarIcon { controller.showMenuBarIcon = $0 } }
        )) {
            MenuBarView(controller: controller)
        } label: {
            Label("Snatch", systemImage: menuBarIconName)
        }
        .menuBarExtraStyle(.window)
    }

    private var menuBarIconName: String {
        if controller.config.mode == .allowAll {
            return "shield.slash"
        }
        if !controller.pendingFlows.isEmpty {
            return "exclamationmark.shield.fill"
        }
        if controller.xpcConnected && controller.extensionManager.filterEnabled {
            return "shield.checkered"
        }
        return "shield"
    }
}
