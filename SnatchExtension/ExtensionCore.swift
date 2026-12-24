import Foundation
import NetworkExtension
import os.log

enum PausedFlowStage {
    case newFlow
    case outboundData
}

final class PausedFlowItem {
    weak var provider: FilterDataProvider?
    let flow: NEFilterFlow
    let stage: PausedFlowStage

    init(provider: FilterDataProvider, flow: NEFilterFlow, stage: PausedFlowStage) {
        self.provider = provider
        self.flow = flow
        self.stage = stage
    }
}

private final class PendingGroup {
    var pending: PendingFlow
    let groupKey: String
    let processKey: String
    var flows: [PausedFlowItem]
    var timer: DispatchSourceTimer?

    init(pending: PendingFlow, groupKey: String, processKey: String, firstFlow: PausedFlowItem) {
        self.pending = pending
        self.groupKey = groupKey
        self.processKey = processKey
        self.flows = [firstFlow]
    }
}

private struct DNSCacheEntry {
    let domain: String
    let expiresAt: Date
}

private struct ActiveFlowState {
    let flowID: UUID
    let startedAt: Date
    var lastUpdatedAt: Date
    var lastFlushedAt: Date
    var lastFlushedBytesOut: Int64
    var lastFlushedBytesIn: Int64
    var bytesOut: Int64
    var bytesIn: Int64
    let process: ProcessIdentity
    let direction: String
    let localPort: UInt16?
    let remoteIP: String
    let remoteHostname: String?
    let remotePort: UInt16
    let networkProtocol: String
    let ja4: String?
    let protocolHint: String?
    let viaVPN: Bool
}

final class ExtensionCore: NSObject, NSXPCListenerDelegate, SnatchExtensionXPCProtocol {
    static let shared = ExtensionCore()

    private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "core")
    private let stateQueue = DispatchQueue(label: "dev.drcmda.snatch.extension.state", qos: .userInteractive)

    private var config = SnatchConfig()
    private var rules: [FirewallRule] = []
    private var compiledRules = CompiledRuleTable()
    private var subscribedBlocklist = DomainBlocklistIndex()
    private var tailscaleDNS = TailscaleMagicDNSSnapshot()
    private var nativeVPNRunning = false
    private var stats = ExtensionStats()
    private var agentConnected = false
    private var controlPlane = ControlPlaneIdentity()
    private var agentBreaker = AgentHealthCircuitBreaker()

    private var dnsCache: [String: DNSCacheEntry] = [:]
    private var recentConnections = RingBuffer<ConnectionEvent>(capacity: SharedConstants.maxConnectionLogEntries)
    private var recentDNS = RingBuffer<DNSLogEntry>(capacity: SharedConstants.maxDNSLogEntries)
    private var activeFlows: [UUID: ActiveFlowState] = [:]

    /// Batched telemetry queue streamed to the host app's SQLite store over XPC.
    private var pendingBatchConnections: [ConnectionEvent] = []
    private var pendingBatchFlowUpdates: [FlowReportUpdate] = []
    private var pendingBatchDNS: [DNSLogEntry] = []
    private var droppedConnectionsCount = 0
    private var droppedDNSCount = 0
    private var telemetryFlushTimer: DispatchSourceTimer?
    private static let maxPendingBatchItems = 8192

    /// Deduplicates Tier-2 audit notifications in the extension so routine allowed flows
    /// never serialize JSON or cross XPC unless an SSE agent is connected and sees a new pair.
    private var seenAuditPairs = Set<String>()
    /// Reused strictly on `stateQueue` to avoid per-event encoder/formatter allocations.
    private let stateEncoder = JSONCodec.makeEncoder()

    /// Pending groups keyed by PendingFlow.id
    private var pendingByID: [String: PendingGroup] = [:]
    /// Map dedup groupKey -> PendingFlow.id
    private var pendingIDByGroupKey: [String: String] = [:]

    private var listener: NSXPCListener?
    private var hostConnection: NSXPCConnection?

    private override init() {
        super.init()
    }

    // MARK: - XPC Listener

    func startIPCListener() {
        stateQueue.async { [weak self] in
            self?.startIPCListenerLocked()
        }
    }

    private func startIPCListenerLocked() {
        guard listener == nil else { return }
        let xpcListener = NSXPCListener(machServiceName: SharedConstants.machServiceName)
        xpcListener.delegate = self
        xpcListener.resume()
        listener = xpcListener
        logger.info("XPC Mach service listening on \(SharedConstants.machServiceName, privacy: .public)")
    }

    func stopIPCListenerIfIdleLocked() {
        if !stats.filterRunning && !stats.dnsProxyRunning {
            hostConnection?.invalidate()
            hostConnection = nil
            listener?.invalidate()
            listener = nil
            logger.info("Both providers stopped; released XPC Mach listener")
        }
    }

    func listener(_ listener: NSXPCListener, shouldAcceptNewConnection newConnection: NSXPCConnection) -> Bool {
        // Kernel-enforced code signature verification: only our signed Snatch.app can connect.
        newConnection.setCodeSigningRequirement(SharedConstants.hostAppCodeSigningRequirement)

        newConnection.exportedInterface = NSXPCInterface(with: SnatchExtensionXPCProtocol.self)
        newConnection.exportedObject = self
        newConnection.remoteObjectInterface = NSXPCInterface(with: SnatchHostXPCProtocol.self)

        newConnection.invalidationHandler = { [weak self] in
            self?.stateQueue.async {
                if self?.hostConnection === newConnection {
                    self?.hostConnection = nil
                    self?.agentConnected = false
                    self?.controlPlane = ControlPlaneIdentity()
                    self?.agentBreaker.reset()
                    self?.releaseAllPendingLocked(action: .allow, reason: "host_disconnected")
                    self?.logger.info("Host app XPC connection invalidated")
                }
            }
        }
        newConnection.interruptionHandler = { [weak self] in
            self?.logger.warning("Host app XPC connection interrupted")
        }

        stateQueue.async { [weak self] in
            self?.hostConnection?.invalidate()
            self?.hostConnection = newConnection
            newConnection.resume()
            self?.logger.info("Accepted authenticated XPC connection from Snatch host app")
        }
        return true
    }

    private func hostProxy() -> SnatchHostXPCProtocol? {
        hostConnection?.remoteObjectProxyWithErrorHandler { [weak self] error in
            self?.logger.error("Host XPC proxy error: \(error.localizedDescription, privacy: .public)")
        } as? SnatchHostXPCProtocol
    }

    // MARK: - SnatchExtensionXPCProtocol

    func registerHost(reply: @escaping (Bool) -> Void) {
        logger.info("Host registered with System Extension")
        stateQueue.async { [weak self] in
            self?.flushTelemetryBatchLocked()
        }
        reply(true)
    }

    func updateConfig(_ jsonData: Data, reply: @escaping (Bool) -> Void) {
        do {
            let decoded = try JSONCodec.makeDecoder().decode(SnatchConfig.self, from: jsonData)
            stateQueue.async { [weak self] in
                guard let self else { reply(false); return }
                self.config = decoded
                if decoded.mode == .silentAllow || decoded.mode == .allowAll {
                    self.releaseAllPendingLocked(action: .allow, reason: "mode_\(decoded.mode.rawValue)")
                } else if decoded.mode == .silentDeny {
                    self.releaseAllPendingLocked(action: .deny, reason: "mode_silent_deny")
                }
                self.logger.info("Updated config: mode=\(decoded.mode.rawValue, privacy: .public), dns=\(decoded.dns.upstreamMode.rawValue, privacy: .public)")
                reply(true)
            }
        } catch {
            logger.error("Failed to decode SnatchConfig: \(error.localizedDescription, privacy: .public)")
            reply(false)
        }
    }

    func updateRules(_ jsonData: Data, reply: @escaping (Bool) -> Void) {
        do {
            let decoded = try JSONCodec.makeDecoder().decode([FirewallRule].self, from: jsonData)
            let compiled = CompiledRuleTable(rules: decoded)
            stateQueue.async { [weak self] in
                guard let self else { reply(false); return }
                self.rules = decoded
                self.compiledRules = compiled
                if self.agentConnected {
                    self.agentBreaker.recordAgentResponse()
                }
                self.reevaluatePendingLocked()
                self.logger.info("Updated rule table (\(decoded.count) rules, \(compiled.count) enabled)")
                reply(true)
            }
        } catch {
            logger.error("Failed to decode rules: \(error.localizedDescription, privacy: .public)")
            reply(false)
        }
    }

    func updateSubscribedBlocklist(_ data: Data, reply: @escaping (Bool) -> Void) {
        // Parse off stateQueue so DNS/filter lookups stay non-blocking during reload.
        DispatchQueue.global(qos: .utility).async { [weak self] in
            let index = DomainBlocklistIndex.fromUTF8Data(data)
            self?.stateQueue.async { [weak self] in
                guard let self else { reply(false); return }
                self.subscribedBlocklist = index
                self.logger.info("Updated subscribed DNS blocklist (\(index.count) domains)")
                reply(true)
            }
        }
    }

    func updateTailscaleDNS(_ jsonData: Data, reply: @escaping (Bool) -> Void) {
        do {
            let decoded = try JSONCodec.makeDecoder().decode(TailscaleMagicDNSSnapshot.self, from: jsonData)
            stateQueue.async { [weak self] in
                guard let self else { reply(false); return }
                self.tailscaleDNS = decoded
                self.logger.info("Updated Tailscale MagicDNS map (suffix=\(decoded.suffix, privacy: .public), hosts=\(decoded.hosts.count))")
                reply(true)
            }
        } catch {
            logger.error("Failed to decode TailscaleMagicDNSSnapshot: \(error.localizedDescription, privacy: .public)")
            reply(false)
        }
    }

    func setAgentConnected(_ connected: Bool, reply: @escaping (Bool) -> Void) {
        stateQueue.async { [weak self] in
            guard let self else { reply(false); return }
            self.agentConnected = connected
            self.agentBreaker.reset()
            if !connected {
                self.controlPlane = ControlPlaneIdentity()
                if self.config.mode != .askUser {
                    self.releaseAllPendingLocked(action: .allow, reason: "agent_disconnected")
                }
            }
            self.logger.info("Pine SSE agent connected: \(connected)")
            reply(true)
        }
    }

    func setControlPlaneIdentity(_ jsonData: Data, reply: @escaping (Bool) -> Void) {
        do {
            let decoded = try JSONCodec.makeDecoder().decode(ControlPlaneIdentity.self, from: jsonData)
            stateQueue.async { [weak self] in
                guard let self else { reply(false); return }
                self.controlPlane = decoded
                self.reevaluatePendingLocked()
                self.logger.info("Updated authenticated Pine control plane (pids=\(decoded.pids.count), bundles=\(decoded.appPrefixes.count))")
                reply(true)
            }
        } catch {
            logger.error("Failed to decode ControlPlaneIdentity: \(error.localizedDescription, privacy: .public)")
            reply(false)
        }
    }

    func submitDecision(_ jsonData: Data, reply: @escaping (Bool) -> Void) {
        do {
            let decision = try JSONCodec.makeDecoder().decode(FlowDecision.self, from: jsonData)
            stateQueue.async { [weak self] in
                self?.agentBreaker.recordAgentResponse()
                let ok = self?.resolvePendingLocked(
                    id: decision.pendingID,
                    action: decision.action,
                    reason: decision.reason ?? "decided_by_\(decision.decidedBy)",
                    timedOut: false
                ) ?? false
                reply(ok)
            }
        } catch {
            logger.error("Failed to decode FlowDecision: \(error.localizedDescription, privacy: .public)")
            reply(false)
        }
    }

    func fetchStats(reply: @escaping (Data?) -> Void) {
        stateQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            var currentStats = self.stats
            currentStats.activePendingCount = self.pendingByID.count
            currentStats.dnsCacheEntries = self.dnsCache.count
            currentStats.activeFlowCount = self.activeFlows.count

            let pending = self.pendingByID.values.map { group -> PendingFlow in
                var p = group.pending
                p.flowCount = group.flows.count
                return p
            }.sorted { $0.createdAt < $1.createdAt }

            let payload = ExtensionStatsSnapshot(stats: currentStats, pendingFlows: pending)
            let data = try? self.stateEncoder.encode(payload)
            reply(data)
        }
    }

    func fetchSnapshot(reply: @escaping (Data?) -> Void) {
        stateQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            var currentStats = self.stats
            currentStats.activePendingCount = self.pendingByID.count
            currentStats.dnsCacheEntries = self.dnsCache.count
            currentStats.activeFlowCount = self.activeFlows.count

            let pending = self.pendingByID.values.map { group -> PendingFlow in
                var p = group.pending
                p.flowCount = group.flows.count
                return p
            }.sorted { $0.createdAt < $1.createdAt }

            let snapshot = ExtensionSnapshot(
                stats: currentStats,
                pendingFlows: pending,
                recentConnections: self.recentConnections.orderedElements(),
                recentDNS: self.recentDNS.orderedElements()
            )
            let data = try? self.stateEncoder.encode(snapshot)
            reply(data)
        }
    }

    func fetchActiveFlows(reply: @escaping (Data?) -> Void) {
        stateQueue.async { [weak self] in
            guard let self else {
                reply(nil)
                return
            }
            let now = Date()
            let snapshots = self.activeFlows.values.map { st in
                ActiveFlowSnapshot(
                    flowID: st.flowID,
                    startedAt: st.startedAt,
                    lastUpdatedAt: st.lastUpdatedAt,
                    durationMs: max(0, Int64(now.timeIntervalSince(st.startedAt) * 1000.0)),
                    process: st.process,
                    direction: st.direction,
                    localPort: st.localPort,
                    remoteIP: st.remoteIP,
                    remoteHostname: st.remoteHostname,
                    remotePort: st.remotePort,
                    networkProtocol: st.networkProtocol,
                    bytesOut: st.bytesOut,
                    bytesIn: st.bytesIn,
                    ja4: st.ja4,
                    protocolHint: st.protocolHint,
                    viaVPN: st.viaVPN
                )
            }.sorted { $0.lastUpdatedAt > $1.lastUpdatedAt }
            let data = try? self.stateEncoder.encode(snapshots)
            reply(data)
        }
    }

    // MARK: - Provider State & Rule Access

    func currentPolicyState() -> (SnatchConfig, CompiledRuleTable, Bool, Bool, ControlPlaneIdentity) {
        stateQueue.sync {
            let effectiveAgentConnected = agentConnected && !agentBreaker.isOpen()
            return (config, compiledRules, effectiveAgentConnected, hostConnection != nil, controlPlane)
        }
    }

    func currentDNSConfig() -> DNSConfig {
        stateQueue.sync { config.dns }
    }

    func dnsConfigAndBlockReason(for domain: String?) -> (DNSConfig, String?) {
        stateQueue.sync {
            let dns = config.dns
            guard let domain, !domain.isEmpty else {
                return (dns, nil)
            }
            let reason = RuleEngine.dnsBlockReason(
                domain: domain,
                manualBlocklist: dns.blocklist,
                allowlist: dns.allowlist,
                subscribedIndex: subscribedBlocklist
            )
            return (dns, reason)
        }
    }

    func setFilterRunning(_ running: Bool) {
        stateQueue.async { [weak self] in
            guard let self else { return }
            self.stats.filterRunning = running
            if running {
                self.startIPCListenerLocked()
            } else {
                self.stopIPCListenerIfIdleLocked()
            }
        }
    }

    func setDNSProxyRunning(_ running: Bool) {
        stateQueue.async { [weak self] in
            guard let self else { return }
            self.stats.dnsProxyRunning = running
            if running {
                self.startIPCListenerLocked()
            } else {
                self.stopIPCListenerIfIdleLocked()
            }
        }
    }

    func setNativeVPNRunning(_ running: Bool) {
        stateQueue.async { [weak self] in
            self?.nativeVPNRunning = running
        }
    }

    var isNativeVPNRunning: Bool {
        stateQueue.sync { nativeVPNRunning }
    }

    /// True if the tailnet resolves `domain` with its own nameservers. False while the native
    /// VPN runs: NECP then blocks Tailscale's resolver, so the query could only time out.
    func shouldUseTailscaleSplitDNS(for domain: String) -> Bool {
        stateQueue.sync { !nativeVPNRunning && tailscaleDNS.isSplitDNSDomain(domain) }
    }

    /// Synthesizes an RFC 1035 DNS answer from the host-synced Tailscale MagicDNS peer table.
    /// Used when `PacketTunnelProvider` is active in the same extension process and macOS NECP
    /// denies `DNSProxyProvider` direct socket access to Tailscale's `utun` (`100.100.100.100`).
    func synthesizeTailscaleMagicDNS(for queryData: Data) -> (response: Data, upstream: String)? {
        guard let question = DNSWireParser.parseQuestion(from: queryData) else { return nil }
        let domain = RuleEngine.normalizeDomain(question.domain)
        guard !domain.isEmpty else { return nil }

        let snapshot: TailscaleMagicDNSSnapshot = stateQueue.sync { tailscaleDNS }
        guard !snapshot.isEmpty else { return nil }

        if let record = snapshot.hosts[domain] {
            // Match Tailscale MagicDNS behavior on macOS: return IPv4 for A queries, and
            // IPv6 for AAAA only when no IPv4 address exists (avoids Happy Eyeballs stalls
            // when a peer's IPv6 ULA isn't actively routed). Other record types (HTTPS/SRV)
            // get an instant NOERROR/NODATA response.
            let ipv6s = record.ipv4.isEmpty ? record.ipv6 : []
            guard let wire = DNSWireParser.synthesizeAddressResponse(
                for: queryData,
                ipv4s: record.ipv4,
                ipv6s: ipv6s,
                ttl: 30,
                rcode: 0
            ) else { return nil }
            return (wire, "tailscale_magicdns")
        }

        if !snapshot.suffix.isEmpty,
           (domain == snapshot.suffix || domain.hasSuffix(".\(snapshot.suffix)")) {
            let isDNSSDProbe = domain.contains("._dns-sd._udp.")
            let rcode: UInt8 = isDNSSDProbe ? 0 : 3 // NODATA for DNS-SD probes, NXDOMAIN otherwise
            guard let wire = DNSWireParser.synthesizeAddressResponse(
                for: queryData,
                ttl: 30,
                rcode: rcode
            ) else { return nil }
            return (wire, isDNSSDProbe ? "tailscale_magicdns" : "tailscale_magicdns_nxdomain")
        }

        return nil
    }

    // MARK: - Shared In-Memory DNS Cache (DNSProxy -> FilterDataProvider)

    func recordDNSResolution(domain: String, ip: String, ttl: UInt32) {
        let clampedTTL = max(60.0, min(Double(ttl), 3600.0))
        let expiry = Date().addingTimeInterval(clampedTTL)
        let normalized = RuleEngine.normalizeDomain(domain)
        guard !normalized.isEmpty, !ip.isEmpty else { return }

        stateQueue.async { [weak self] in
            guard let self else { return }
            if self.dnsCache.count >= SharedConstants.maxDNSCacheEntries {
                let now = Date()
                self.dnsCache = self.dnsCache.filter { $0.value.expiresAt > now }
                if self.dnsCache.count >= SharedConstants.maxDNSCacheEntries {
                    // Evict oldest quarter
                    let sortedKeys = self.dnsCache.sorted { $0.value.expiresAt < $1.value.expiresAt }
                        .prefix(SharedConstants.maxDNSCacheEntries / 4)
                        .map { $0.key }
                    for key in sortedKeys {
                        self.dnsCache.removeValue(forKey: key)
                    }
                }
            }
            self.dnsCache[ip] = DNSCacheEntry(domain: normalized, expiresAt: expiry)
        }
    }

    func lookupDomain(forIP ip: String) -> String? {
        stateQueue.sync {
            guard let entry = dnsCache[ip] else { return nil }
            if entry.expiresAt <= Date() {
                dnsCache.removeValue(forKey: ip)
                return nil
            }
            return entry.domain
        }
    }

    // MARK: - Pending Flow Management (Pause & Ask Pine)

    func enqueuePausedFlow(
        provider: FilterDataProvider,
        flow: NEFilterFlow,
        stage: PausedFlowStage,
        process: ProcessIdentity,
        remoteIP: String,
        remoteHostname: String?,
        hostnameSource: String?,
        remotePort: UInt16,
        networkProtocol: String,
        suspicionReason: String? = nil
    ) {
        let processKey = process.stableKey
        let targetKey = remoteHostname ?? remoteIP
        let groupKey = "\(processKey)|\(targetKey)|\(remotePort)|\(networkProtocol)"

        stateQueue.async { [weak self] in
            guard let self else { return }
            let item = PausedFlowItem(provider: provider, flow: flow, stage: stage)

            // 1. Exact dedup (same process + target + port + proto)
            if let existingID = self.pendingIDByGroupKey[groupKey],
               let existingGroup = self.pendingByID[existingID] {
                self.stats.totalPaused += 1
                existingGroup.flows.append(item)
                existingGroup.pending.flowCount = existingGroup.flows.count
                return
            }

            // 2. Per-process storm coalescing: cap distinct pending groups per process so
            // VPNs/browsers probing dozens of IPs coalesce into one actionable burst instead of flooding Pine.
            let processGroups = self.pendingByID.values.filter { $0.processKey == processKey }
            if processGroups.count >= SharedConstants.maxPendingPerProcess,
               let targetGroup = processGroups.max(by: { $0.pending.createdAt < $1.pending.createdAt }) {
                self.stats.totalPaused += 1
                targetGroup.flows.append(item)
                targetGroup.pending.flowCount = targetGroup.flows.count
                let targetStr = "\(targetKey):\(remotePort)"
                var extras = targetGroup.pending.additionalTargets ?? []
                if extras.count < 8 && !extras.contains(targetStr) && targetStr != targetGroup.pending.displayTarget {
                    extras.append(targetStr)
                    targetGroup.pending.additionalTargets = extras
                }
                return
            }

            // 3. Global backpressure cap: never choke the kernel or Pine if queue is saturated
            if self.pendingByID.count >= SharedConstants.maxTotalPending {
                let fallbackAction: RuleAction = self.config.timeoutFallback == .allow ? .allow : .deny
                self.resumeSingleFlow(item, action: fallbackAction)
                self.appendConnectionLocked(ConnectionEvent(
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: fallbackAction == .allow ? "allowed" : "denied",
                    reason: "pending_queue_saturated"
                ))
                return
            }

            self.stats.totalPaused += 1
            let isInteractiveUser = (self.config.mode == .askUser)
            let timeout: Double
            if networkProtocol.lowercased() == "udp" {
                let desired = isInteractiveUser ? max(12.0, self.config.udpTimeoutSeconds) : self.config.udpTimeoutSeconds
                timeout = min(max(2.0, desired), isInteractiveUser ? 18.0 : 9.0)
            } else {
                let desired = isInteractiveUser ? max(45.0, self.config.tcpTimeoutSeconds) : self.config.tcpTimeoutSeconds
                timeout = min(max(5.0, desired), 120.0)
            }

            let now = Date()
            var pendingID = SharedConstants.makePendingFlowID()
            while self.pendingByID[pendingID] != nil {
                pendingID = SharedConstants.makePendingFlowID()
            }
            let pending = PendingFlow(
                id: pendingID,
                createdAt: now,
                expiresAt: now.addingTimeInterval(timeout),
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol,
                direction: "outbound",
                flowCount: 1,
                suspicionReason: suspicionReason
            )

            let group = PendingGroup(pending: pending, groupKey: groupKey, processKey: processKey, firstFlow: item)
            let timer = DispatchSource.makeTimerSource(queue: self.stateQueue)
            timer.schedule(deadline: .now() + timeout)
            timer.setEventHandler { [weak self] in
                guard let self else { return }
                let fallbackAction: RuleAction = self.config.timeoutFallback == .allow ? .allow : .deny
                _ = self.resolvePendingLocked(
                    id: pendingID,
                    action: fallbackAction,
                    reason: "timeout_\(fallbackAction.rawValue)",
                    timedOut: true
                )
            }
            group.timer = timer
            self.pendingByID[pendingID] = group
            self.pendingIDByGroupKey[groupKey] = pendingID
            timer.resume()

            if let data = try? self.stateEncoder.encode(pending) {
                self.hostProxy()?.didReceivePendingFlow(data)
            }
        }
    }

    func cancelAllPending(fallback: RuleAction) {
        stateQueue.async { [weak self] in
            self?.releaseAllPendingLocked(action: fallback, reason: "filter_stopped")
        }
    }

    private func releaseAllPendingLocked(action: RuleAction, reason: String) {
        let ids = Array(pendingByID.keys)
        for id in ids {
            _ = resolvePendingLocked(id: id, action: action, reason: reason, timedOut: false)
        }
    }

    private func reevaluatePendingLocked() {
        let snapshot = Array(pendingByID)
        for (id, group) in snapshot {
            if let eval = RuleEngine.evaluate(
                process: group.pending.process,
                remoteIP: group.pending.remoteIP,
                remoteHostname: group.pending.remoteHostname,
                remotePort: group.pending.remotePort,
                networkProtocol: group.pending.networkProtocol,
                compiledRules: compiledRules,
                config: config,
                activeControlPlane: controlPlane
            ) {
                _ = resolvePendingLocked(id: id, action: eval.action, reason: eval.reason, timedOut: false)
            }
        }
    }

    private func resumeSingleFlow(_ item: PausedFlowItem, action: RuleAction) {
        guard let provider = item.provider else { return }
        switch (item.stage, action) {
        case (.newFlow, .allow):
            provider.resumeFlow(item.flow, with: NEFilterNewFlowVerdict.allow())
        case (.newFlow, .deny):
            provider.resumeFlow(item.flow, with: NEFilterNewFlowVerdict.drop())
        case (.outboundData, .allow):
            provider.resumeFlow(item.flow, with: NEFilterDataVerdict.allow())
        case (.outboundData, .deny):
            provider.resumeFlow(item.flow, with: NEFilterDataVerdict.drop())
        }
    }

    @discardableResult
    private func resolvePendingLocked(
        id: String,
        action: RuleAction,
        reason: String,
        timedOut: Bool
    ) -> Bool {
        guard let group = pendingByID.removeValue(forKey: id) else {
            return false
        }
        pendingIDByGroupKey.removeValue(forKey: group.groupKey)
        group.timer?.cancel()
        group.timer = nil

        if timedOut {
            stats.totalTimedOut += 1
        }

        for item in group.flows {
            guard let provider = item.provider else { continue }
            switch (item.stage, action) {
            case (.newFlow, .allow):
                let v = NEFilterNewFlowVerdict.allow()
                v.shouldReport = true
                v.statisticsReportFrequency = .low
                provider.resumeFlow(item.flow, with: v)
            case (.newFlow, .deny):
                provider.resumeFlow(item.flow, with: NEFilterNewFlowVerdict.drop())
            case (.outboundData, .allow):
                let v = NEFilterDataVerdict.allow()
                v.shouldReport = true
                v.statisticsReportFrequency = .low
                provider.resumeFlow(item.flow, with: v)
            case (.outboundData, .deny):
                provider.resumeFlow(item.flow, with: NEFilterDataVerdict.drop())
            }
        }

        let eventAction: String
        if timedOut {
            eventAction = action == .allow ? "timed_out_allowed" : "timed_out_denied"
        } else {
            eventAction = action == .allow ? "allowed" : "denied"
        }

        if action == .allow {
            stats.totalAllowed += group.flows.count
        } else {
            stats.totalDenied += group.flows.count
        }

        let now = Date()
        for item in group.flows {
            let flowID = item.flow.identifier
            let event = ConnectionEvent(
                flowID: flowID,
                timestamp: now,
                process: group.pending.process,
                direction: group.pending.direction,
                remoteIP: group.pending.remoteIP,
                remoteHostname: group.pending.remoteHostname,
                hostnameSource: group.pending.hostnameSource,
                dnsCorrelated: group.pending.hostnameSource ?? (group.pending.remoteHostname == nil ? "no_dns_raw_ip" : "flow"),
                remotePort: group.pending.remotePort,
                networkProtocol: group.pending.networkProtocol,
                action: eventAction,
                reason: reason,
                state: action == .allow ? "active" : "denied",
                viaVPN: nativeVPNRunning && !RuleEngine.isPrivateOrLocalIP(group.pending.remoteIP)
            )
            appendConnectionLocked(event)
            if action == .allow {
                registerActiveFlowLocked(from: event)
            }
        }
        hostProxy()?.didResolvePendingFlow(id, action: eventAction, reason: reason)

        if timedOut && agentConnected && (config.mode == .smartGuard || config.mode == .askPine) {
            if agentBreaker.recordTimeout() {
                let until = agentBreaker.openUntil?.timeIntervalSinceNow ?? 0
                logger.warning("Pine agent unresponsive after consecutive timeouts; opening fail-open circuit breaker for \(Int(max(1, until)))s")
                releaseAllPendingLocked(action: .allow, reason: "agent_unresponsive_circuit_open")
            }
        }
        return true
    }

    // MARK: - Telemetry Recording & Active Flow Accounting

    func recordConnection(_ event: ConnectionEvent, trackActive: Bool = false) {
        stateQueue.async { [weak self] in
            guard let self else { return }
            if let reason = event.reason,
               reason.hasPrefix("smart_guard_no_agent") || reason == "ask_pine_no_agent_connected" {
                self.logger.warning("Failing open with no agent connected: \(reason, privacy: .public) proc=\(event.process.name) target=\(event.remoteHostname ?? event.remoteIP):\(event.remotePort)")
            }
            if event.action.contains("allowed") {
                self.stats.totalAllowed += 1
            } else {
                self.stats.totalDenied += 1
            }
            self.appendConnectionLocked(event)
            if trackActive {
                self.registerActiveFlowLocked(from: event)
            }
        }
    }

    func handleFlowReport(flowID: UUID, bytesOut: Int64, bytesIn: Int64, closed: Bool) {
        stateQueue.async { [weak self] in
            guard let self else { return }
            let now = Date()
            let clampedOut = max(0, bytesOut)
            let clampedIn = max(0, bytesIn)

            guard var active = self.activeFlows[flowID] else {
                // Report arrived after eviction or for an untracked flow; emit final close update if bytes > 0
                if closed && (clampedOut > 0 || clampedIn > 0) {
                    self.enqueueFlowUpdateLocked(FlowReportUpdate(
                        flowID: flowID,
                        bytesOut: clampedOut,
                        bytesIn: clampedIn,
                        durationMs: 0,
                        closed: true,
                        timestamp: now
                    ))
                }
                return
            }

            let deltaOut = max(0, clampedOut - active.bytesOut)
            let deltaIn = max(0, clampedIn - active.bytesIn)
            self.stats.totalBytesOut += deltaOut
            self.stats.totalBytesIn += deltaIn

            active.bytesOut = max(active.bytesOut, clampedOut)
            active.bytesIn = max(active.bytesIn, clampedIn)
            active.lastUpdatedAt = now
            let durationMs = max(0, Int64(now.timeIntervalSince(active.startedAt) * 1000.0))

            if closed {
                self.activeFlows.removeValue(forKey: flowID)
                self.enqueueFlowUpdateLocked(FlowReportUpdate(
                    flowID: flowID,
                    bytesOut: active.bytesOut,
                    bytesIn: active.bytesIn,
                    durationMs: durationMs,
                    closed: true,
                    timestamp: now
                ))
            } else {
                let bytesSinceFlush = (active.bytesOut - active.lastFlushedBytesOut) + (active.bytesIn - active.lastFlushedBytesIn)
                let secondsSinceFlush = now.timeIntervalSince(active.lastFlushedAt)
                if bytesSinceFlush >= 65_536 || (secondsSinceFlush >= 15.0 && bytesSinceFlush > 0) {
                    active.lastFlushedAt = now
                    active.lastFlushedBytesOut = active.bytesOut
                    active.lastFlushedBytesIn = active.bytesIn
                    self.enqueueFlowUpdateLocked(FlowReportUpdate(
                        flowID: flowID,
                        bytesOut: active.bytesOut,
                        bytesIn: active.bytesIn,
                        durationMs: durationMs,
                        closed: false,
                        timestamp: now
                    ))
                }
                self.activeFlows[flowID] = active
            }
        }
    }

    func clearActiveFlows() {
        stateQueue.async { [weak self] in
            self?.activeFlows.removeAll()
        }
    }

    private func registerActiveFlowLocked(from event: ConnectionEvent) {
        guard let flowID = event.flowID else { return }
        if activeFlows.count >= SharedConstants.maxActiveFlowsTracked {
            // Reap oldest stale flows if table fills
            let cutoff = Date().addingTimeInterval(-3600)
            activeFlows = activeFlows.filter { $0.value.lastUpdatedAt > cutoff }
            if activeFlows.count >= SharedConstants.maxActiveFlowsTracked {
                let dropKeys = activeFlows.sorted { $0.value.lastUpdatedAt < $1.value.lastUpdatedAt }
                    .prefix(SharedConstants.maxActiveFlowsTracked / 4)
                    .map(\.key)
                for k in dropKeys { activeFlows.removeValue(forKey: k) }
            }
        }
        let now = event.timestamp
        activeFlows[flowID] = ActiveFlowState(
            flowID: flowID,
            startedAt: now,
            lastUpdatedAt: now,
            lastFlushedAt: now,
            lastFlushedBytesOut: event.bytesOut,
            lastFlushedBytesIn: event.bytesIn,
            bytesOut: event.bytesOut,
            bytesIn: event.bytesIn,
            process: event.process,
            direction: event.direction,
            localPort: event.localPort,
            remoteIP: event.remoteIP,
            remoteHostname: event.remoteHostname,
            remotePort: event.remotePort,
            networkProtocol: event.networkProtocol,
            ja4: event.ja4,
            protocolHint: event.protocolHint,
            viaVPN: event.viaVPN
        )
    }

    private func appendConnectionLocked(_ event: ConnectionEvent) {
        recentConnections.append(event)
        if pendingBatchConnections.count >= Self.maxPendingBatchItems {
            pendingBatchConnections.removeFirst()
            droppedConnectionsCount += 1
        }
        pendingBatchConnections.append(event)
        scheduleTelemetryFlushLocked()

        // Push brand-new Tier-2 audit pairs immediately when an SSE agent is connected.
        guard agentConnected, event.reason == "smart_guard_tier2_audit" else { return }
        let targetHost = event.remoteHostname.map { RuleEngine.registrableDomain(for: $0) } ?? event.remoteIP
        let key = "\(event.process.stableKey)|\(targetHost)"
        guard !seenAuditPairs.contains(key) else { return }
        if seenAuditPairs.count > 4000 {
            seenAuditPairs.removeAll(keepingCapacity: true)
        }
        seenAuditPairs.insert(key)
        if let data = try? stateEncoder.encode(event) {
            hostProxy()?.didRecordConnection(data)
        }
    }

    private func enqueueFlowUpdateLocked(_ update: FlowReportUpdate) {
        if pendingBatchFlowUpdates.count >= Self.maxPendingBatchItems {
            pendingBatchFlowUpdates.removeFirst()
        }
        pendingBatchFlowUpdates.append(update)
        scheduleTelemetryFlushLocked()
    }

    func recordDNS(_ entry: DNSLogEntry) {
        stateQueue.async { [weak self] in
            guard let self else { return }
            self.stats.totalDNSQueries += 1
            if entry.action == "blocked" {
                self.stats.totalDNSBlocked += 1
            }
            self.recentDNS.append(entry)
            if self.pendingBatchDNS.count >= Self.maxPendingBatchItems {
                self.pendingBatchDNS.removeFirst()
                self.droppedDNSCount += 1
            }
            self.pendingBatchDNS.append(entry)
            self.scheduleTelemetryFlushLocked()

            // Only push blocked DNS entries over XPC immediately while an SSE agent is listening for `dns_blocked`.
            guard self.agentConnected, entry.action == "blocked" else { return }
            if let data = try? self.stateEncoder.encode(entry) {
                self.hostProxy()?.didRecordDNSQuery(data)
            }
        }
    }

    private func scheduleTelemetryFlushLocked() {
        guard hostConnection != nil else { return }
        let total = pendingBatchConnections.count + pendingBatchFlowUpdates.count + pendingBatchDNS.count
        if total >= SharedConstants.telemetryBatchFlushSize {
            flushTelemetryBatchLocked()
            return
        }
        guard telemetryFlushTimer == nil else { return }
        let timer = DispatchSource.makeTimerSource(queue: stateQueue)
        timer.schedule(deadline: .now() + SharedConstants.telemetryBatchFlushInterval)
        timer.setEventHandler { [weak self] in
            self?.telemetryFlushTimer?.cancel()
            self?.telemetryFlushTimer = nil
            self?.flushTelemetryBatchLocked()
        }
        telemetryFlushTimer = timer
        timer.resume()
    }

    private func flushTelemetryBatchLocked() {
        telemetryFlushTimer?.cancel()
        telemetryFlushTimer = nil
        guard hostConnection != nil else { return }
        guard !pendingBatchConnections.isEmpty || !pendingBatchFlowUpdates.isEmpty || !pendingBatchDNS.isEmpty else {
            return
        }
        let batch = TelemetryBatch(
            connections: pendingBatchConnections,
            flowUpdates: pendingBatchFlowUpdates,
            dnsEntries: pendingBatchDNS,
            droppedConnections: droppedConnectionsCount,
            droppedDNS: droppedDNSCount
        )
        pendingBatchConnections.removeAll(keepingCapacity: true)
        pendingBatchFlowUpdates.removeAll(keepingCapacity: true)
        pendingBatchDNS.removeAll(keepingCapacity: true)
        droppedConnectionsCount = 0
        droppedDNSCount = 0

        if let data = try? stateEncoder.encode(batch) {
            hostProxy()?.didReceiveTelemetryBatch(data)
        }
    }
}
