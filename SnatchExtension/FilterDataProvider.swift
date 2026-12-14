import Foundation
import Network
import NetworkExtension
import os.log

/// Reference type: the buffer/chunk state mutates across peek rounds while the
/// context stays registered in peekContexts (all access under peekQueue).
private final class PeekFlowContext {
    let process: ProcessIdentity
    let localPort: UInt16?
    let remoteIP: String
    let remotePort: UInt16
    let networkProtocol: String
    /// Accumulated outbound bytes across peek chunks (split ClientHello support).
    var buffer = Data()
    var chunkCount = 0

    init(
        process: ProcessIdentity,
        localPort: UInt16?,
        remoteIP: String,
        remotePort: UInt16,
        networkProtocol: String
    ) {
        self.process = process
        self.localPort = localPort
        self.remoteIP = remoteIP
        self.remotePort = remotePort
        self.networkProtocol = networkProtocol
    }
}

final class FilterDataProvider: NEFilterDataProvider {
    private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "filter")
    private let peekQueue = DispatchQueue(label: "dev.drcmda.snatch.filter.peek")
    private var peekContexts: [UUID: PeekFlowContext] = [:]

    override func startFilter(completionHandler: @escaping (Error?) -> Void) {
        let outboundAny = NENetworkRule(
            remoteNetworkEndpoint: nil,
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .outbound
        )
        let inboundAny = NENetworkRule(
            remoteNetworkEndpoint: nil,
            remotePrefix: 0,
            localNetworkEndpoint: nil,
            localPrefix: 0,
            protocol: .any,
            direction: .inbound
        )
        let settings = NEFilterSettings(
            rules: [
                NEFilterRule(networkRule: outboundAny, action: .filterData),
                NEFilterRule(networkRule: inboundAny, action: .filterData)
            ],
            defaultAction: .allow
        )

        apply(settings) { [weak self] error in
            if let error {
                self?.logger.error("Failed to apply filter settings: \(error.localizedDescription, privacy: .public)")
            } else {
                ExtensionCore.shared.setFilterRunning(true)
                self?.logger.info("Snatch FilterDataProvider started (outbound + inbound telemetry)")
            }
            completionHandler(error)
        }
    }

    override func stopFilter(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Snatch FilterDataProvider stopping (reason=\(reason.rawValue))")
        ExtensionCore.shared.setFilterRunning(false)
        ExtensionCore.shared.cancelAllPending(fallback: .allow)
        ExtensionCore.shared.clearActiveFlows()
        peekQueue.sync { peekContexts.removeAll() }
        completionHandler()
    }

    override func handle(_ report: NEFilterReport) {
        guard report.event == .statistics || report.event == .flowClosed,
              let socketFlow = report.flow as? NEFilterSocketFlow else {
            return
        }
        ExtensionCore.shared.handleFlowReport(
            flowID: socketFlow.identifier,
            bytesOut: Int64(report.bytesOutboundCount),
            bytesIn: Int64(report.bytesInboundCount),
            closed: report.event == .flowClosed
        )
    }

    override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
        guard let socketFlow = flow as? NEFilterSocketFlow else {
            return .allow()
        }

        let (remoteIP, remotePort) = extractEndpoint(from: socketFlow)
        let proto = protocolName(for: socketFlow.socketProtocol)

        // Immediate loopback fast path before any audit-token inspection
        if RuleEngine.isLoopbackIP(remoteIP) {
            return .allow()
        }

        let localPort = extractLocalPort(from: socketFlow)

        // Observe non-loopback inbound connections passively (never pause/drop inbound).
        if socketFlow.direction == .inbound {
            let process = ProcessInspector.inspect(
                auditTokenData: socketFlow.sourceAppAuditToken,
                responsibleTokenData: socketFlow.sourceProcessAuditToken
            )
            let event = makeConnectionEvent(
                flowID: socketFlow.identifier,
                process: process,
                direction: "inbound",
                localPort: localPort,
                remoteIP: remoteIP,
                remoteHostname: socketFlow.remoteHostname.flatMap { $0.isEmpty ? nil : RuleEngine.normalizeDomain($0) },
                hostnameSource: socketFlow.remoteHostname?.isEmpty == false ? "flow" : nil,
                remotePort: remotePort,
                networkProtocol: proto,
                action: "allowed",
                matchedRuleID: nil,
                reason: "inbound_observed",
                fingerprint: nil
            )
            ExtensionCore.shared.recordConnection(event, trackActive: true)
            return trackedAllowNewFlowVerdict()
        }

        guard socketFlow.direction == .outbound else {
            return .allow()
        }

        let process = ProcessInspector.inspect(
            auditTokenData: socketFlow.sourceAppAuditToken,
            responsibleTokenData: socketFlow.sourceProcessAuditToken
        )

        var hostname: String?
        var hostnameSource: String?
        if let flowHost = socketFlow.remoteHostname, !flowHost.isEmpty {
            hostname = RuleEngine.normalizeDomain(flowHost)
            hostnameSource = "flow"
        } else if let cached = ExtensionCore.shared.lookupDomain(forIP: remoteIP) {
            hostname = cached
            hostnameSource = "dns_cache"
        }

        let (config, compiledRules, agentConnected, hostConnected, controlPlane) = ExtensionCore.shared.currentPolicyState()

        let isTCP = socketFlow.socketProtocol == IPPROTO_TCP
        let needsPeek = RuleEngine.needsHostnamePeek(
            knownHostname: hostname,
            hostnameSource: hostnameSource,
            isTCP: isTCP
        )
        // Do not let unverified DNS-cache attribution decide TCP domain rules
        // sight-unseen: shared CDN IPs make IP->name ambiguous until TLS SNI
        // or HTTP Host confirms the target hostname.
        let evalHostname = needsPeek ? nil : hostname

        if let eval = RuleEngine.evaluate(
            process: process,
            remoteIP: remoteIP,
            remoteHostname: evalHostname,
            remotePort: remotePort,
            networkProtocol: proto,
            compiledRules: compiledRules,
            config: config,
            activeControlPlane: controlPlane
        ) {
            let isUnconditionalFastPath =
                eval.reason == "loopback_fastpath"
                || eval.reason == "snatch_self"
                || eval.reason == "pine_control_plane"
                || eval.reason == "mode_allow_all"

            // If a broader allow matched without a confirmed hostname, still peek
            // when a domain-scoped deny rule applies to this process.
            let deferForDomainDeny = needsPeek
                && !isUnconditionalFastPath
                && eval.action == .allow
                && compiledRules.hasApplicableDomainDenyRule(process: process)

            if !deferForDomainDeny {
                if eval.reason == "loopback_fastpath" || eval.reason == "snatch_self" || eval.reason == "pine_control_plane" {
                    return eval.action == .allow ? .allow() : .drop()
                }
                let allowed = (eval.action == .allow)
                let event = makeConnectionEvent(
                    flowID: socketFlow.identifier,
                    process: process,
                    direction: "outbound",
                    localPort: localPort,
                    remoteIP: remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: proto,
                    action: allowed ? "allowed" : "denied",
                    matchedRuleID: eval.matchedRule?.id,
                    reason: eval.reason,
                    fingerprint: nil
                )
                ExtensionCore.shared.recordConnection(event, trackActive: allowed)
                return allowed ? trackedAllowNewFlowVerdict() : .drop()
            }
        }

        // Fail-open when in ask_pine mode with no Pine agent subscribed over SSE so the Mac never stalls.
        if config.mode == .askPine && !agentConnected {
            let event = makeConnectionEvent(
                flowID: socketFlow.identifier,
                process: process,
                direction: "outbound",
                localPort: localPort,
                remoteIP: remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: proto,
                action: "allowed",
                matchedRuleID: nil,
                reason: "ask_pine_no_agent_connected",
                fingerprint: nil
            )
            ExtensionCore.shared.recordConnection(event, trackActive: true)
            return trackedAllowNewFlowVerdict()
        }

        // Peek the first outbound chunk (TLS ClientHello JA4/SNI, HTTP Host/Method/Path, or banner)
        // when the hostname is unknown or only DNS-cache-attributed — unless peeking cannot alter the verdict.
        let shouldPeek: Bool
        if !needsPeek {
            shouldPeek = false
        } else if compiledRules.hasApplicableDomainRule(process: process) {
            shouldPeek = true
        } else {
            switch config.mode {
            case .allowAll, .silentAllow, .silentDeny:
                shouldPeek = false
            case .smartGuard, .askUser:
                let routineTier2 = hostname != nil
                    && RuleEngine.smartGuardSuspicionReason(
                        process: process,
                        remoteIP: remoteIP,
                        remoteHostname: nil,
                        remotePort: remotePort
                    ) == nil
                shouldPeek = !routineTier2
            case .askPine:
                shouldPeek = true
            }
        }

        if shouldPeek {
            let ctx = PeekFlowContext(
                process: process,
                localPort: localPort,
                remoteIP: remoteIP,
                remotePort: remotePort,
                networkProtocol: proto
            )
            peekQueue.sync { peekContexts[socketFlow.identifier] = ctx }
            return .filterDataVerdict(
                withFilterInbound: false,
                peekInboundBytes: 0,
                filterOutbound: true,
                peekOutboundBytes: PeekAccumulation.maxPeekBytes
            )
        }

        return verdictForUnknownNewFlow(
            flow: socketFlow,
            mode: config.mode,
            agentConnected: agentConnected,
            hostConnected: hostConnected,
            process: process,
            localPort: localPort,
            remoteIP: remoteIP,
            remoteHostname: hostname,
            hostnameSource: hostnameSource,
            remotePort: remotePort,
            networkProtocol: proto
        )
    }

    override func handleOutboundData(
        from flow: NEFilterFlow,
        readBytesStartOffset offset: Int,
        readBytes: Data
    ) -> NEFilterDataVerdict {
        enum PeekAction {
            case notTracking
            case continuePeeking
            case ready(PeekFlowContext, ProtocolFingerprint)
        }

        let action: PeekAction = peekQueue.sync {
            guard let ctx = peekContexts[flow.identifier] else {
                return .notTracking
            }
            let before = ctx.buffer.count
            ctx.buffer = PeekAccumulation.splicedBuffer(existing: ctx.buffer, chunk: readBytes, readOffset: offset)
            ctx.chunkCount += 1

            let fp = ProtocolFingerprinter.inspect(ctx.buffer)

            if fp.hostname == nil && PeekAccumulation.shouldContinuePeeking(
                buffer: ctx.buffer,
                growth: ctx.buffer.count - before,
                chunkCount: ctx.chunkCount
            ) {
                return .continuePeeking
            }

            peekContexts.removeValue(forKey: flow.identifier)
            return .ready(ctx, fp)
        }

        switch action {
        case .notTracking:
            return .allow()
        case .continuePeeking:
            return NEFilterDataVerdict(
                passBytes: 0,
                peekBytes: PeekAccumulation.maxPeekBytes
            )
        case .ready(let ctx, let fp):
            var hostname = fp.hostname
            var hostnameSource = fp.hostnameSource
            if hostname == nil, let cached = ExtensionCore.shared.lookupDomain(forIP: ctx.remoteIP) {
                hostname = cached
                hostnameSource = "dns_cache"
            }
            return decideAfterPeek(
                flow: flow,
                ctx: ctx,
                hostname: hostname,
                hostnameSource: hostnameSource,
                fingerprint: fp,
                allowPause: true
            )
        }
    }

    override func handleOutboundDataComplete(for flow: NEFilterFlow) -> NEFilterDataVerdict {
        let removed: (context: PeekFlowContext, buffer: Data)? = peekQueue.sync {
            guard let ctx = peekContexts.removeValue(forKey: flow.identifier) else { return nil }
            return (ctx, ctx.buffer)
        }
        if let removed, !removed.buffer.isEmpty {
            let ctx = removed.context
            let fp = ProtocolFingerprinter.inspect(removed.buffer)
            var hostname = fp.hostname
            var hostnameSource = fp.hostnameSource
            if hostname == nil, let cached = ExtensionCore.shared.lookupDomain(forIP: ctx.remoteIP) {
                hostname = cached
                hostnameSource = "dns_cache"
            }
            return decideAfterPeek(
                flow: flow,
                ctx: ctx,
                hostname: hostname,
                hostnameSource: hostnameSource,
                fingerprint: fp,
                allowPause: false
            )
        }
        return .allow()
    }

    private func decideAfterPeek(
        flow: NEFilterFlow,
        ctx: PeekFlowContext,
        hostname: String?,
        hostnameSource: String?,
        fingerprint: ProtocolFingerprint,
        allowPause: Bool
    ) -> NEFilterDataVerdict {
        let (config, compiledRules, agentConnected, hostConnected, controlPlane) = ExtensionCore.shared.currentPolicyState()

        if let eval = RuleEngine.evaluate(
            process: ctx.process,
            remoteIP: ctx.remoteIP,
            remoteHostname: hostname,
            remotePort: ctx.remotePort,
            networkProtocol: ctx.networkProtocol,
            compiledRules: compiledRules,
            config: config,
            activeControlPlane: controlPlane
        ) {
            let allowed = (eval.action == .allow)
            let event = makeConnectionEvent(
                flowID: flow.identifier,
                process: ctx.process,
                direction: "outbound",
                localPort: ctx.localPort,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: allowed ? "allowed" : "denied",
                matchedRuleID: eval.matchedRule?.id,
                reason: eval.reason,
                fingerprint: fingerprint
            )
            ExtensionCore.shared.recordConnection(event, trackActive: allowed)
            return allowed ? trackedAllowDataVerdict() : .drop()
        }

        switch config.mode {
        case .allowAll, .silentAllow:
            let event = makeConnectionEvent(
                flowID: flow.identifier,
                process: ctx.process,
                direction: "outbound",
                localPort: ctx.localPort,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: "allowed",
                matchedRuleID: nil,
                reason: "mode_\(config.mode.rawValue)",
                fingerprint: fingerprint
            )
            ExtensionCore.shared.recordConnection(event, trackActive: true)
            return trackedAllowDataVerdict()

        case .silentDeny:
            let event = makeConnectionEvent(
                flowID: flow.identifier,
                process: ctx.process,
                direction: "outbound",
                localPort: ctx.localPort,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol,
                action: "denied",
                matchedRuleID: nil,
                reason: "mode_silent_deny",
                fingerprint: fingerprint
            )
            ExtensionCore.shared.recordConnection(event, trackActive: false)
            return .drop()

        case .smartGuard:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                remotePort: ctx.remotePort
            ) {
                guard agentConnected else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: ctx.process,
                        direction: "outbound",
                        localPort: ctx.localPort,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "allowed",
                        matchedRuleID: nil,
                        reason: "smart_guard_no_agent:\(risk)",
                        fingerprint: fingerprint
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: true)
                    return trackedAllowDataVerdict()
                }
                guard allowPause else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: ctx.process,
                        direction: "outbound",
                        localPort: ctx.localPort,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "denied",
                        matchedRuleID: nil,
                        reason: "peek_incomplete:\(risk)",
                        fingerprint: fingerprint
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: false)
                    return .drop()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .outboundData,
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: ctx.process,
                    direction: "outbound",
                    localPort: ctx.localPort,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "smart_guard_tier2_audit",
                    fingerprint: fingerprint
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowDataVerdict()
            }

        case .askUser:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                remotePort: ctx.remotePort
            ) {
                guard hostConnected else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: ctx.process,
                        direction: "outbound",
                        localPort: ctx.localPort,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "allowed",
                        matchedRuleID: nil,
                        reason: "ask_user_no_host:\(risk)",
                        fingerprint: fingerprint
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: true)
                    return trackedAllowDataVerdict()
                }
                guard allowPause else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: ctx.process,
                        direction: "outbound",
                        localPort: ctx.localPort,
                        remoteIP: ctx.remoteIP,
                        remoteHostname: hostname,
                        hostnameSource: hostnameSource,
                        remotePort: ctx.remotePort,
                        networkProtocol: ctx.networkProtocol,
                        action: "denied",
                        matchedRuleID: nil,
                        reason: "peek_incomplete:\(risk)",
                        fingerprint: fingerprint
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: false)
                    return .drop()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .outboundData,
                    process: ctx.process,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: ctx.process,
                    direction: "outbound",
                    localPort: ctx.localPort,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "ask_user_tier2_allow",
                    fingerprint: fingerprint
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowDataVerdict()
            }

        case .askPine:
            guard agentConnected else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: ctx.process,
                    direction: "outbound",
                    localPort: ctx.localPort,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "ask_pine_no_agent_connected",
                    fingerprint: fingerprint
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowDataVerdict()
            }
            guard allowPause else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: ctx.process,
                    direction: "outbound",
                    localPort: ctx.localPort,
                    remoteIP: ctx.remoteIP,
                    remoteHostname: hostname,
                    hostnameSource: hostnameSource,
                    remotePort: ctx.remotePort,
                    networkProtocol: ctx.networkProtocol,
                    action: "denied",
                    matchedRuleID: nil,
                    reason: "peek_incomplete",
                    fingerprint: fingerprint
                )
                ExtensionCore.shared.recordConnection(event, trackActive: false)
                return .drop()
            }
            ExtensionCore.shared.enqueuePausedFlow(
                provider: self,
                flow: flow,
                stage: .outboundData,
                process: ctx.process,
                remoteIP: ctx.remoteIP,
                remoteHostname: hostname,
                hostnameSource: hostnameSource,
                remotePort: ctx.remotePort,
                networkProtocol: ctx.networkProtocol
            )
            return .pause()
        }
    }

    // MARK: - Helpers

    private func trackedAllowNewFlowVerdict() -> NEFilterNewFlowVerdict {
        let v = NEFilterNewFlowVerdict.allow()
        v.shouldReport = true
        v.statisticsReportFrequency = .low
        return v
    }

    private func trackedAllowDataVerdict() -> NEFilterDataVerdict {
        let v = NEFilterDataVerdict.allow()
        v.shouldReport = true
        v.statisticsReportFrequency = .low
        return v
    }

    private func makeConnectionEvent(
        flowID: UUID,
        process: ProcessIdentity,
        direction: String,
        localPort: UInt16?,
        remoteIP: String,
        remoteHostname: String?,
        hostnameSource: String?,
        remotePort: UInt16,
        networkProtocol: String,
        action: String,
        matchedRuleID: UUID?,
        reason: String?,
        fingerprint: ProtocolFingerprint?
    ) -> ConnectionEvent {
        let dnsCorrelated: String
        if let src = hostnameSource, !src.isEmpty {
            dnsCorrelated = src
        } else if let host = remoteHostname, !host.isEmpty {
            dnsCorrelated = "flow"
        } else {
            dnsCorrelated = "no_dns_raw_ip"
        }

        return ConnectionEvent(
            flowID: flowID,
            process: process,
            direction: direction,
            localPort: localPort,
            remoteIP: remoteIP,
            remoteHostname: remoteHostname,
            hostnameSource: hostnameSource,
            dnsCorrelated: dnsCorrelated,
            remotePort: remotePort,
            networkProtocol: networkProtocol,
            action: action,
            matchedRuleID: matchedRuleID,
            reason: reason,
            state: action.contains("allowed") ? "active" : "denied",
            viaVPN: ExtensionCore.shared.isNativeVPNRunning && !RuleEngine.isPrivateOrLocalIP(remoteIP),
            tlsVersion: fingerprint?.tls?.tlsVersion,
            tlsALPN: fingerprint?.tls?.alpn,
            ja4: fingerprint?.tls?.ja4,
            httpMethod: fingerprint?.http?.method,
            httpPath: fingerprint?.http?.path,
            httpUserAgent: fingerprint?.http?.userAgent,
            protocolHint: fingerprint?.protocolHint,
            protocolBanner: fingerprint?.protocolBanner
        )
    }

    private func verdictForUnknownNewFlow(
        flow: NEFilterSocketFlow,
        mode: FirewallMode,
        agentConnected: Bool,
        hostConnected: Bool,
        process: ProcessIdentity,
        localPort: UInt16?,
        remoteIP: String,
        remoteHostname: String?,
        hostnameSource: String?,
        remotePort: UInt16,
        networkProtocol: String
    ) -> NEFilterNewFlowVerdict {
        switch mode {
        case .allowAll, .silentAllow:
            let event = makeConnectionEvent(
                flowID: flow.identifier,
                process: process,
                direction: "outbound",
                localPort: localPort,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol,
                action: "allowed",
                matchedRuleID: nil,
                reason: "mode_\(mode.rawValue)",
                fingerprint: nil
            )
            ExtensionCore.shared.recordConnection(event, trackActive: true)
            return trackedAllowNewFlowVerdict()

        case .silentDeny:
            let event = makeConnectionEvent(
                flowID: flow.identifier,
                process: process,
                direction: "outbound",
                localPort: localPort,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol,
                action: "denied",
                matchedRuleID: nil,
                reason: "mode_silent_deny",
                fingerprint: nil
            )
            ExtensionCore.shared.recordConnection(event, trackActive: false)
            return .drop()

        case .smartGuard:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                remotePort: remotePort
            ) {
                guard agentConnected else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: process,
                        direction: "outbound",
                        localPort: localPort,
                        remoteIP: remoteIP,
                        remoteHostname: remoteHostname,
                        hostnameSource: hostnameSource,
                        remotePort: remotePort,
                        networkProtocol: networkProtocol,
                        action: "allowed",
                        matchedRuleID: nil,
                        reason: "smart_guard_no_agent:\(risk)",
                        fingerprint: nil
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: true)
                    return trackedAllowNewFlowVerdict()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .newFlow,
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: process,
                    direction: "outbound",
                    localPort: localPort,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "smart_guard_tier2_audit",
                    fingerprint: nil
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowNewFlowVerdict()
            }

        case .askUser:
            if let risk = RuleEngine.smartGuardSuspicionReason(
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                remotePort: remotePort
            ) {
                guard hostConnected else {
                    let event = makeConnectionEvent(
                        flowID: flow.identifier,
                        process: process,
                        direction: "outbound",
                        localPort: localPort,
                        remoteIP: remoteIP,
                        remoteHostname: remoteHostname,
                        hostnameSource: hostnameSource,
                        remotePort: remotePort,
                        networkProtocol: networkProtocol,
                        action: "allowed",
                        matchedRuleID: nil,
                        reason: "ask_user_no_host:\(risk)",
                        fingerprint: nil
                    )
                    ExtensionCore.shared.recordConnection(event, trackActive: true)
                    return trackedAllowNewFlowVerdict()
                }
                ExtensionCore.shared.enqueuePausedFlow(
                    provider: self,
                    flow: flow,
                    stage: .newFlow,
                    process: process,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    suspicionReason: risk
                )
                return .pause()
            } else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: process,
                    direction: "outbound",
                    localPort: localPort,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "ask_user_tier2_allow",
                    fingerprint: nil
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowNewFlowVerdict()
            }

        case .askPine:
            guard agentConnected else {
                let event = makeConnectionEvent(
                    flowID: flow.identifier,
                    process: process,
                    direction: "outbound",
                    localPort: localPort,
                    remoteIP: remoteIP,
                    remoteHostname: remoteHostname,
                    hostnameSource: hostnameSource,
                    remotePort: remotePort,
                    networkProtocol: networkProtocol,
                    action: "allowed",
                    matchedRuleID: nil,
                    reason: "ask_pine_no_agent_connected",
                    fingerprint: nil
                )
                ExtensionCore.shared.recordConnection(event, trackActive: true)
                return trackedAllowNewFlowVerdict()
            }
            ExtensionCore.shared.enqueuePausedFlow(
                provider: self,
                flow: flow,
                stage: .newFlow,
                process: process,
                remoteIP: remoteIP,
                remoteHostname: remoteHostname,
                hostnameSource: hostnameSource,
                remotePort: remotePort,
                networkProtocol: networkProtocol
            )
            return .pause()
        }
    }

    private func extractEndpoint(from flow: NEFilterSocketFlow) -> (String, UInt16) {
        guard let endpoint = flow.remoteFlowEndpoint else {
            return ("0.0.0.0", 0)
        }
        switch endpoint {
        case .hostPort(let host, let port):
            return (hostString(host), port.rawValue)
        default:
            return (endpoint.debugDescription, 0)
        }
    }

    private func extractLocalPort(from flow: NEFilterSocketFlow) -> UInt16? {
        guard let endpoint = flow.localFlowEndpoint else { return nil }
        switch endpoint {
        case .hostPort(_, let port):
            return port.rawValue > 0 ? port.rawValue : nil
        default:
            return nil
        }
    }

    private func hostString(_ host: Network.NWEndpoint.Host) -> String {
        switch host {
        case .ipv4(let addr):
            return addr.debugDescription
        case .ipv6(let addr):
            // Strip interface scope suffix if present (e.g. "fe80::1%en0")
            let raw = addr.debugDescription
            if let pct = raw.firstIndex(of: "%") {
                return String(raw[..<pct])
            }
            return raw
        case .name(let name, _):
            return name
        @unknown default:
            return host.debugDescription
        }
    }

    private func protocolName(for proto: Int32) -> String {
        switch proto {
        case IPPROTO_TCP: return "tcp"
        case IPPROTO_UDP: return "udp"
        case IPPROTO_ICMP, IPPROTO_ICMPV6: return "icmp"
        default: return "proto\(proto)"
        }
    }
}
