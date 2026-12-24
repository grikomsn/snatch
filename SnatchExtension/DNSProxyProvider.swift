import Foundation
import Network
import NetworkExtension
import os.log

final class DNSProxyProvider: NEDNSProxyProvider {
    private let logger = Logger(subsystem: SharedConstants.extensionBundleID, category: "dns")
    private let workQueue = DispatchQueue(label: "dev.drcmda.snatch.dns.work", attributes: .concurrent)
    private let pathQueue = DispatchQueue(label: "dev.drcmda.snatch.dns.path")
    /// Bounds concurrent upstream queries (tasks + NWConnections) so a query
    /// flood cannot exhaust extension resources. Released in finishQuery.
    private let upstreamLimiter = UpstreamQueryLimiter(limit: SharedConstants.maxConcurrentUpstreamDNS)

    private let sessionLock = NSLock()
    private var _dohSession: URLSession?
    private var lastSessionResetAt: CFAbsoluteTime = 0
    private var pathMonitor: NWPathMonitor?
    private var lastInterfaceSignature: String?

    private static func makeDoHSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 3.0
        cfg.timeoutIntervalForResource = 4.0
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.httpMaximumConnectionsPerHost = 16
        return URLSession(configuration: cfg)
    }

    private func currentDoHSession() -> URLSession {
        sessionLock.lock()
        defer { sessionLock.unlock() }
        if let existing = _dohSession {
            return existing
        }
        let created = Self.makeDoHSession()
        _dohSession = created
        return created
    }

    /// Drops pooled HTTP/2 keep-alive connections (e.g. after WireGuard utun up/down)
    /// so DoH immediately re-dials over the active route instead of hanging on sockets
    /// bound to the previous interface.
    private func resetDoHSession(minInterval: TimeInterval = 0) -> URLSession {
        sessionLock.lock()
        let now = CFAbsoluteTimeGetCurrent()
        if minInterval > 0, let existing = _dohSession, (now - lastSessionResetAt) < minInterval {
            sessionLock.unlock()
            return existing
        }
        let old = _dohSession
        let fresh = Self.makeDoHSession()
        _dohSession = fresh
        lastSessionResetAt = now
        sessionLock.unlock()
        old?.invalidateAndCancel()
        return fresh
    }

    override func startProxy(options: [String: Any]? = nil, completionHandler: @escaping (Error?) -> Void) {
        logger.info("Snatch DNSProxyProvider started")
        startPathMonitor()
        ExtensionCore.shared.setDNSProxyRunning(true)
        completionHandler(nil)
    }

    override func stopProxy(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        logger.info("Snatch DNSProxyProvider stopping (reason=\(reason.rawValue))")
        stopPathMonitor()
        sessionLock.lock()
        let old = _dohSession
        _dohSession = nil
        sessionLock.unlock()
        old?.invalidateAndCancel()
        ExtensionCore.shared.setDNSProxyRunning(false)
        completionHandler()
    }

    private func startPathMonitor() {
        stopPathMonitor()
        let monitor = NWPathMonitor()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let sig = path.availableInterfaces.map { "\($0.name):\($0.index)" }.sorted().joined(separator: ",")
                + "|status=\(path.status)"
            self.sessionLock.lock()
            let previous = self.lastInterfaceSignature
            self.lastInterfaceSignature = sig
            self.sessionLock.unlock()
            if let previous, previous != sig {
                self.logger.info("Network path changed; resetting DoH session pool")
                _ = self.resetDoHSession()
            }
        }
        sessionLock.lock()
        pathMonitor = monitor
        sessionLock.unlock()
        monitor.start(queue: pathQueue)
    }

    private func stopPathMonitor() {
        sessionLock.lock()
        let monitor = pathMonitor
        pathMonitor = nil
        lastInterfaceSignature = nil
        sessionLock.unlock()
        monitor?.cancel()
    }

    override func handleNewFlow(_ flow: NEAppProxyFlow) -> Bool {
        if let udpFlow = flow as? NEAppProxyUDPFlow {
            handleUDPFlow(udpFlow)
            return true
        }
        if let tcpFlow = flow as? NEAppProxyTCPFlow {
            handleTCPFlow(tcpFlow)
            return true
        }
        return false
    }

    // MARK: - UDP DNS Flow

    private func handleUDPFlow(_ flow: NEAppProxyUDPFlow) {
        let process = ProcessInspector.inspect(auditTokenData: flow.metaData.sourceAppAuditToken)
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            if let error {
                self?.logger.error("Failed to open UDP DNS flow: \(error.localizedDescription, privacy: .public)")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self?.readNextUDPDatagrams(from: flow, process: process)
        }
    }

    private func readNextUDPDatagrams(from flow: NEAppProxyUDPFlow, process: ProcessIdentity) {
        flow.readDatagrams { [weak self] (datagrams: [(Data, Network.NWEndpoint)]?, error: Error?) in
            guard let self else { return }
            if let error {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let datagrams, !datagrams.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            let group = DispatchGroup()
            for (queryData, remoteEndpoint) in datagrams {
                group.enter()
                self.resolveQuery(
                    queryData,
                    originalEndpoint: remoteEndpoint,
                    process: process
                ) { responseData in
                    if let responseData {
                        flow.writeDatagrams([(responseData, remoteEndpoint)]) { _ in
                            group.leave()
                        }
                    } else {
                        group.leave()
                    }
                }
            }

            group.notify(queue: self.workQueue) { [weak self] in
                self?.readNextUDPDatagrams(from: flow, process: process)
            }
        }
    }

    // MARK: - TCP DNS Flow (RFC 1035 2-byte length prefix)

    private func handleTCPFlow(_ flow: NEAppProxyTCPFlow) {
        let process = ProcessInspector.inspect(auditTokenData: flow.metaData.sourceAppAuditToken)
        let remoteEndpoint = flow.remoteFlowEndpoint
        flow.open(withLocalFlowEndpoint: nil) { [weak self] error in
            if let error {
                self?.logger.error("Failed to open TCP DNS flow: \(error.localizedDescription, privacy: .public)")
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            self?.readNextTCPMessage(from: flow, buffer: Data(), remoteEndpoint: remoteEndpoint, process: process)
        }
    }

    private func readNextTCPMessage(
        from flow: NEAppProxyTCPFlow,
        buffer: Data,
        remoteEndpoint: Network.NWEndpoint,
        process: ProcessIdentity
    ) {
        // Drain first: pipelined clients may already have sent several complete
        // messages in one segment. Answering buffered messages only after the
        // next readData would stall until the client sends something else.
        if let (queryData, remaining) = DNSMessageFramer.nextMessage(in: buffer) {
            resolveQuery(queryData, originalEndpoint: remoteEndpoint, process: process) { [weak self] responseData in
                guard let self else { return }
                guard let responseData else {
                    flow.closeReadWithError(nil)
                    flow.closeWriteWithError(nil)
                    return
                }
                var framed = Data(capacity: 2 + responseData.count)
                framed.append(UInt8((responseData.count >> 8) & 0xFF))
                framed.append(UInt8(responseData.count & 0xFF))
                framed.append(responseData)

                flow.write(framed) { writeError in
                    if let writeError {
                        flow.closeReadWithError(writeError)
                        flow.closeWriteWithError(writeError)
                        return
                    }
                    self.readNextTCPMessage(from: flow, buffer: remaining, remoteEndpoint: remoteEndpoint, process: process)
                }
            }
            return
        }

        flow.readData { [weak self] chunk, error in
            guard let self else { return }
            if let error {
                flow.closeReadWithError(error)
                flow.closeWriteWithError(error)
                return
            }
            guard let chunk, !chunk.isEmpty else {
                flow.closeReadWithError(nil)
                flow.closeWriteWithError(nil)
                return
            }

            var accumulated = buffer
            accumulated.append(chunk)
            self.readNextTCPMessage(from: flow, buffer: accumulated, remoteEndpoint: remoteEndpoint, process: process)
        }
    }

    // MARK: - Query Routing (Blocklist -> Local Bypass -> DoH / DoT)

    private func resolveQuery(
        _ queryData: Data,
        originalEndpoint: Network.NWEndpoint,
        process: ProcessIdentity,
        completion: @escaping (Data?) -> Void
    ) {
        let start = CFAbsoluteTimeGetCurrent()
        let question = DNSWireParser.parseQuestion(from: queryData)
        let domain = question?.domain ?? "<unknown>"
        let qtype = question?.qtypeName ?? "?"
        let metrics = DNSDomainMetrics.analyze(domain)
        let queryBytes = queryData.count
        let (dnsConfig, blockReason) = ExtensionCore.shared.dnsConfigAndBlockReason(for: question?.domain)

        // 0. NextDNS DoH bootstrap. Answered ahead of the blocklists and the upstream limiter:
        // every in-flight DoH query may be waiting on this lookup, so it must never be refused.
        if let bootstrap = NextDNSProfile.bootstrapResponse(for: queryData, domain: domain, dns: dnsConfig) {
            ExtensionCore.shared.recordDNS(DNSLogEntry(
                domain: domain,
                queryType: qtype,
                process: process,
                action: "local_passthrough",
                rcode: "NOERROR",
                upstream: "nextdns_bootstrap",
                resolvedIPs: DNSWireParser.parseAnswerIPs(from: bootstrap).map(\.ip),
                latencyMs: (CFAbsoluteTimeGetCurrent() - start) * 1000.0,
                queryBytes: queryBytes,
                responseBytes: bootstrap.count,
                subdomainEntropy: metrics.subdomainEntropy,
                maxLabelLength: metrics.maxLabelLength,
                labelCount: metrics.labelCount
            ))
            completion(bootstrap)
            return
        }

        // 1. Check DNS blocklist (manual + subscribed lists, respecting allowlist)
        if let blockReason {
            let blocked = DNSWireParser.synthesizeBlockedResponse(for: queryData)
            let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
            ExtensionCore.shared.recordDNS(DNSLogEntry(
                domain: domain,
                queryType: qtype,
                process: process,
                action: "blocked",
                rcode: "NXDOMAIN",
                upstream: blockReason,
                resolvedIPs: [],
                latencyMs: latencyMs,
                queryBytes: queryBytes,
                responseBytes: blocked?.count,
                subdomainEntropy: metrics.subdomainEntropy,
                maxLabelLength: metrics.maxLabelLength,
                labelCount: metrics.labelCount
            ))
            completion(blocked)
            return
        }

        // Bound concurrent upstream work (all paths below funnel through
        // finishQuery, which releases). Blocked queries above never acquire.
        guard upstreamLimiter.acquire() else {
            let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
            ExtensionCore.shared.recordDNS(DNSLogEntry(
                domain: domain,
                queryType: qtype,
                process: process,
                action: "error",
                rcode: "SERVFAIL",
                upstream: "upstream_limit_exceeded",
                resolvedIPs: [],
                latencyMs: latencyMs,
                queryBytes: queryBytes,
                subdomainEntropy: metrics.subdomainEntropy,
                maxLabelLength: metrics.maxLabelLength,
                labelCount: metrics.labelCount
            ))
            completion(nil)
            return
        }

        // 2. Local / LAN / Tailscale MagicDNS (*.ts.net, single-label) passthrough or system mode.
        // Note: Do NOT bypass by destination resolver IP (e.g. 100.100.100.100): when Tailscale
        // DNS is enabled, macOS sends ALL queries (including public domains) to 100.100.100.100.
        // Passing public domains to Tailscale IPNExtension both leaks DNS outside WireGuard and
        // fails if IPNExtension's en0-bound upstream socket is unreachable.
        // Split DNS domains set by the tailnet admin are the exception. They pass through only
        // when macOS already chose Tailscale's resolver, so they never reach another plain one.
        let isTailscaleResolver = Self.isTailscaleMagicDNSEndpoint(originalEndpoint)
        if !dnsConfig.enabled
            || dnsConfig.upstreamMode == .system
            || (question != nil && RuleEngine.isLocalBypassDomain(question!.domain, bypassSuffixes: dnsConfig.bypassLocalDomains))
            || (isTailscaleResolver && ExtensionCore.shared.shouldUseTailscaleSplitDNS(for: domain)) {
            // When native WireGuard (PacketTunnelProvider) is active in this same System Extension
            // process, macOS NECP denies NWConnection access to Tailscale's utun (100.100.100.100 /
            // fd7a:115c:a1e0::53). Answer Tailscale MagicDNS directly from the synced peer map
            // in <0.1ms without hitting NECP denial.
            if isTailscaleResolver && ExtensionCore.shared.isNativeVPNRunning,
               let synth = ExtensionCore.shared.synthesizeTailscaleMagicDNS(for: queryData) {
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: "local_passthrough",
                    upstream: synth.upstream,
                    start: start,
                    queryBytes: queryBytes,
                    metrics: metrics,
                    responseData: synth.response,
                    completion: completion
                )
                return
            }

            forwardPlainUDP(queryData, to: originalEndpoint) { responseData in
                if responseData == nil && isTailscaleResolver,
                   let synth = ExtensionCore.shared.synthesizeTailscaleMagicDNS(for: queryData) {
                    self.finishQuery(
                        domain: domain,
                        qtype: qtype,
                        process: process,
                        action: "local_passthrough",
                        upstream: synth.upstream,
                        start: start,
                        queryBytes: queryBytes,
                        metrics: metrics,
                        responseData: synth.response,
                        completion: completion
                    )
                    return
                }
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: "local_passthrough",
                    upstream: originalEndpoint.debugDescription,
                    start: start,
                    queryBytes: queryBytes,
                    metrics: metrics,
                    responseData: responseData,
                    completion: completion
                )
            }
            return
        }

        // 3. Encrypted DNS upstream (DoH or DoT)
        switch dnsConfig.upstreamMode {
        case .doh:
            forwardDoH(queryData, urlString: dnsConfig.dohURL) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: responseData != nil ? "forwarded" : "error",
                    upstream: dnsConfig.dohURL,
                    start: start,
                    queryBytes: queryBytes,
                    metrics: metrics,
                    responseData: responseData,
                    completion: completion
                )
            }

        case .dot:
            forwardDoT(
                queryData,
                host: dnsConfig.dotHost,
                port: dnsConfig.dotPort,
                serverName: dnsConfig.dotServerName
            ) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: responseData != nil ? "forwarded" : "error",
                    upstream: "tls://\(dnsConfig.dotHost):\(dnsConfig.dotPort)",
                    start: start,
                    queryBytes: queryBytes,
                    metrics: metrics,
                    responseData: responseData,
                    completion: completion
                )
            }

        case .system:
            forwardPlainUDP(queryData, to: originalEndpoint) { responseData in
                self.finishQuery(
                    domain: domain,
                    qtype: qtype,
                    process: process,
                    action: "local_passthrough",
                    upstream: originalEndpoint.debugDescription,
                    start: start,
                    queryBytes: queryBytes,
                    metrics: metrics,
                    responseData: responseData,
                    completion: completion
                )
            }
        }
    }

    private func finishQuery(
        domain: String,
        qtype: String,
        process: ProcessIdentity,
        action: String,
        upstream: String,
        start: CFAbsoluteTime,
        queryBytes: Int,
        metrics: DNSDomainMetrics,
        responseData: Data?,
        completion: @escaping (Data?) -> Void
    ) {
        // Every acquired upstream query funnels through here exactly once.
        upstreamLimiter.release()
        let latencyMs = (CFAbsoluteTimeGetCurrent() - start) * 1000.0
        var resolvedIPs: [String] = []
        var cnames: [String] = []
        var minTTL: UInt32?
        var rcodeName: String?

        if let responseData, let parsed = DNSWireParser.parseResponse(from: responseData) {
            rcodeName = parsed.rcodeName
            cnames = parsed.cnames
            minTTL = parsed.minTTL
            for ans in parsed.answers {
                resolvedIPs.append(ans.ip)
                ExtensionCore.shared.recordDNSResolution(domain: ans.domain, ip: ans.ip, ttl: ans.ttl)
            }
        } else if responseData == nil {
            rcodeName = "TIMEOUT"
        }

        ExtensionCore.shared.recordDNS(DNSLogEntry(
            domain: domain,
            queryType: qtype,
            process: process,
            action: action,
            rcode: rcodeName,
            upstream: upstream,
            resolvedIPs: resolvedIPs,
            cnames: cnames.isEmpty ? nil : cnames,
            minTTL: minTTL,
            latencyMs: latencyMs,
            queryBytes: queryBytes,
            responseBytes: responseData?.count,
            subdomainEntropy: metrics.subdomainEntropy,
            maxLabelLength: metrics.maxLabelLength,
            labelCount: metrics.labelCount
        ))
        completion(responseData)
    }

    // MARK: - Transports

    private func forwardDoH(
        _ queryData: Data,
        urlString: String,
        allowRetry: Bool = true,
        sessionOverride: URLSession? = nil,
        completion: @escaping (Data?) -> Void
    ) {
        guard let url = URL(string: urlString) else {
            completion(nil)
            return
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/dns-message", forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message", forHTTPHeaderField: "Accept")
        request.httpBody = queryData

        let session = sessionOverride ?? currentDoHSession()
        let task = session.dataTask(with: request) { [weak self] data, response, error in
            if error != nil {
                if allowRetry, let self {
                    let fresh = self.resetDoHSession(minInterval: 1.5)
                    self.forwardDoH(queryData, urlString: urlString, allowRetry: false, sessionOverride: fresh, completion: completion)
                    return
                }
                completion(nil)
                return
            }
            if let http = response as? HTTPURLResponse, http.statusCode == 200, let data, !data.isEmpty {
                completion(data)
            } else {
                completion(nil)
            }
        }
        task.resume()
    }

    private func forwardDoT(
        _ queryData: Data,
        host: String,
        port: UInt16,
        serverName: String,
        completion: @escaping (Data?) -> Void
    ) {
        guard let nwPort = Network.NWEndpoint.Port(rawValue: port) else {
            completion(nil)
            return
        }

        let tlsOptions = NWProtocolTLS.Options()
        sec_protocol_options_set_tls_server_name(tlsOptions.securityProtocolOptions, serverName)
        let params = NWParameters(tls: tlsOptions)
        let connection = NWConnection(host: Network.NWEndpoint.Host(host), port: nwPort, using: params)

        let lock = NSLock()
        var completed = false
        let finishOnce: (Data?) -> Void = { data in
            lock.lock()
            guard !completed else {
                lock.unlock()
                return
            }
            completed = true
            lock.unlock()
            connection.cancel()
            completion(data)
        }

        workQueue.asyncAfter(deadline: .now() + 5.0) {
            finishOnce(nil)
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                var framed = Data(capacity: 2 + queryData.count)
                framed.append(UInt8((queryData.count >> 8) & 0xFF))
                framed.append(UInt8(queryData.count & 0xFF))
                framed.append(queryData)

                connection.send(content: framed, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        finishOnce(nil)
                        return
                    }
                    // Read 2-byte DNS length header
                    connection.receive(minimumIncompleteLength: 2, maximumLength: 2) { lenData, _, _, err in
                        guard err == nil, let lenData, lenData.count == 2 else {
                            finishOnce(nil)
                            return
                        }
                        let respLen = (Int(lenData[0]) << 8) | Int(lenData[1])
                        guard respLen > 0 && respLen <= 65535 else {
                            finishOnce(nil)
                            return
                        }
                        connection.receive(minimumIncompleteLength: respLen, maximumLength: respLen) { body, _, _, bodyErr in
                            guard bodyErr == nil, let body, body.count == respLen else {
                                finishOnce(nil)
                                return
                            }
                            finishOnce(body)
                        }
                    }
                })
            case .failed, .cancelled:
                finishOnce(nil)
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }

    private static func isTailscaleMagicDNSEndpoint(_ endpoint: Network.NWEndpoint) -> Bool {
        if case let .hostPort(host, _) = endpoint {
            switch host {
            case .ipv4(let addr):
                return DNSWireParser.isTailscaleMagicDNSAddress(addr.debugDescription)
            case .ipv6(let addr):
                return DNSWireParser.isTailscaleMagicDNSAddress(addr.debugDescription)
            case .name(let name, _):
                return DNSWireParser.isTailscaleMagicDNSAddress(name)
            @unknown default:
                return false
            }
        }
        return false
    }

    private func forwardPlainUDP(
        _ queryData: Data,
        to endpoint: Network.NWEndpoint,
        completion: @escaping (Data?) -> Void
    ) {
        let connection = NWConnection(to: endpoint, using: .udp)
        let lock = NSLock()
        var completed = false
        let finishOnce: (Data?) -> Void = { data in
            lock.lock()
            guard !completed else {
                lock.unlock()
                return
            }
            completed = true
            lock.unlock()
            connection.cancel()
            completion(data)
        }

        workQueue.asyncAfter(deadline: .now() + 4.0) {
            finishOnce(nil)
        }

        connection.stateUpdateHandler = { state in
            switch state {
            case .ready:
                connection.send(content: queryData, completion: .contentProcessed { sendErr in
                    if sendErr != nil {
                        finishOnce(nil)
                        return
                    }
                    connection.receiveMessage { data, _, _, err in
                        guard err == nil, let data, !data.isEmpty else {
                            finishOnce(nil)
                            return
                        }
                        finishOnce(data)
                    }
                })
            case .waiting:
                // Fail fast when macOS NECP policy denies the utun path instead of stalling 4s.
                if connection.currentPath?.status == .unsatisfied {
                    finishOnce(nil)
                }
            case .failed, .cancelled:
                finishOnce(nil)
            default:
                break
            }
        }
        connection.start(queue: workQueue)
    }
}
