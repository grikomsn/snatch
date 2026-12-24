import Foundation

public protocol SnatchControlDelegate: AnyObject {
    func mcpGetStatus() -> [String: Any]
    func mcpListPending() -> [PendingFlow]
    func mcpListRules() -> [FirewallRule]
    func mcpRecentConnections(limit: Int, processFilter: String?, hostFilter: String?, actionFilter: String?) -> [ConnectionEvent]
    func mcpRecentDNS(limit: Int, domainFilter: String?, actionFilter: String?) -> [DNSLogEntry]
    func mcpDecideFlow(_ decision: FlowDecision) throws -> [String: Any]
    func mcpDecideBatch(_ decisions: [FlowDecision]) throws -> [String: Any]
    func mcpAddRule(_ rule: FirewallRule) throws -> FirewallRule
    func mcpRemoveRule(id: UUID) throws -> Bool
    func mcpSetDNSBlock(domain: String, blocked: Bool) -> [String]
    func mcpSetDNSUpstream(mode: DNSUpstreamMode, dohURL: String?, dotHost: String?, dotServerName: String?, dotPort: UInt16?) -> DNSConfig
    func mcpSetMode(_ mode: FirewallMode) throws -> SnatchConfig
    func mcpReloadRules() -> [String: Any]
    func mcpSetVPN(enabled: Bool, profile: String?) throws -> [String: Any]
    func mcpImportVPNConfig(path: String, entry: String?, name: String?, activate: Bool, importAll: Bool) throws -> [String: Any]
    func mcpRemoveVPNConfig(profile: String) throws -> [String: Any]
    func mcpDNSSubscriptions(action: String, id: String?, name: String?, url: String?) throws -> [String: Any]

    // Persistent SQLite telemetry & security-sweep tools
    func mcpQueryConnections(_ filter: ConnectionQueryFilter) -> [ConnectionEvent]
    func mcpQueryDNS(_ filter: DNSQueryFilter) -> [DNSLogEntry]
    func mcpTrafficSummary(_ query: TrafficSummaryQuery) -> [[String: Any]]
    func mcpDetectAnomalies(_ query: AnomalyQuery) -> [String: Any]
    func mcpProcessTimeline(process: String?, pid: Int32?, since: Date, until: Date, limit: Int) -> [String: Any]
    func mcpActiveConnections(processFilter: String?, hostFilter: String?, limit: Int) -> [ActiveFlowSnapshot]
    func mcpListeningSockets(includeLoopback: Bool) -> [ListeningSocketInfo]
    func mcpBaselineLookup(process: String?, host: String?, limit: Int) -> [[String: Any]]
    func mcpTelemetryStats() -> TelemetryDBStats?
    func mcpSecuritySweep(windowHours: Double, minExfilBytes: Int64, minBeaconHits: Int) -> [String: Any]
}

public extension SnatchControlDelegate {
    func mcpQueryConnections(_ filter: ConnectionQueryFilter) -> [ConnectionEvent] {
        mcpRecentConnections(limit: filter.limit, processFilter: filter.process, hostFilter: filter.host ?? filter.domain, actionFilter: filter.action)
    }
    func mcpQueryDNS(_ filter: DNSQueryFilter) -> [DNSLogEntry] {
        mcpRecentDNS(limit: filter.limit, domainFilter: filter.domain, actionFilter: filter.action)
    }
    func mcpTrafficSummary(_ query: TrafficSummaryQuery) -> [[String: Any]] { [] }
    func mcpDetectAnomalies(_ query: AnomalyQuery) -> [String: Any] { ["total_findings": 0, "findings": [:]] }
    func mcpProcessTimeline(process: String?, pid: Int32?, since: Date, until: Date, limit: Int) -> [String: Any] { [:] }
    func mcpActiveConnections(processFilter: String?, hostFilter: String?, limit: Int) -> [ActiveFlowSnapshot] { [] }
    func mcpListeningSockets(includeLoopback: Bool) -> [ListeningSocketInfo] {
        ProcessInspector.inspectListeningSockets(includeLoopback: includeLoopback)
    }
    func mcpBaselineLookup(process: String?, host: String?, limit: Int) -> [[String: Any]] { [] }
    func mcpTelemetryStats() -> TelemetryDBStats? { nil }
    func mcpSecuritySweep(windowHours: Double, minExfilBytes: Int64, minBeaconHits: Int) -> [String: Any] { [:] }
}

public final class MCPHandler {
    public weak var delegate: SnatchControlDelegate?

    public init(delegate: SnatchControlDelegate? = nil) {
        self.delegate = delegate
    }

    /// Processes a single JSON-RPC 2.0 request payload. Returns nil for notifications (no `id`).
    public func handleJSONRPC(_ data: Data) -> Data? {
        guard let rawObj = try? JSONSerialization.jsonObject(with: data),
              let req = rawObj as? [String: Any] else {
            return encodeJSON(errorResponse(id: NSNull(), code: -32700, message: "Parse error"))
        }

        let id = req["id"]
        guard let method = req["method"] as? String else {
            guard let id else { return nil }
            return encodeJSON(errorResponse(id: id, code: -32600, message: "Invalid Request: missing method"))
        }

        // Notifications have no id and require no JSON-RPC response body
        if id == nil {
            return nil
        }

        let params = req["params"] as? [String: Any] ?? [:]

        switch method {
        case "initialize":
            let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String ?? "0.6.0"
            let result: [String: Any] = [
                "protocolVersion": "2025-03-26",
                "capabilities": [
                    "tools": [
                        "listChanged": false
                    ]
                ],
                "serverInfo": [
                    "name": "snatch",
                    "version": version
                ],
                "instructions": Self.serverInstructions()
            ]
            return encodeJSON(successResponse(id: id!, result: result))

        case "ping":
            return encodeJSON(successResponse(id: id!, result: [:]))

        case "tools/list":
            return encodeJSON(successResponse(id: id!, result: ["tools": Self.toolDefinitions]))

        case "tools/call":
            guard let toolName = params["name"] as? String else {
                return encodeJSON(errorResponse(id: id!, code: -32602, message: "Missing tool name"))
            }
            let args = params["arguments"] as? [String: Any] ?? [:]
            let toolResult = executeTool(name: toolName, args: args)
            return encodeJSON(successResponse(id: id!, result: toolResult))

        default:
            return encodeJSON(errorResponse(id: id!, code: -32601, message: "Method not found: \(method)"))
        }
    }

    // MARK: - Tool Dispatch

    private func executeTool(name: String, args: [String: Any]) -> [String: Any] {
        guard let delegate else {
            return toolError("Snatch control backend not connected")
        }

        do {
            switch name {
            case "snatch_status":
                return toolJSON(delegate.mcpGetStatus())

            case "snatch_list_pending":
                let pending = delegate.mcpListPending()
                struct Resp: Encodable { let pending: [PendingFlow]; let count: Int }
                return toolEncodable(Resp(pending: pending, count: pending.count))

            case "snatch_list_rules":
                var rules = delegate.mcpListRules()
                if let procFilter = (args["process"] as? String)?.lowercased(), !procFilter.isEmpty {
                    rules = rules.filter {
                        ($0.process.signingID?.lowercased().contains(procFilter) ?? false)
                            || ($0.process.path?.lowercased().contains(procFilter) ?? false)
                            || ($0.process.pathPrefix?.lowercased().contains(procFilter) ?? false)
                    }
                }
                if let hostFilter = (args["host"] as? String)?.lowercased(), !hostFilter.isEmpty {
                    rules = rules.filter {
                        ($0.host.domain?.lowercased().contains(hostFilter) ?? false)
                            || ($0.host.ip?.lowercased().contains(hostFilter) ?? false)
                            || ($0.host.cidr?.lowercased().contains(hostFilter) ?? false)
                    }
                }
                if let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) {
                    rules = rules.filter { $0.action == action }
                }
                struct Resp: Encodable { let rules: [FirewallRule]; let count: Int }
                return toolEncodable(Resp(rules: rules, count: rules.count))

            case "snatch_recent_connections":
                let limit = min(max(args["limit"] as? Int ?? 50, 1), 500)
                let events = delegate.mcpRecentConnections(
                    limit: limit,
                    processFilter: args["process"] as? String,
                    hostFilter: args["host"] as? String,
                    actionFilter: args["action"] as? String
                )
                struct Resp: Encodable { let connections: [ConnectionEvent]; let count: Int }
                return toolEncodable(Resp(connections: events, count: events.count))

            case "snatch_recent_dns":
                let limit = min(max(args["limit"] as? Int ?? 50, 1), 500)
                let entries = delegate.mcpRecentDNS(
                    limit: limit,
                    domainFilter: args["domain"] as? String,
                    actionFilter: args["action"] as? String
                )
                struct Resp: Encodable { let queries: [DNSLogEntry]; let count: Int }
                return toolEncodable(Resp(queries: entries, count: entries.count))

            case "snatch_query_connections":
                let (since, until) = parseTimeWindow(args: args, defaultHours: nil)
                let filter = ConnectionQueryFilter(
                    since: since,
                    until: until,
                    process: nonEmptyString(args["process"]),
                    signingID: nonEmptyString(args["signing_id"]),
                    teamID: nonEmptyString(args["team_id"]),
                    host: nonEmptyString(args["host"]),
                    domain: nonEmptyString(args["domain"]),
                    ip: nonEmptyString(args["ip"]),
                    port: parseUInt16(args["port"]),
                    networkProtocol: nonEmptyString(args["protocol"]),
                    direction: nonEmptyString(args["direction"]),
                    action: nonEmptyString(args["action"]),
                    reason: nonEmptyString(args["reason"]),
                    ja4: nonEmptyString(args["ja4"]),
                    minBytesOut: parseInt64(args["min_bytes_out"]),
                    minBytesIn: parseInt64(args["min_bytes_in"]),
                    rawIPOnly: (args["raw_ip_only"] as? Bool) ?? false,
                    suspiciousOnly: (args["suspicious_only"] as? Bool) ?? false,
                    sortBy: nonEmptyString(args["sort_by"]) ?? "timestamp",
                    limit: args["limit"] as? Int ?? 100,
                    offset: args["offset"] as? Int ?? 0
                )
                let events = delegate.mcpQueryConnections(filter)
                let compact = (args["compact"] as? Bool) ?? false
                if compact {
                    let iso = ISO8601DateFormatter()
                    let rows: [[String: Any]] = events.map { e in
                        var row: [String: Any] = [
                            "ts": iso.string(from: e.timestamp),
                            "proc": e.process.name,
                            "path": e.process.path,
                            "dir": e.direction,
                            "target": "\(e.remoteHostname ?? e.remoteIP):\(e.remotePort)",
                            "ip": e.remoteIP,
                            "proto": e.networkProtocol,
                            "action": e.action,
                            "bytes_out": e.bytesOut,
                            "bytes_in": e.bytesIn
                        ]
                        if let sig = e.process.signingID { row["sig"] = sig }
                        if let dur = e.durationMs { row["duration_ms"] = dur }
                        if let r = e.reason { row["reason"] = r }
                        if let ja4 = e.ja4 { row["ja4"] = ja4 }
                        if let m = e.httpMethod, let p = e.httpPath { row["http"] = "\(m) \(p)" }
                        if let hint = e.protocolHint { row["hint"] = hint }
                        if let dc = e.dnsCorrelated { row["dns_corr"] = dc }
                        return row
                    }
                    return toolJSON(["connections": rows, "count": rows.count, "offset": filter.offset])
                }
                struct Resp: Encodable { let connections: [ConnectionEvent]; let count: Int; let offset: Int }
                return toolEncodable(Resp(connections: events, count: events.count, offset: filter.offset))

            case "snatch_query_dns":
                let (since, until) = parseTimeWindow(args: args, defaultHours: nil)
                let filter = DNSQueryFilter(
                    since: since,
                    until: until,
                    domain: nonEmptyString(args["domain"]),
                    process: nonEmptyString(args["process"]),
                    qtype: nonEmptyString(args["qtype"]),
                    rcode: nonEmptyString(args["rcode"]),
                    action: nonEmptyString(args["action"]),
                    minEntropy: parseDouble(args["min_entropy"]),
                    minLabelLength: args["min_label_length"] as? Int,
                    nxdomainOnly: (args["nxdomain_only"] as? Bool) ?? false,
                    limit: args["limit"] as? Int ?? 100,
                    offset: args["offset"] as? Int ?? 0
                )
                let entries = delegate.mcpQueryDNS(filter)
                struct Resp: Encodable { let queries: [DNSLogEntry]; let count: Int; let offset: Int }
                return toolEncodable(Resp(queries: entries, count: entries.count, offset: filter.offset))

            case "snatch_traffic_summary":
                let (sinceOpt, untilOpt) = parseTimeWindow(args: args, defaultHours: 24)
                let query = TrafficSummaryQuery(
                    since: sinceOpt ?? Date().addingTimeInterval(-86_400),
                    until: untilOpt ?? Date(),
                    groupBy: nonEmptyString(args["group_by"]) ?? "process",
                    process: nonEmptyString(args["process"]),
                    domain: nonEmptyString(args["domain"]),
                    action: nonEmptyString(args["action"]),
                    direction: nonEmptyString(args["direction"]),
                    sortBy: nonEmptyString(args["sort_by"]) ?? "total_bytes",
                    limit: args["limit"] as? Int ?? 50
                )
                let rows = delegate.mcpTrafficSummary(query)
                let iso = ISO8601DateFormatter()
                return toolJSON([
                    "group_by": query.groupBy,
                    "since": iso.string(from: query.since),
                    "until": iso.string(from: query.until),
                    "count": rows.count,
                    "rows": rows
                ])

            case "snatch_anomalies":
                let (sinceOpt, untilOpt) = parseTimeWindow(args: args, defaultHours: 24)
                var cats: Set<String>?
                if let rawCats = args["categories"] as? [String], !rawCats.isEmpty {
                    cats = Set(rawCats.map { $0.lowercased() })
                }
                let query = AnomalyQuery(
                    since: sinceOpt ?? Date().addingTimeInterval(-86_400),
                    until: untilOpt ?? Date(),
                    categories: cats,
                    minExfilBytes: parseInt64(args["min_exfil_bytes"]) ?? (5 * 1024 * 1024),
                    minBeaconHits: args["min_beacon_hits"] as? Int ?? 6,
                    limitPerCategory: args["limit_per_category"] as? Int ?? 25
                )
                return toolJSON(delegate.mcpDetectAnomalies(query))

            case "snatch_process_timeline":
                let proc = nonEmptyString(args["process"])
                let pid = (args["pid"] as? Int).map { Int32($0) }
                guard proc != nil || pid != nil else {
                    return toolError("Provide at least one of 'process' or 'pid'")
                }
                let (sinceOpt, untilOpt) = parseTimeWindow(args: args, defaultHours: 24)
                let limit = args["limit"] as? Int ?? 100
                return toolJSON(delegate.mcpProcessTimeline(
                    process: proc,
                    pid: pid,
                    since: sinceOpt ?? Date().addingTimeInterval(-86_400),
                    until: untilOpt ?? Date(),
                    limit: limit
                ))

            case "snatch_active_connections":
                let limit = min(max(args["limit"] as? Int ?? 100, 1), 500)
                let active = delegate.mcpActiveConnections(
                    processFilter: nonEmptyString(args["process"]),
                    hostFilter: nonEmptyString(args["host"]),
                    limit: limit
                )
                struct Resp: Encodable { let active_connections: [ActiveFlowSnapshot]; let count: Int }
                return toolEncodable(Resp(active_connections: active, count: active.count))

            case "snatch_listening_sockets":
                let includeLoopback = (args["include_loopback"] as? Bool) ?? false
                let sockets = delegate.mcpListeningSockets(includeLoopback: includeLoopback)
                struct Resp: Encodable { let sockets: [ListeningSocketInfo]; let count: Int }
                return toolEncodable(Resp(sockets: sockets, count: sockets.count))

            case "snatch_baseline_lookup":
                let proc = nonEmptyString(args["process"])
                let host = nonEmptyString(args["host"]) ?? nonEmptyString(args["domain"])
                let limit = args["limit"] as? Int ?? 50
                let entries = delegate.mcpBaselineLookup(process: proc, host: host, limit: limit)
                return toolJSON([
                    "seen_before": !entries.isEmpty,
                    "count": entries.count,
                    "baselines": entries
                ])

            case "snatch_telemetry_stats":
                guard let stats = delegate.mcpTelemetryStats() else {
                    return toolError("Telemetry database not initialized")
                }
                return toolEncodable(stats)

            case "snatch_security_sweep":
                let hours = parseDouble(args["window_hours"]) ?? 24.0
                let minExfil = parseInt64(args["min_exfil_bytes"]) ?? (5 * 1024 * 1024)
                let minBeacon = args["min_beacon_hits"] as? Int ?? 6
                return toolJSON(delegate.mcpSecuritySweep(
                    windowHours: max(0.25, min(hours, 24.0 * 365.0)),
                    minExfilBytes: minExfil,
                    minBeaconHits: minBeacon
                ))

            case "snatch_inspect_process":
                guard let path = args["path"] as? String, !path.isEmpty else {
                    return toolError("Missing required parameter 'path'")
                }
                let result = ProcessInspector.inspectBinaryOnDisk(path: path)
                return toolEncodable(result)

            case "snatch_decide_flow":
                guard let pendingID = args["id"] as? String, !pendingID.isEmpty else {
                    return toolError("Missing required parameter 'id'")
                }
                guard let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                    return toolError("Invalid 'action' (must be 'allow' or 'deny')")
                }
                let remember = RulePersistence(rawValue: args["remember"] as? String ?? "once") ?? .once
                let hostScope = HostScope(rawValue: args["host_scope"] as? String ?? "exact") ?? .exact
                let portScope = PortScope(rawValue: args["port_scope"] as? String ?? "exact") ?? .exact
                let reason = args["reason"] as? String

                let decision = FlowDecision(
                    pendingID: pendingID,
                    action: action,
                    remember: remember,
                    hostScope: hostScope,
                    portScope: portScope,
                    reason: reason,
                    decidedBy: "pine"
                )
                let outcome = try delegate.mcpDecideFlow(decision)
                return toolJSON(outcome)

            case "snatch_decide_batch":
                guard let items = args["decisions"] as? [[String: Any]], !items.isEmpty else {
                    return toolError("Missing required non-empty 'decisions' array")
                }
                guard items.count <= SharedConstants.maxDecideBatchItems else {
                    return toolError("Batch too large: \(items.count) decisions (max \(SharedConstants.maxDecideBatchItems) per call)")
                }
                var parsed: [FlowDecision] = []
                for item in items {
                    guard let pendingID = item["id"] as? String, !pendingID.isEmpty,
                          let actionStr = item["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                        return toolError("Each item in 'decisions' requires valid 'id' and 'action' ('allow'|'deny')")
                    }
                    let remember = RulePersistence(rawValue: item["remember"] as? String ?? "once") ?? .once
                    let hostScope = HostScope(rawValue: item["host_scope"] as? String ?? "exact") ?? .exact
                    let portScope = PortScope(rawValue: item["port_scope"] as? String ?? "exact") ?? .exact
                    let reason = item["reason"] as? String
                    parsed.append(FlowDecision(
                        pendingID: pendingID,
                        action: action,
                        remember: remember,
                        hostScope: hostScope,
                        portScope: portScope,
                        reason: reason,
                        decidedBy: "pine"
                    ))
                }
                let outcome = try delegate.mcpDecideBatch(parsed)
                return toolJSON(outcome)

            case "snatch_add_rule":
                guard let actionStr = args["action"] as? String, let action = RuleAction(rawValue: actionStr) else {
                    return toolError("Invalid 'action' (must be 'allow' or 'deny')")
                }
                let proc = ProcessMatcher(
                    signingID: nonEmptyString(args["signing_id"]),
                    teamID: nonEmptyString(args["team_id"]),
                    path: nonEmptyString(args["path"]),
                    pathPrefix: nonEmptyString(args["path_prefix"]),
                    platformBinaryOnly: args["platform_binary_only"] as? Bool
                )
                let portVal: UInt16?
                if let p = args["port"] as? Int, p > 0 && p <= 65535 {
                    portVal = UInt16(p)
                } else {
                    portVal = nil
                }
                let host = HostMatcher(
                    domain: nonEmptyString(args["domain"]),
                    ip: nonEmptyString(args["ip"]),
                    cidr: nonEmptyString(args["cidr"]),
                    port: portVal,
                    networkProtocol: nonEmptyString(args["protocol"])
                )
                let persistence = RulePersistence(rawValue: args["persistence"] as? String ?? "permanent") ?? .permanent
                let ttl = args["ttl_seconds"] as? Double
                let expiresAt = ttl.map { Date().addingTimeInterval(max(10, $0)) }
                let rule = FirewallRule(
                    action: action,
                    process: proc,
                    host: host,
                    persistence: persistence == .once ? .session : persistence,
                    immutable: false,
                    createdBy: "pine",
                    reason: nonEmptyString(args["reason"])
                )
                var mutableRule = rule
                mutableRule.expiresAt = expiresAt
                let saved = try delegate.mcpAddRule(mutableRule)
                return toolEncodable(["added": saved])

            case "snatch_remove_rule":
                guard let idStr = args["id"] as? String, let uuid = UUID(uuidString: idStr) else {
                    return toolError("Invalid rule UUID 'id'")
                }
                let removed = try delegate.mcpRemoveRule(id: uuid)
                return toolJSON(["removed": removed, "id": idStr])

            case "snatch_dns_block":
                guard let domain = nonEmptyString(args["domain"]) else {
                    return toolError("Missing required parameter 'domain'")
                }
                let blocked = args["blocked"] as? Bool ?? true
                let list = delegate.mcpSetDNSBlock(domain: domain, blocked: blocked)
                return toolJSON(["domain": domain, "blocked": blocked, "blocklist_count": list.count])

            case "snatch_set_dns_upstream":
                guard let modeStr = args["mode"] as? String, let mode = DNSUpstreamMode(rawValue: modeStr) else {
                    return toolError("Invalid 'mode' (must be 'doh', 'dot', or 'system')")
                }
                let portVal: UInt16? = (args["dot_port"] as? Int).flatMap { $0 > 0 && $0 <= 65535 ? UInt16($0) : nil }
                let updated = delegate.mcpSetDNSUpstream(
                    mode: mode,
                    dohURL: nonEmptyString(args["doh_url"]),
                    dotHost: nonEmptyString(args["dot_host"]),
                    dotServerName: nonEmptyString(args["dot_server_name"]),
                    dotPort: portVal
                )
                return toolEncodable(["dns": updated])

            case "snatch_set_mode":
                guard let modeStr = args["mode"] as? String, let mode = FirewallMode(rawValue: modeStr) else {
                    return toolError("Invalid 'mode' (must be 'smart_guard', 'ask_user', 'ask_pine', or 'silent_deny')")
                }
                let updated = try delegate.mcpSetMode(mode)
                return toolEncodable(["mode": updated.mode.rawValue])

            case "snatch_reload_rules":
                return toolJSON(delegate.mcpReloadRules())

            case "snatch_set_vpn":
                guard let enabled = args["enabled"] as? Bool else {
                    return toolError("Missing required boolean parameter 'enabled'")
                }
                let profile = nonEmptyString(args["profile"])
                let outcome = try delegate.mcpSetVPN(enabled: enabled, profile: profile)
                return toolJSON(outcome)

            case "snatch_import_vpn_config":
                guard let path = nonEmptyString(args["path"]) else {
                    return toolError("Missing required string parameter 'path' (.conf or .zip file path)")
                }
                let entry = nonEmptyString(args["entry"]) ?? nonEmptyString(args["relay"])
                let profileName = nonEmptyString(args["name"])
                let activate = (args["activate"] as? Bool) ?? false
                let importAll = (args["import_all"] as? Bool) ?? false
                let outcome = try delegate.mcpImportVPNConfig(
                    path: path,
                    entry: entry,
                    name: profileName,
                    activate: activate,
                    importAll: importAll
                )
                return toolJSON(outcome)

            case "snatch_remove_vpn_config":
                guard let profile = nonEmptyString(args["profile"]) else {
                    return toolError("Missing required string parameter 'profile'")
                }
                let outcome = try delegate.mcpRemoveVPNConfig(profile: profile)
                return toolJSON(outcome)

            case "snatch_dns_subscriptions":
                let action = (args["action"] as? String)?.lowercased() ?? "list"
                let outcome = try delegate.mcpDNSSubscriptions(
                    action: action,
                    id: nonEmptyString(args["id"]),
                    name: nonEmptyString(args["name"]),
                    url: nonEmptyString(args["url"])
                )
                return toolJSON(outcome)

            default:
                return toolError("Unknown tool: \(name)")
            }
        } catch {
            return toolError(error.localizedDescription)
        }
    }

    // MARK: - Formatting Helpers

    private func nonEmptyString(_ value: Any?) -> String? {
        guard let str = value as? String else { return nil }
        let trimmed = str.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? nil : trimmed
    }

    private func parseInt64(_ value: Any?) -> Int64? {
        if let n = value as? Int64 { return n }
        if let n = value as? Int { return Int64(n) }
        if let n = value as? Double { return Int64(n) }
        if let s = value as? String { return Int64(s) }
        return nil
    }

    private func parseDouble(_ value: Any?) -> Double? {
        if let d = value as? Double { return d }
        if let n = value as? Int { return Double(n) }
        if let s = value as? String { return Double(s) }
        return nil
    }

    private func parseUInt16(_ value: Any?) -> UInt16? {
        guard let n = parseInt64(value), n > 0, n <= 65535 else { return nil }
        return UInt16(n)
    }

    private func parseISO8601(_ raw: String?) -> Date? {
        guard let s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else { return nil }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        if let d = iso.date(from: s) { return d }
        let basic = ISO8601DateFormatter()
        return basic.date(from: s)
    }

    private func parseTimeWindow(args: [String: Any], defaultHours: Double?) -> (Date?, Date?) {
        let until = parseISO8601(nonEmptyString(args["until"]))
        var since = parseISO8601(nonEmptyString(args["since"]))
        if since == nil, let hours = parseDouble(args["since_hours"]), hours > 0 {
            since = (until ?? Date()).addingTimeInterval(-hours * 3600.0)
        }
        if since == nil, let defaultHours {
            since = (until ?? Date()).addingTimeInterval(-defaultHours * 3600.0)
        }
        return (since, until)
    }

    private func successResponse(id: Any, result: [String: Any]) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "result": result]
    }

    private func errorResponse(id: Any, code: Int, message: String) -> [String: Any] {
        ["jsonrpc": "2.0", "id": id, "error": ["code": code, "message": message]]
    }

    private func toolJSON(_ obj: [String: Any]) -> [String: Any] {
        let text: String
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys]),
           let str = String(data: data, encoding: .utf8) {
            text = str
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    private func toolEncodable<T: Encodable>(_ value: T) -> [String: Any] {
        let text: String
        if let data = try? JSONCodec.makeEncoder().encode(value),
           let str = String(data: data, encoding: .utf8) {
            text = str
        } else {
            text = "{}"
        }
        return [
            "content": [["type": "text", "text": text]],
            "isError": false
        ]
    }

    private func toolError(_ message: String) -> [String: Any] {
        [
            "content": [["type": "text", "text": message]],
            "isError": true
        ]
    }

    private func encodeJSON(_ obj: [String: Any]) -> Data? {
        try? JSONSerialization.data(withJSONObject: obj, options: [.sortedKeys])
    }

    // MARK: - MCP Tool Schemas + Annotations

    public static let toolDefinitions: [[String: Any]] = [
        [
            "name": "snatch_status",
            "description": "Get Snatch firewall, encrypted DNS, WireGuard VPN, and Tailscale status, mode, active counts, extension health, and SSE subscribers.",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_list_pending",
            "description": "List currently paused outbound connections awaiting a decision.",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_list_rules",
            "description": "List firewall rules, optionally filtered by process, host, or action.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "process": ["type": "string", "description": "Substring match on signing_id or path"],
                    "host": ["type": "string", "description": "Substring match on domain, IP, or CIDR"],
                    "action": ["type": "string", "enum": ["allow", "deny"]]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_recent_connections",
            "description": "Read recent outbound connection decisions (allowed, denied, timed out).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "limit": ["type": "integer", "description": "Max entries to return (default 50, max 500)"],
                    "process": ["type": "string", "description": "Filter by process name, path, or signing ID"],
                    "host": ["type": "string", "description": "Filter by hostname or remote IP"],
                    "action": ["type": "string", "description": "Filter by action (allowed, denied, timed_out_denied, timed_out_allowed)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_recent_dns",
            "description": "Read recent DNS queries handled by Snatch's encrypted DNS proxy.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "limit": ["type": "integer", "description": "Max entries to return (default 50, max 500)"],
                    "domain": ["type": "string", "description": "Substring match on queried domain"],
                    "action": ["type": "string", "description": "Filter by action (forwarded, blocked, local_passthrough, error)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_inspect_process",
            "description": "Inspect a binary on disk: code signature validity, signing ID, Apple Team ID, platform binary flag, entitlements, and SHA-256 hash.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "path": ["type": "string", "description": "Absolute path to the executable binary"]
                ],
                "required": ["path"]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_decide_flow",
            "description": "Allow or deny a paused outbound flow by ID, optionally saving a session or permanent rule.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "id": ["type": "string", "description": "Pending flow ID (e.g. flow-1a2b3c4d)"],
                    "action": ["type": "string", "enum": ["allow", "deny"]],
                    "remember": ["type": "string", "enum": ["once", "session", "permanent"], "description": "Whether to persist the decision as a rule (default: once)"],
                    "host_scope": ["type": "string", "enum": ["exact", "domain_wildcard", "any_host"], "description": "Host scope for remembered rule (default: exact)"],
                    "port_scope": ["type": "string", "enum": ["exact", "any"], "description": "Port scope for remembered rule (default: exact)"],
                    "reason": ["type": "string", "description": "Short rationale recorded with the decision and rule"]
                ],
                "required": ["id", "action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_decide_batch",
            "description": "Allow or deny multiple paused outbound flows in one call (ideal for handling pending_batch bursts). Saving a permanent rule also immediately resolves all other pending flows matching that rule.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "decisions": [
                        "type": "array",
                        "items": [
                            "type": "object",
                            "properties": [
                                "id": ["type": "string"],
                                "action": ["type": "string", "enum": ["allow", "deny"]],
                                "remember": ["type": "string", "enum": ["once", "session", "permanent"]],
                                "host_scope": ["type": "string", "enum": ["exact", "domain_wildcard", "any_host"]],
                                "port_scope": ["type": "string", "enum": ["exact", "any"]],
                                "reason": ["type": "string"]
                            ],
                            "required": ["id", "action"]
                        ]
                    ]
                ],
                "required": ["decisions"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_add_rule",
            "description": "Create an explicit firewall rule matching a process and/or host. Global allow-all rules are rejected by guardrail.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "action": ["type": "string", "enum": ["allow", "deny"]],
                    "signing_id": ["type": "string"],
                    "team_id": ["type": "string"],
                    "path": ["type": "string"],
                    "path_prefix": ["type": "string"],
                    "platform_binary_only": ["type": "boolean"],
                    "domain": ["type": "string", "description": "Exact domain or wildcard like *.telemetry.example.com"],
                    "ip": ["type": "string"],
                    "cidr": ["type": "string", "description": "IPv4 CIDR block e.g. 10.0.0.0/8"],
                    "port": ["type": "integer"],
                    "protocol": ["type": "string", "enum": ["tcp", "udp", "any"]],
                    "persistence": ["type": "string", "enum": ["session", "permanent"]],
                    "ttl_seconds": ["type": "number", "description": "Optional auto-expiry in seconds"],
                    "reason": ["type": "string"]
                ],
                "required": ["action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": false]
        ],
        [
            "name": "snatch_remove_rule",
            "description": "Remove a non-immutable firewall rule by UUID.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "id": ["type": "string", "description": "UUID of the rule to delete"]
                ],
                "required": ["id"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_dns_block",
            "description": "Block or unblock a domain (exact or *.wildcard) in the encrypted DNS proxy. Unblocking also allowlists the domain so it overrides subscribed blocklists.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "domain": ["type": "string", "description": "Domain or wildcard pattern, e.g. *.doubleclick.net"],
                    "blocked": ["type": "boolean", "description": "true to block (default), false to unblock"]
                ],
                "required": ["domain"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_dns_upstream",
            "description": "Configure the encrypted DNS upstream resolver (DoH, DoT, or system passthrough).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "mode": ["type": "string", "enum": ["doh", "dot", "system"]],
                    "doh_url": ["type": "string", "description": "DoH endpoint URL, e.g. https://9.9.9.9/dns-query, https://1.1.1.1/dns-query, or a NextDNS profile as https://dns.nextdns.io/<profile-id>"],
                    "dot_host": ["type": "string", "description": "DoT IP address, e.g. 9.9.9.9 or 1.1.1.1"],
                    "dot_server_name": ["type": "string", "description": "TLS SNI for DoT, e.g. dns.quad9.net"],
                    "dot_port": ["type": "integer", "description": "DoT port (default 853)"]
                ],
                "required": ["mode"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_mode",
            "description": "Switch firewall mode: 'smart_guard' (recommended 3-tier: allow signed apps + async audit, pause suspicious flows for Pine), 'ask_user' (standalone Little Snitch–style alerts for the user on suspicious flows), 'ask_pine' (pause all unknown for Pine), or 'silent_deny'. Bypass modes ('silent_allow', 'allow_all') are UI-only and rejected here.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "mode": ["type": "string", "enum": ["smart_guard", "ask_user", "ask_pine", "silent_deny"]]
                ],
                "required": ["mode"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_reload_rules",
            "description": "Hot-reload config.json and rules.json from ~/.config/snatch/ and push them to the live System Extension (used after importing rules).",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_set_vpn",
            "description": "Connect, disconnect, or switch Snatch's built-in native WireGuard VPN tunnel (NEPacketTunnelProvider with embedded wireguard-go). No Homebrew, wg-quick, or sudo required. Works seamlessly alongside Tailscale and Snatch Encrypted DNS. Import a .conf or .zip first with snatch_import_vpn_config.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "enabled": ["type": "boolean", "description": "true to connect the WireGuard tunnel, false to disconnect"],
                    "profile": ["type": "string", "description": "Optional imported WireGuard profile name (e.g. ch-zrh-wg-001); defaults to the active or first imported profile"]
                ],
                "required": ["enabled"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_import_vpn_config",
            "description": "Import a WireGuard .conf file or provider .zip archive (e.g. Mullvad download) directly into Snatch's native WireGuard VPN (~/.config/snatch/vpn/, mode 0600). Automatically strips DNS lines (keeping Snatch Encrypted DNS + Tailscale MagicDNS active) and all shell hooks (PreUp/PostUp/PreDown/PostDown), validates keys, and never exposes private keys. Optionally activates the tunnel immediately.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "path": ["type": "string", "description": "Path to a WireGuard .conf or .zip file (e.g. ~/Downloads/mullvad_wireguard_mac_ch_all.zip)"],
                    "entry": ["type": "string", "description": "Optional relay/config filename inside a .zip archive (e.g. ch-zrh-wg-001 or ch-zrh); defaults to the first relay in the archive"],
                    "name": ["type": "string", "description": "Optional custom profile name to save as (defaults to the config filename)"],
                    "import_all": ["type": "boolean", "description": "Optional: true to import every .conf relay inside a .zip archive so you can switch between endpoints (default: false)"],
                    "activate": ["type": "boolean", "description": "Optional: true to immediately connect the imported profile (default: false)"]
                ],
                "required": ["path"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_remove_vpn_config",
            "description": "Remove an imported WireGuard VPN profile from Snatch (~/.config/snatch/vpn/). Disconnects first if currently active.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "profile": ["type": "string", "description": "Name of the imported WireGuard profile to remove"]
                ],
                "required": ["profile"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": true, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_dns_subscriptions",
            "description": "List, enable, disable, add, remove, or refresh open-source DNS blocklist subscriptions (HaGeZi, OISD, or custom HTTPS domain/hosts/AdBlock lists).",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "action": ["type": "string", "enum": ["list", "enable", "disable", "add", "remove", "refresh"], "description": "Operation to perform (default: list)"],
                    "id": ["type": "string", "description": "Subscription ID for enable/disable/remove (e.g. hagezi-light, hagezi-tif-mini, oisd-small, hagezi-pro)"],
                    "name": ["type": "string", "description": "Display name when adding a custom subscription"],
                    "url": ["type": "string", "description": "HTTPS URL of a domain, hosts, or AdBlock blocklist when action is 'add'"]
                ],
                "required": ["action"]
            ],
            "annotations": ["readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true]
        ],
        [
            "name": "snatch_security_sweep",
            "description": "Run a comprehensive, single-call security assessment over the persistent SQLite telemetry database and live sockets. Checks firewall/DNS/VPN posture, 10 anomaly vectors (first-seen external destinations, data exfiltration/upload ratio outliers, C2 beaconing periodicity, DNS tunneling/DGA/NXDOMAIN spikes, DNS bypass/hardcoded DoH, binary hash/signing drift, suspicious/unsigned/LOLBin processes, port scanning, deny bursts, inbound connections), top talkers, top denied targets, live listening sockets, and high-volume active flows.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "window_hours": ["type": "number", "description": "Lookback window in hours (default 24, max 8760)"],
                    "min_exfil_bytes": ["type": "integer", "description": "Minimum outbound bytes to flag an exfiltration candidate (default 5242880 = 5 MiB)"],
                    "min_beacon_hits": ["type": "integer", "description": "Minimum repeated connections to evaluate C2 beaconing jitter (default 6)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_query_connections",
            "description": "Query persistent connection history (up to 30 days of granular flows with bytes_out, bytes_in, duration_ms, JA4 TLS fingerprint, TLS ALPN/version, query-stripped HTTP method/path/UA, protocol hints, DNS correlation, full process ancestry, and binary SHA-256). Use compact: true for large sweeps.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "since": ["type": "string", "description": "ISO-8601 start timestamp"],
                    "until": ["type": "string", "description": "ISO-8601 end timestamp"],
                    "since_hours": ["type": "number", "description": "Convenience lookback in hours (used when since is omitted)"],
                    "process": ["type": "string", "description": "Substring match on process name, path, signing ID, or command line"],
                    "signing_id": ["type": "string"],
                    "team_id": ["type": "string"],
                    "host": ["type": "string", "description": "Substring match on hostname or remote IP"],
                    "domain": ["type": "string", "description": "Registrable domain or hostname match"],
                    "ip": ["type": "string", "description": "Exact remote IP"],
                    "port": ["type": "integer"],
                    "protocol": ["type": "string", "enum": ["tcp", "udp", "icmp", "any"]],
                    "direction": ["type": "string", "enum": ["outbound", "inbound"]],
                    "action": ["type": "string", "description": "allowed, denied, timed_out_allowed, timed_out_denied"],
                    "reason": ["type": "string", "description": "Substring match on rule/decision reason"],
                    "ja4": ["type": "string", "description": "Substring match on JA4 TLS fingerprint"],
                    "min_bytes_out": ["type": "integer"],
                    "min_bytes_in": ["type": "integer"],
                    "raw_ip_only": ["type": "boolean", "description": "Only return flows with no hostname / no DNS correlation"],
                    "suspicious_only": ["type": "boolean", "description": "Only return unsigned/ad-hoc, denied, suspicious path, or flagged flows"],
                    "sort_by": ["type": "string", "enum": ["timestamp", "bytes_out", "bytes_in", "duration"]],
                    "limit": ["type": "integer", "description": "Max rows (default 100, max 500)"],
                    "offset": ["type": "integer", "description": "Pagination offset"],
                    "compact": ["type": "boolean", "description": "Return compact summary objects instead of full nested ProcessIdentity structs"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_query_dns",
            "description": "Query persistent DNS history (up to 30 days) with RCODE, CNAME chains, TTL, packet sizes, and subdomain Shannon entropy / label metrics for DNS tunneling and DGA hunting.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "since": ["type": "string", "description": "ISO-8601 start timestamp"],
                    "until": ["type": "string", "description": "ISO-8601 end timestamp"],
                    "since_hours": ["type": "number"],
                    "domain": ["type": "string", "description": "Substring match on queried domain"],
                    "process": ["type": "string", "description": "Substring match on process name, path, or signing ID"],
                    "qtype": ["type": "string", "description": "DNS query type: A, AAAA, TXT, CNAME, HTTPS, SRV, etc."],
                    "rcode": ["type": "string", "description": "DNS response code: NOERROR, NXDOMAIN, SERVFAIL, REFUSED, TIMEOUT"],
                    "action": ["type": "string", "description": "forwarded, blocked, local_passthrough, error"],
                    "min_entropy": ["type": "number", "description": "Filter for subdomain Shannon entropy >= value (e.g. 3.6 for tunneling/DGA)"],
                    "min_label_length": ["type": "integer", "description": "Filter for max DNS label length >= value (e.g. 32)"],
                    "nxdomain_only": ["type": "boolean", "description": "Only unblocked NXDOMAIN responses"],
                    "limit": ["type": "integer", "description": "Max rows (default 100, max 500)"],
                    "offset": ["type": "integer"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_traffic_summary",
            "description": "Aggregated traffic statistics over any window up to 1 full year (uses granular flows for recent windows and hourly rollups for long windows). Group by process, domain, ip, port, hour, or day.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "since": ["type": "string", "description": "ISO-8601 start timestamp"],
                    "until": ["type": "string", "description": "ISO-8601 end timestamp"],
                    "since_hours": ["type": "number", "description": "Lookback in hours (default 24; up to 8760 for 1 year)"],
                    "group_by": ["type": "string", "enum": ["process", "domain", "ip", "port", "hour", "day"], "description": "Grouping dimension (default: process)"],
                    "process": ["type": "string"],
                    "domain": ["type": "string"],
                    "action": ["type": "string"],
                    "direction": ["type": "string", "enum": ["outbound", "inbound"]],
                    "sort_by": ["type": "string", "enum": ["total_bytes", "bytes_out", "bytes_in", "connects", "denies", "last_seen"]],
                    "limit": ["type": "integer", "description": "Max rows (default 50, max 200)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_anomalies",
            "description": "Run targeted threat-vector anomaly detectors over persistent telemetry: first_seen, exfiltration, beaconing, dns_tunneling, dns_bypass, binary_drift, suspicious_procs, port_scan, deny_bursts, and inbound.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "since": ["type": "string"],
                    "until": ["type": "string"],
                    "since_hours": ["type": "number", "description": "Lookback in hours (default 24)"],
                    "categories": [
                        "type": "array",
                        "items": ["type": "string", "enum": ["first_seen", "exfiltration", "beaconing", "dns_tunneling", "dns_bypass", "binary_drift", "suspicious_procs", "port_scan", "deny_bursts", "inbound"]],
                        "description": "Optional subset of detectors to run (default: all 10)"
                    ],
                    "min_exfil_bytes": ["type": "integer"],
                    "min_beacon_hits": ["type": "integer"],
                    "limit_per_category": ["type": "integer", "description": "Max findings per category (default 25, max 100)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_process_timeline",
            "description": "Deep-dive investigation bundle for a single process or PID: identity, signing, observed binary SHA-256 history (for tamper checks), lifetime domain baseline, recent DNS queries, and recent connections with bytes/JA4/HTTP metadata.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "process": ["type": "string", "description": "Process name, path, signing ID, or stable_key"],
                    "pid": ["type": "integer", "description": "Specific PID to inspect"],
                    "since": ["type": "string"],
                    "until": ["type": "string"],
                    "since_hours": ["type": "number", "description": "Lookback in hours (default 24)"],
                    "limit": ["type": "integer", "description": "Max connections and DNS rows each (default 100, max 300)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_active_connections",
            "description": "List live currently open network flows tracked by Snatch's System Extension with running bytes_out, bytes_in, duration_ms, JA4, and VPN status.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "process": ["type": "string", "description": "Optional filter on process name, path, or signing ID"],
                    "host": ["type": "string", "description": "Optional filter on hostname or remote IP"],
                    "limit": ["type": "integer", "description": "Max active flows (default 100, max 500)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_listening_sockets",
            "description": "Inspect live TCP LISTEN and bound UDP sockets across running processes on this Mac (with PID, binary path, signing ID, Team ID, ad-hoc flag, bind address, and port) to spot exposed services or unauthorized backdoors.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "include_loopback": ["type": "boolean", "description": "Include 127.0.0.1 / ::1 loopback listeners (default: false, showing only externally/LAN-exposed listeners)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_baseline_lookup",
            "description": "Check permanent seen_pairs history to answer whether a process has ever communicated with a domain/IP before, when it was first seen, lifetime byte totals, ports, and JA4 fingerprints.",
            "inputSchema": [
                "type": "object",
                "properties": [
                    "process": ["type": "string", "description": "Process name, path, signing ID, or stable_key"],
                    "host": ["type": "string", "description": "Hostname, registrable domain, or IP"],
                    "limit": ["type": "integer", "description": "Max baseline rows (default 50, max 200)"]
                ]
            ],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ],
        [
            "name": "snatch_telemetry_stats",
            "description": "Inspect the persistent SQLite telemetry database health: file path, disk usage vs cap, retention policy, row counts across raw/hourly/baseline tiers, earliest/latest timestamps, and total bytes recorded.",
            "inputSchema": ["type": "object", "properties": [:]],
            "annotations": ["readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false]
        ]
    ]

    public static func serverInstructions() -> String {
        let lsHelper = Bundle.main.url(forResource: "import-littlesnitch", withExtension: "py")?.path
            ?? "/Applications/Snatch.app/Contents/Resources/import-littlesnitch.py"
        return """
        Snatch controls a local macOS application firewall, encrypted DNS proxy, built-in native WireGuard VPN, and persistent 3-tier SQLite telemetry store (~/.config/snatch/telemetry.db: 30d granular flows/DNS + 1y hourly rollups + permanent novelty & binary-hash baselines).

        Security sweeps & threat assessments:
        1. Start with `snatch_security_sweep(window_hours: 24)` for a single-call executive posture + 10-vector anomaly scan (first-seen domains, exfiltration/upload ratio outliers, C2 beaconing, DNS tunneling/DGA/NXDOMAIN spikes, DNS bypass/raw-IP/hardcoded DoH, binary hash/signing drift, suspicious/unsigned/LOLBin processes, port scans, deny bursts, inbound connections, live listening sockets, top talkers).
        2. Drill into any flagged process with `snatch_process_timeline`, inspect binaries on disk with `snatch_inspect_process`, check historical novelty with `snatch_baseline_lookup`, and filter raw flows/DNS with `snatch_query_connections` (`compact: true`) and `snatch_query_dns`.
        3. Use `snatch_traffic_summary` for 24h-to-1y rollups and `snatch_active_connections` + `snatch_listening_sockets` for live socket state.

        WireGuard VPN setup (if the user asks):
        1. Snatch has a built-in native WireGuard tunnel (embedded wireguard-go inside its System Extension) — no Homebrew, wg-quick, or sudo is needed.
        2. Never read, open, or print any WireGuard .conf file or private key directly. Instead, pass the downloaded .conf or .zip path (e.g. from ~/Downloads) straight to `snatch_import_vpn_config(path: ..., entry: ..., activate: true)`.
        3. Snatch automatically strips `DNS =` and shell hooks, stores the sanitized profile in `~/.config/snatch/vpn/` (mode 0600), excludes LAN & Tailscale (`100.64.0.0/10`) routes natively, and keeps Snatch Encrypted DNS + Tailscale MagicDNS working together.
        4. The very first time a native tunnel connects on a Mac, macOS shows a one-time "Allow Snatch to add VPN configurations" dialog; after clicking Allow, all future toggles and `snatch_set_vpn` calls work with zero prompts.

        Little Snitch 6 import (if the user asks):
        Export with `sudo littlesnitch export-model > /tmp/ls-model.json`, import with `python3 \(lsHelper) /tmp/ls-model.json`, remove `/tmp/ls-model.json`, and call `snatch_reload_rules`.

        Real-time decisions:
        Snatch pushes live `pending_batch` alerts over SSE at `http://127.0.0.1:47717/events`. If no SSE subscriber is connected, suggest `ask_user` mode for interactive desktop alerts.
        """
    }
}
